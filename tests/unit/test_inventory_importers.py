"""Converters from cloud/cluster exports, fed with REAL AWS API responses (moto) and kubectl-shaped JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from art_sim.domain.models import AssetType, Criticality, RelationshipType, Vulnerability
from art_sim.inventory import InMemoryInventoryStore, InventoryFinding, InventoryService
from art_sim.inventory.importers import (
    Converted,
    ImportConversionError,
    asset_id,
    convert_aws,
    convert_kubernetes,
    load_export,
    to_bundles,
)

REGION = "us-east-1"


def _kinds(converted: Converted) -> dict[str, tuple[str, ...]]:
    by_id = converted.assets
    return {
        f"{by_id[s].name}->{by_id[t].name}": tuple(sorted(k for (ss, tt, k) in converted.relationships if (ss, tt) == (s, t)))
        for (s, t, _k) in converted.relationships
    }


@pytest.fixture
def aws_exports() -> dict[str, Any]:
    """A small VPC built in moto, read back through the real boto3 describe_* calls."""
    with mock_aws():
        ec2 = boto3.client("ec2", region_name=REGION)
        iam = boto3.client("iam", region_name=REGION)
        rds = boto3.client("rds", region_name=REGION)
        s3 = boto3.client("s3", region_name=REGION)
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
        web_sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
        app_sg = ec2.create_security_group(GroupName="app", Description="app", VpcId=vpc)["GroupId"]
        db_sg = ec2.create_security_group(GroupName="db", Description="db", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=web_sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        ec2.authorize_security_group_ingress(GroupId=app_sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "UserIdGroupPairs": [{"GroupId": web_sg}]}])
        ec2.authorize_security_group_ingress(GroupId=db_sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": app_sg}]}])
        iam.create_role(RoleName="app-role", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
                        Tags=[{"Key": "art:criticality", "Value": "critical"}])
        iam.create_instance_profile(InstanceProfileName="app-role")
        iam.add_role_to_instance_profile(InstanceProfileName="app-role", RoleName="app-role")
        profile_arn = iam.get_instance_profile(InstanceProfileName="app-role")["InstanceProfile"]["Arn"]

        def launch(name: str, sg: str, public: bool, profile: str | None = None) -> None:
            ec2.run_instances(
                ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg], "AssociatePublicIpAddress": public}],
                TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
                **({"IamInstanceProfile": {"Arn": profile}} if profile else {}),
            )

        launch("web-1", web_sg, True)
        launch("app-1", app_sg, False, profile_arn)
        rds.create_db_instance(DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="u",
                               MasterUserPassword="not-a-real-secret-0000", AllocatedStorage=20, VpcSecurityGroupIds=[db_sg],
                               PubliclyAccessible=False, Tags=[{"Key": "art:crown-jewel", "Value": "true"}])
        s3.create_bucket(Bucket="invoices-bucket")
        return {
            "ec2": ec2.describe_instances(),
            "security_groups": ec2.describe_security_groups(),
            "rds": rds.describe_db_instances(),
            "iam_roles": iam.list_roles(),
            "s3": s3.list_buckets(),
        }


def test_real_aws_responses_become_an_attack_graph(aws_exports: dict[str, Any]) -> None:
    converted = convert_aws(**json.loads(json.dumps(aws_exports, default=str)))
    names = {a.name: a for a in converted.assets.values()}
    assert {"internet", "web-1", "app-1", "orders-db", "s3:invoices-bucket", "iam:app-role"} <= set(names)
    assert names["orders-db"].asset_type is AssetType.DATABASE and names["orders-db"].is_crown_jewel is True
    assert names["iam:app-role"].criticality.value == "high"  # list-roles returns no tags: the default applies, it is not guessed
    links = _kinds(converted)
    # Only what the export proves: the internet reaches the public web tier, web reaches app via the SG reference,
    # app reaches the database via its SG reference, and app assumes its role through the instance profile.
    assert links["internet->web-1"] == ("NETWORK_REACHABLE",)
    assert links["web-1->app-1"] == ("NETWORK_REACHABLE",) and links["app-1->orders-db"] == ("NETWORK_REACHABLE",)
    assert links["app-1->iam:app-role"] == ("IAM_ASSUME_ROLE",)
    assert "internet->app-1" not in links and "internet->orders-db" not in links  # private tiers are not exposed
    assert converted.warnings == []


def test_converted_aws_inventory_ranks_through_the_real_pipeline(aws_exports: dict[str, Any]) -> None:
    import asyncio

    converted = convert_aws(**json.loads(json.dumps(aws_exports, default=str)))
    app_id = next(a.asset_id for a in converted.assets.values() if a.name == "app-1")
    converted.findings.append(
        InventoryFinding(
            vulnerability=Vulnerability(
                cve_id="CVE-2024-9999", title="rce", severity=Criticality.CRITICAL, cvss_score=9.8, affected_asset_id=app_id
            )
        )
    )

    async def run() -> dict[str, object]:
        service = InventoryService(InMemoryInventoryStore())
        for bundle in to_bundles(converted):
            await service.import_bundle("acme", bundle)
        return await service.priorities("acme")

    result = asyncio.run(run())
    item = result["items"][0]  # type: ignore[index]
    assert item["asset_name"] == "app-1" and item["attack_path"] > 0  # app-1 sits on the internet -> db route


def test_ids_are_stable_so_a_resync_updates_instead_of_duplicating(aws_exports: dict[str, Any]) -> None:
    raw = json.loads(json.dumps(aws_exports, default=str))
    first, second = convert_aws(**raw), convert_aws(**raw)
    assert set(first.assets) == set(second.assets) and set(first.relationships) == set(second.relationships)
    instance_id = raw["ec2"]["Reservations"][0]["Instances"][0]["InstanceId"]
    assert asset_id("aws", "ec2", instance_id) in first.assets


def test_unresolvable_instance_profile_is_reported_not_invented() -> None:
    ec2 = {"Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}, "SecurityGroups": [],
                                            "IamInstanceProfile": {"Arn": "arn:aws:iam::1:instance-profile/ghost"}}]}]}
    converted = convert_aws(ec2=ec2)
    assert any("ghost" in w for w in converted.warnings)
    assert not [k for (_, _, k) in converted.relationships if k == "IAM_ASSUME_ROLE"]


def test_terminated_instances_are_ignored() -> None:
    ec2 = {"Reservations": [{"Instances": [{"InstanceId": "i-dead", "State": {"Name": "terminated"}}]}]}
    assert [a.name for a in convert_aws(ec2=ec2).assets.values()] == ["internet"]


def test_inspector_findings_become_findings_on_known_instances_only() -> None:
    ec2 = {"Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}, "Tags": [{"Key": "Name", "Value": "web"}]}]}]}
    inspector = {"findings": [
        {"findingArn": "arn:aws:inspector2:us-east-1:1:finding/a", "title": "CVE-2021-44228 - log4j", "severity": "CRITICAL", "inspectorScore": 10.0,
         "exploitAvailable": "YES", "resources": [{"id": "i-1", "type": "AWS_EC2_INSTANCE"}],
         "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2021-44228", "cvss": [{"baseScore": 10.0}],
                                         "vulnerablePackages": [{"name": "log4j-core", "fixedInVersion": "2.17.1"}]}},
        {"findingArn": "arn:b", "resources": [{"id": "i-unknown", "type": "AWS_EC2_INSTANCE"}], "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2024-0001"}},
        {"findingArn": "arn:c", "resources": [{"id": "i-1", "type": "AWS_EC2_INSTANCE"}], "packageVulnerabilityDetails": {"vulnerabilityId": "not-a-cve"}},
    ]}
    converted = convert_aws(ec2=ec2, inspector=inspector)
    assert len(converted.findings) == 1 and len(converted.warnings) == 2
    finding = converted.findings[0].vulnerability
    assert (finding.cve_id, finding.cvss_score, finding.exploit_available, finding.fixed_version) == ("CVE-2021-44228", 10.0, True, "2.17.1")
    assert converted.findings[0].status.value == "detected"  # a scanner match is not validation evidence


# ------------------------------------------------------------------------------------ Kubernetes

K8S = {"kind": "List", "items": [
    {"kind": "Node", "metadata": {"name": "node-1"}},
    {"kind": "Pod", "metadata": {"name": "web-abc", "namespace": "shop", "labels": {"app": "web"}, "annotations": {"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/app-role"}},
     "spec": {"nodeName": "node-1", "containers": [{"name": "c", "securityContext": {"privileged": True}}]}},
    {"kind": "Pod", "metadata": {"name": "db-0", "namespace": "shop", "labels": {"app": "db"}, "annotations": {"art:crown-jewel": "true", "art:criticality": "critical"}},
     "spec": {"nodeName": "node-1", "containers": [{"name": "c"}]}},
    {"kind": "Pod", "metadata": {"name": "other", "namespace": "kube-system", "labels": {"app": "web"}}, "spec": {"nodeName": "node-1", "containers": []}},
    {"kind": "Service", "metadata": {"name": "web", "namespace": "shop"}, "spec": {"type": "LoadBalancer", "selector": {"app": "web"}}},
    {"kind": "Service", "metadata": {"name": "db", "namespace": "shop"}, "spec": {"type": "ClusterIP", "selector": {"app": "db"}}},
    {"kind": "Ingress", "metadata": {"name": "ing", "namespace": "shop"}, "spec": {"rules": [{"http": {"paths": [{"backend": {"service": {"name": "web"}}}, {"backend": {"service": {"name": "missing"}}}]}}]}},
]}


def test_kubernetes_export_yields_hosting_exposure_escape_and_irsa_links() -> None:
    converted = convert_kubernetes(K8S, cluster="prod")
    links = _kinds(converted)
    assert links["node/node-1->shop/web-abc"] == ("HOSTS",)
    assert links["shop/web-abc->node/node-1"] == ("CONTAINER_ESCAPE",)  # privileged container
    assert "shop/db-0->node/node-1" not in links  # unprivileged: no escape edge
    assert links["shop/web->shop/web-abc"] == ("EXPOSES",) and "shop/web->kube-system/other" not in links  # namespace-scoped selector
    assert links["internet->shop/web"] == ("NETWORK_REACHABLE",) and "internet->shop/db" not in links
    assert links["shop/web-abc->iam:app-role"] == ("IAM_ASSUME_ROLE",)
    assert any("missing" in w for w in converted.warnings)
    jewel = next(a for a in converted.assets.values() if a.name == "shop/db-0")
    assert jewel.is_crown_jewel and jewel.criticality.value == "critical"


def test_irsa_role_in_kubernetes_is_the_same_asset_as_the_aws_role(aws_exports: dict[str, Any]) -> None:
    both = convert_aws(**json.loads(json.dumps(aws_exports, default=str)))
    both.merge(convert_kubernetes(K8S))
    assert sum(1 for a in both.assets.values() if a.name == "iam:app-role") == 1  # one node in the graph, shared by both sources


@pytest.mark.parametrize("bad", [{}, {"items": "x"}, {"items": None}])
def test_malformed_kubectl_exports_are_rejected(bad: dict[str, Any]) -> None:
    with pytest.raises(ImportConversionError):
        convert_kubernetes(bad)


def test_bundles_respect_api_limits_and_order(tmp_path: Path) -> None:
    items = [{"kind": "Pod", "metadata": {"name": f"p{i}", "namespace": "n"}, "spec": {"nodeName": "node-1", "containers": []}} for i in range(250)]
    converted = convert_kubernetes({"items": [{"kind": "Node", "metadata": {"name": "node-1"}}, *items]})
    bundles = to_bundles(converted)
    assert all(len(b.assets) <= 100 and len(b.relationships) <= 200 for b in bundles)
    seen_assets = set()
    for bundle in bundles:  # every reference resolves against what earlier bundles already delivered
        seen_assets |= {a.asset_id for a in bundle.assets}
        assert all(r.source_asset_id in seen_assets and r.target_asset_id in seen_assets for r in bundle.relationships)
    path = tmp_path / "big.json"
    path.write_text("x" * 10, encoding="utf-8")
    with pytest.raises(ImportConversionError, match="not valid JSON"):
        load_export(path)
    assert RelationshipType.HOSTS.value == "HOSTS"
