"""Offline converters: cloud/cluster *exports* -> inventory bundles.

The platform never connects to the infrastructure it analyses and never holds cloud credentials.
An operator runs read-only exports with their own tooling (``aws ec2 describe-instances``,
``kubectl get ... -o json``, ``aws inspector2 list-findings``) and these functions turn the JSON they
saved into :class:`~art_sim.inventory.models.InventoryBundle` objects ready for the import API.

Design rules:

* **Deterministic identifiers.** Every asset id is a UUIDv5 of its provider-qualified resource id, so
  re-importing a fresh export updates the same assets (idempotent sync), and an EKS pod's IAM-role
  annotation resolves to the very asset the AWS export produced for that role.
* **Only what the export proves.** A relationship is emitted when the export contains the evidence
  (a public IP plus an ingress rule open to the world, a security-group reference, a ``nodeName``, a
  label selector, a privileged container). Nothing is guessed; what could not be resolved is returned
  in ``warnings`` instead of being silently dropped or invented.
* **Bounded input and output.** Inputs are size-checked; the output is split into bundles that respect
  the API's per-request limits, ordered so every reference resolves (assets, then relationships, then
  findings).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

from art_sim.domain.models import (
    Asset,
    AssetRelationship,
    AssetType,
    Criticality,
    Environment,
    RelationshipType,
    Vulnerability,
)
from art_sim.intel.prioritization import FindingStatus
from art_sim.inventory.models import (
    MAX_ASSETS_PER_IMPORT,
    MAX_FINDINGS_PER_IMPORT,
    MAX_RELATIONSHIPS_PER_IMPORT,
    InventoryBundle,
    InventoryFinding,
)

NAMESPACE = UUID("6f0c1c9e-3b9a-4c43-9f3e-5d2a6f4a7b10")  # fixed: ids must be stable across runs and machines
MAX_EXPORT_BYTES = 32 * 1024 * 1024
_WORLD = {"0.0.0.0/0", "::/0"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class ImportConversionError(ValueError):
    """An export is malformed, oversized or not the shape it claims to be."""


@dataclass
class Converted:
    """Everything one conversion produced, before it is split into API-sized bundles."""

    assets: dict[UUID, Asset] = field(default_factory=dict)
    relationships: dict[tuple[UUID, UUID, str], AssetRelationship] = field(default_factory=dict)
    findings: list[InventoryFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add_asset(self, asset: Asset) -> Asset:
        self.assets.setdefault(asset.asset_id, asset)
        return self.assets[asset.asset_id]

    def link(self, source: Asset, target: Asset, kind: RelationshipType, **properties: str) -> None:
        key = (source.asset_id, target.asset_id, kind.value)
        if source.asset_id != target.asset_id and key not in self.relationships:
            self.relationships[key] = AssetRelationship(
                source_asset_id=source.asset_id,
                target_asset_id=target.asset_id,
                relationship_type=kind,
                properties=dict(properties),
            )

    def merge(self, other: Converted) -> None:
        for asset in other.assets.values():
            self.add_asset(asset)
        self.relationships.update({k: v for k, v in other.relationships.items() if k not in self.relationships})
        self.findings.extend(other.findings)
        self.warnings.extend(other.warnings)


def asset_id(provider: str, kind: str, resource_id: str) -> UUID:
    """Stable id of a provider resource (``aws``, ``ec2``, ``i-0abc``)."""
    return uuid5(NAMESPACE, f"{provider}:{kind}:{resource_id}")


def load_export(path: Path) -> Any:
    """Read a JSON export with a size bound."""
    if path.stat().st_size > MAX_EXPORT_BYTES:
        raise ImportConversionError(f"{path.name} exceeds {MAX_EXPORT_BYTES} bytes")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ImportConversionError(f"{path.name} is not valid JSON") from exc


def internet_asset(converted: Converted, environment: Environment) -> Asset:
    return converted.add_asset(
        Asset(asset_id=asset_id("platform", "internet", "internet"), name="internet", asset_type=AssetType.INTERNET,
              environment=environment, provider="internet", criticality=Criticality.LOW)
    )


def _tags(raw: Any) -> dict[str, str]:
    """AWS ``[{Key, Value}]`` or a plain mapping, only string pairs, bounded."""
    pairs: Iterable[tuple[Any, Any]]
    if isinstance(raw, Mapping):
        pairs = raw.items()
    elif isinstance(raw, list):
        pairs = ((t.get("Key"), t.get("Value")) for t in raw if isinstance(t, Mapping))
    else:
        return {}
    return {str(k)[:128]: str(v)[:512] for k, v in pairs if isinstance(k, str) and isinstance(v, str)}


_CRITICALITY = {c.value: c for c in Criticality}


def _classification(tags: Mapping[str, str], default: Criticality = Criticality.MEDIUM) -> tuple[Criticality, bool]:
    """Operator-declared ``art:criticality`` / ``art:crown-jewel`` tags; absent tags stay at the default."""
    return _CRITICALITY.get(tags.get("art:criticality", "").lower(), default), tags.get("art:crown-jewel", "").lower() == "true"


# ---------------------------------------------------------------------------------------- AWS


def convert_aws(
    *,
    ec2: Mapping[str, Any] | None = None,
    security_groups: Mapping[str, Any] | None = None,
    rds: Mapping[str, Any] | None = None,
    iam_roles: Mapping[str, Any] | None = None,
    s3: Mapping[str, Any] | None = None,
    inspector: Mapping[str, Any] | None = None,
    environment: Environment = Environment.PRODUCTION,
) -> Converted:
    """Convert AWS CLI/SDK outputs (any subset) into assets, relationships and Inspector findings."""
    out = Converted()
    world = internet_asset(out, environment)
    groups: dict[str, Mapping[str, Any]] = {
        g["GroupId"]: g for g in (security_groups or {}).get("SecurityGroups", []) if isinstance(g, Mapping) and "GroupId" in g
    }
    roles: dict[str, Asset] = {}
    for role in (iam_roles or {}).get("Roles", []):
        name = str(role.get("RoleName", ""))
        if name:
            tags = _tags(role.get("Tags"))
            criticality, jewel = _classification(tags, Criticality.HIGH)
            roles[name] = out.add_asset(
                Asset(asset_id=asset_id("aws", "iam_role", name), name=f"iam:{name}", asset_type=AssetType.IAM_ROLE,
                      environment=environment, provider="aws", criticality=criticality, is_crown_jewel=jewel, tags=tags)
            )
    compute: dict[str, Asset] = {}
    members: dict[str, list[Asset]] = {}  # security group id -> assets that carry it
    for reservation in (ec2 or {}).get("Reservations", []):
        for instance in reservation.get("Instances", []):
            instance_id = str(instance.get("InstanceId", ""))
            if not instance_id or instance.get("State", {}).get("Name") in {"terminated", "shutting-down"}:
                continue
            tags = _tags(instance.get("Tags"))
            criticality, jewel = _classification(tags)
            asset = out.add_asset(
                Asset(asset_id=asset_id("aws", "ec2", instance_id), name=tags.get("Name", instance_id), asset_type=AssetType.COMPUTE,
                      environment=environment, provider="aws", region=_region(instance), criticality=criticality,
                      is_crown_jewel=jewel, tags={**tags, "aws:instance-id": instance_id})
            )
            compute[instance_id] = asset
            sg_ids = _instance_security_groups(instance)
            for sg in sg_ids:
                members.setdefault(str(sg), []).append(asset)
            if _has_public_ip(instance) and _open_to_world(groups, sg_ids):
                out.link(world, asset, RelationshipType.NETWORK_REACHABLE, via="public-ip+open-security-group")
            profile = str(instance.get("IamInstanceProfile", {}).get("Arn", "")).rsplit("/", 1)[-1]
            if profile:
                if profile in roles:
                    out.link(asset, roles[profile], RelationshipType.IAM_ASSUME_ROLE, via="instance-profile")
                else:
                    out.warnings.append(f"{instance_id}: instance profile {profile!r} matches no role in the IAM export")
    for db in (rds or {}).get("DBInstances", []):
        identifier = str(db.get("DBInstanceIdentifier", ""))
        if not identifier:
            continue
        tags = _tags(db.get("TagList"))
        criticality, jewel = _classification(tags, Criticality.HIGH)
        asset = out.add_asset(
            Asset(asset_id=asset_id("aws", "rds", identifier), name=identifier, asset_type=AssetType.DATABASE, environment=environment,
                  provider="aws", criticality=criticality, is_crown_jewel=jewel, tags={**tags, "aws:engine": str(db.get("Engine", ""))[:64]})
        )
        sg_ids = [str(g["VpcSecurityGroupId"]) for g in db.get("VpcSecurityGroups", []) if isinstance(g, Mapping) and g.get("VpcSecurityGroupId")]
        for sg in sg_ids:
            members.setdefault(str(sg), []).append(asset)
        if db.get("PubliclyAccessible") and _open_to_world(groups, sg_ids):
            out.link(world, asset, RelationshipType.NETWORK_REACHABLE, via="publicly-accessible+open-security-group")
    for bucket in (s3 or {}).get("Buckets", []):
        name = str(bucket.get("Name", ""))
        if name:
            out.add_asset(
                Asset(asset_id=asset_id("aws", "s3", name), name=f"s3:{name}", asset_type=AssetType.STORAGE,
                      environment=environment, provider="aws", criticality=Criticality.MEDIUM)
            )
    # A security group that admits another group's members makes the latter able to reach the former.
    for group_id, group in groups.items():
        for permission in group.get("IpPermissions", []):
            for pair in permission.get("UserIdGroupPairs", []):
                for source in members.get(str(pair.get("GroupId")), []):
                    for target in members.get(group_id, []):
                        out.link(source, target, RelationshipType.NETWORK_REACHABLE, via=f"sg:{group_id}")
    _inspector_findings(out, inspector or {}, compute)
    return out


def _instance_security_groups(instance: Mapping[str, Any]) -> list[str]:
    """Groups on the instance and on every attached network interface (an instance may have several)."""
    found: list[str] = []
    for group in instance.get("SecurityGroups", []):
        if isinstance(group, Mapping) and group.get("GroupId"):
            found.append(str(group["GroupId"]))
    for nic in instance.get("NetworkInterfaces", []):
        for group in nic.get("Groups", []) if isinstance(nic, Mapping) else []:
            if isinstance(group, Mapping) and group.get("GroupId"):
                found.append(str(group["GroupId"]))
    return list(dict.fromkeys(found))


def _has_public_ip(instance: Mapping[str, Any]) -> bool:
    return bool(instance.get("PublicIpAddress")) or any(
        isinstance(nic, Mapping) and (nic.get("Association") or {}).get("PublicIp") for nic in instance.get("NetworkInterfaces", [])
    )


def _region(instance: Mapping[str, Any]) -> str | None:
    zone = instance.get("Placement", {}).get("AvailabilityZone")
    return str(zone)[:-1][:64] if isinstance(zone, str) and len(zone) > 1 else None


def _open_to_world(groups: Mapping[str, Mapping[str, Any]], sg_ids: Iterable[Any]) -> bool:
    for sg in sg_ids:
        for permission in groups.get(str(sg), {}).get("IpPermissions", []):
            if any(r.get("CidrIp") in _WORLD for r in permission.get("IpRanges", [])) or any(
                r.get("CidrIpv6") in _WORLD for r in permission.get("Ipv6Ranges", [])
            ):
                return True
    return False


_SEVERITY = {"INFORMATIONAL": Criticality.LOW, "LOW": Criticality.LOW, "MEDIUM": Criticality.MEDIUM, "HIGH": Criticality.HIGH, "CRITICAL": Criticality.CRITICAL}


def _inspector_findings(out: Converted, export: Mapping[str, Any], compute: Mapping[str, Asset]) -> None:
    """Amazon Inspector v2 ``list-findings`` package-vulnerability findings on EC2 instances."""
    for finding in export.get("findings", []):
        details = finding.get("packageVulnerabilityDetails") or {}
        cve = str(details.get("vulnerabilityId", ""))
        targets = [r for r in finding.get("resources", []) if r.get("type") == "AWS_EC2_INSTANCE" and r.get("id") in compute]
        if not _CVE.match(cve) or not targets:
            out.warnings.append(f"inspector finding {finding.get('findingArn', '?')!s:.80}: not a CVE finding on a known EC2 instance")
            continue
        scores = [c.get("baseScore") for c in details.get("cvss", []) if isinstance(c.get("baseScore"), (int, float))]
        score = float(finding.get("inspectorScore") or (max(scores) if scores else 0.0))
        package = (details.get("vulnerablePackages") or [{}])[0]
        for resource in targets:
            out.findings.append(
                InventoryFinding(
                    vulnerability=Vulnerability(
                        vulnerability_id=uuid5(NAMESPACE, f"inspector:{finding.get('findingArn', cve)}:{resource['id']}"),
                        cve_id=cve,
                        title=str(finding.get("title") or cve)[:256],
                        severity=_SEVERITY.get(str(finding.get("severity", "")).upper(), Criticality.MEDIUM),
                        cvss_score=min(10.0, max(0.0, score)),
                        affected_asset_id=compute[resource["id"]].asset_id,
                        exploit_available=True if finding.get("exploitAvailable") == "YES" else (False if finding.get("exploitAvailable") == "NO" else None),
                        affected_component=str(package.get("name", ""))[:128] or None,
                        fixed_version=str(package.get("fixedInVersion", ""))[:64] or None,
                    ),
                    status=FindingStatus.DETECTED,  # a scanner match is not proof of exploitability here
                )
            )


# ------------------------------------------------------------------------------------ Kubernetes


def convert_kubernetes(export: Mapping[str, Any], *, environment: Environment = Environment.PRODUCTION, cluster: str = "cluster") -> Converted:
    """Convert ``kubectl get nodes,pods,services,ingresses -A -o json`` into assets and relationships."""
    out = Converted()
    items = export.get("items")
    if not isinstance(items, list):
        raise ImportConversionError("a kubectl export must be a List with an 'items' array")
    world = internet_asset(out, environment)

    def ref(kind: str, namespace: str | None, name: str) -> UUID:
        return asset_id("kubernetes", kind, f"{cluster}/{namespace or '-'}/{name}")

    nodes: dict[str, Asset] = {}
    pods: list[tuple[Asset, Mapping[str, Any]]] = []
    services: list[tuple[Asset, Mapping[str, Any], str]] = []
    service_by_name: dict[tuple[str, str], Asset] = {}
    for item in items:
        kind, meta = item.get("kind"), item.get("metadata", {})
        name, namespace = str(meta.get("name", "")), meta.get("namespace")
        if not name:
            continue
        tags = {**{f"label:{k}": v for k, v in list(_tags(meta.get("labels")).items())[:20]}, "k8s:cluster": cluster}
        if kind == "Node":
            nodes[name] = out.add_asset(Asset(asset_id=ref("node", None, name), name=f"node/{name}", asset_type=AssetType.KUBERNETES_NODE,
                                              environment=environment, provider="kubernetes", criticality=Criticality.HIGH, tags=tags))
        elif kind == "Pod":
            criticality, jewel = _classification(_tags(meta.get("annotations")))
            pods.append((out.add_asset(Asset(asset_id=ref("pod", namespace, name), name=f"{namespace}/{name}", asset_type=AssetType.KUBERNETES_WORKLOAD,
                                             environment=environment, provider="kubernetes", criticality=criticality, is_crown_jewel=jewel,
                                             tags={**tags, "k8s:namespace": str(namespace)})), item))
        elif kind == "Service":
            svc = out.add_asset(Asset(asset_id=ref("service", namespace, name), name=f"{namespace}/{name}", asset_type=AssetType.KUBERNETES_SERVICE,
                                      environment=environment, provider="kubernetes", criticality=Criticality.MEDIUM,
                                      tags={**tags, "k8s:namespace": str(namespace)}))
            services.append((svc, item, str(namespace)))
            service_by_name[(str(namespace), name)] = svc
    for pod, raw in pods:
        spec = raw.get("spec", {})
        node = nodes.get(str(spec.get("nodeName", "")))
        if node is not None:
            out.link(node, pod, RelationshipType.HOSTS)
            if _escapes_container(spec):
                out.link(pod, node, RelationshipType.CONTAINER_ESCAPE, via="privileged/hostPID/hostNetwork/hostPath")
        annotation = _tags(raw.get("metadata", {}).get("annotations")).get("eks.amazonaws.com/role-arn", "")
        role = annotation.rsplit("/", 1)[-1]
        if role:
            role_asset_id = asset_id("aws", "iam_role", role)
            role_asset = out.assets.get(role_asset_id) or out.add_asset(
                Asset(asset_id=role_asset_id, name=f"iam:{role}", asset_type=AssetType.IAM_ROLE, environment=environment,
                      provider="aws", criticality=Criticality.HIGH)
            )
            out.link(pod, role_asset, RelationshipType.IAM_ASSUME_ROLE, via="eks-irsa-annotation")
    for svc, raw, namespace in services:
        spec = raw.get("spec", {})
        selector = spec.get("selector") or {}
        if selector:
            for pod, praw in pods:
                meta = praw.get("metadata", {})
                labels = meta.get("labels") or {}
                if meta.get("namespace") == namespace and all(labels.get(k) == v for k, v in selector.items()):
                    out.link(svc, pod, RelationshipType.EXPOSES)
        if spec.get("type") in {"LoadBalancer", "NodePort"}:
            out.link(world, svc, RelationshipType.NETWORK_REACHABLE, via=f"service-type-{spec['type']}")
    for item in items:
        if item.get("kind") != "Ingress":
            continue
        namespace = str(item.get("metadata", {}).get("namespace", ""))
        for rule in item.get("spec", {}).get("rules", []):
            for path in (rule.get("http") or {}).get("paths", []):
                backend = (path.get("backend") or {}).get("service", {}).get("name")
                target = service_by_name.get((namespace, str(backend)))
                if target is not None:
                    out.link(world, target, RelationshipType.NETWORK_REACHABLE, via="ingress")
                else:
                    out.warnings.append(f"ingress {namespace}/{item.get('metadata', {}).get('name')}: backend service {backend!r} not in the export")
    return out


def _escapes_container(spec: Mapping[str, Any]) -> bool:
    if spec.get("hostPID") or spec.get("hostNetwork") or spec.get("hostIPC"):
        return True
    if any(v.get("hostPath") for v in spec.get("volumes", []) if isinstance(v, Mapping)):
        return True
    return any(
        (c.get("securityContext") or {}).get("privileged") is True
        for c in [*spec.get("containers", []), *spec.get("initContainers", [])]
        if isinstance(c, Mapping)
    )


# ---------------------------------------------------------------------------------------- bundles


def to_bundles(converted: Converted) -> list[InventoryBundle]:
    """Split into API-sized bundles ordered so each reference resolves: assets, relationships, findings."""
    assets = list(converted.assets.values())
    rels = list(converted.relationships.values())
    findings = converted.findings
    bundles: list[InventoryBundle] = []
    bundles += [InventoryBundle(assets=tuple(assets[i : i + MAX_ASSETS_PER_IMPORT])) for i in range(0, len(assets), MAX_ASSETS_PER_IMPORT)]
    bundles += [InventoryBundle(relationships=tuple(rels[i : i + MAX_RELATIONSHIPS_PER_IMPORT])) for i in range(0, len(rels), MAX_RELATIONSHIPS_PER_IMPORT)]
    bundles += [InventoryBundle(findings=tuple(findings[i : i + MAX_FINDINGS_PER_IMPORT])) for i in range(0, len(findings), MAX_FINDINGS_PER_IMPORT)]
    return bundles
