import { ApiClient, ApiClientError } from "./client";
import { UUID_PATTERN } from "../utils/telemetry";

export type MembershipRole = "viewer" | "operator";
export interface OrganizationProfile {
  organization_id: string; display_name: string; enabled: boolean; enforce_membership: boolean; version: number;
}
export interface OrganizationTeam { team_id: string; name: string; version: number; }
export interface OrganizationInvitation {
  invitation_id: string; team_id: string | null; role: MembershipRole;
  status: "pending" | "accepted" | "revoked" | "expired"; expires_at: string; version: number;
}
export interface OrganizationMember {
  member_id: string; subject: string; role: MembershipRole | "admin"; team_id: string | null; active: boolean; version: number;
}
export interface IssuedInvitation { invitation: OrganizationInvitation; token: string; }

const ROOT = "/api/v1/administration";
function identifier(value: string): string {
  if (!UUID_PATTERN.test(value)) throw new ApiClientError("Invalid administration identifier.", 0, "INVALID_ADMINISTRATION_ID", null);
  return value.toLowerCase();
}
function json(method: string, body: unknown): RequestInit {
  return { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
}

export class AdministrationApi {
  constructor(private readonly client: ApiClient) {}
  organization(): Promise<OrganizationProfile> { return this.client.request(`${ROOT}/organization`); }
  saveOrganization(profile: Pick<OrganizationProfile, "display_name" | "enabled" | "enforce_membership"> & { expected_version: number }): Promise<OrganizationProfile> {
    return this.client.request(`${ROOT}/organization`, json("PUT", profile));
  }
  teams(): Promise<{ items: OrganizationTeam[] }> { return this.client.request(`${ROOT}/teams`); }
  createTeam(name: string): Promise<OrganizationTeam> { return this.client.request(`${ROOT}/teams`, json("POST", { name })); }
  invitations(): Promise<{ items: OrganizationInvitation[] }> { return this.client.request(`${ROOT}/invitations`); }
  issueInvitation(body: { role: MembershipRole; team_id: string | null; expires_in_hours: number }): Promise<IssuedInvitation> {
    return this.client.request(`${ROOT}/invitations`, json("POST", body));
  }
  revokeInvitation(id: string, expected_version: number): Promise<OrganizationInvitation> {
    return this.client.request(`${ROOT}/invitations/${identifier(id)}/revoke`, json("POST", { expected_version }));
  }
  acceptInvitation(token: string): Promise<OrganizationMember> {
    return this.client.request(`${ROOT}/invitations/accept`, json("POST", { token }));
  }
  members(): Promise<{ items: OrganizationMember[] }> { return this.client.request(`${ROOT}/members`); }
  updateMember(id: string, body: { expected_version: number; active: boolean; role: MembershipRole }): Promise<OrganizationMember> {
    return this.client.request(`${ROOT}/members/${identifier(id)}`, json("PATCH", body));
  }
}
