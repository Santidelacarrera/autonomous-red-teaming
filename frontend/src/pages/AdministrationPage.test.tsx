import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClientError } from "../api/client";
import type { AdministrationApi, MembershipRole, OrganizationInvitation, OrganizationMember, OrganizationProfile, OrganizationTeam } from "../api/administration";
import { AdministrationPage, InvitationAcceptancePage } from "./AdministrationPage";

const teamId = "00000000-0000-4000-8000-000000000001";
const inviteId = "00000000-0000-4000-8000-000000000002";
const memberId = "00000000-0000-4000-8000-000000000003";
const token = "fixture_private_" + "x".repeat(27);
const initial: OrganizationProfile = { organization_id: "acme", display_name: "Acme organization", enabled: true, enforce_membership: false, version: 3 };
const invite: OrganizationInvitation = { invitation_id: inviteId, team_id: teamId, role: "viewer", status: "pending", expires_at: "2026-12-08T00:00:00Z", version: 1 };
const member: OrganizationMember = { member_id: memberId, subject: "member-opaque", role: "viewer", team_id: teamId, active: true, version: 2 };

function setup(overrides: Record<string, unknown> = {}) {
  let profile = initial;
  const teams: OrganizationTeam[] = [{ team_id: teamId, name: "Platform team", version: 1 }];
  const invitations: OrganizationInvitation[] = [];
  const methods = {
    organization: vi.fn(async () => profile),
    saveOrganization: vi.fn(async (body: Pick<OrganizationProfile, "display_name" | "enabled" | "enforce_membership"> & { expected_version: number }) => {
      profile = { organization_id: "acme", display_name: body.display_name, enabled: body.enabled, enforce_membership: body.enforce_membership, version: body.expected_version + 1 }; return profile;
    }),
    teams: vi.fn(async () => ({ items: [...teams] })),
    createTeam: vi.fn(async (name: string) => { const team = { team_id: "00000000-0000-4000-8000-000000000004", name, version: 1 }; teams.push(team); return team; }),
    invitations: vi.fn(async () => ({ items: [...invitations] })),
    issueInvitation: vi.fn(async (body: { role: MembershipRole; team_id: string | null; expires_in_hours: number }) => { const invitation = { ...invite, role: body.role, team_id: body.team_id }; invitations.push(invitation); return { invitation, token }; }),
    revokeInvitation: vi.fn(async () => ({ ...invite, status: "revoked" as const, version: 2 })),
    members: vi.fn(async () => ({ items: [member] })),
    updateMember: vi.fn(async () => ({ ...member, role: "operator" as const, version: 3 })),
    acceptInvitation: vi.fn(async () => member),
    ...overrides,
  };
  return { methods, api: methods as unknown as AdministrationApi };
}
async function ready() { await waitFor(() => expect(screen.getByRole("button", { name: "Save organization settings" })).toBeEnabled()); }
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Organization administration", () => {
  it("does not start deferred administration reads after the form is abandoned", async () => {
    const { api, methods } = setup();
    const view = render(<AdministrationPage api={api} />); view.unmount();
    await act(async () => { await Promise.resolve(); });
    expect(methods.organization).not.toHaveBeenCalled(); expect(methods.members).not.toHaveBeenCalled();
  });

  it("saves policy changes with the current version and keeps the identity permission ceiling explicit", async () => {
    const { api, methods } = setup(); render(<AdministrationPage api={api} />); await ready();
    fireEvent.change(screen.getByLabelText("Organization display name"), { target: { value: "Updated organization" } });
    fireEvent.click(screen.getByLabelText("Require active membership for tenant actions"));
    fireEvent.click(screen.getByRole("button", { name: "Save organization settings" }));
    await screen.findByText(/Organization settings saved\./);
    expect(methods.saveOrganization).toHaveBeenCalledExactlyOnceWith({ display_name: "Updated organization", enabled: true, enforce_membership: true, expected_version: 3 });
    expect(screen.getByText(/cannot grant permissions beyond your identity provider/)).toBeInTheDocument();
  });

  it("creates an absent organization profile using version zero", async () => {
    const { api, methods } = setup({ organization: vi.fn().mockRejectedValue(new ApiClientError("Missing organization", 404, "ORGANIZATION_NOT_FOUND", null)) });
    render(<AdministrationPage api={api} />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh administration" })).toBeEnabled());
    fireEvent.change(screen.getByLabelText("Organization display name"), { target: { value: "New organization" } });
    await ready();
    fireEvent.click(screen.getByRole("button", { name: "Save organization settings" }));
    await waitFor(() => expect(methods.saveOrganization).toHaveBeenCalledWith({ display_name: "New organization", enabled: true, enforce_membership: false, expected_version: 0 }));
  });

  it("creates a team then refreshes the organization-owned list", async () => {
    const { api, methods } = setup(); render(<AdministrationPage api={api} />); await ready();
    fireEvent.change(screen.getByLabelText("Team name"), { target: { value: "Response team" } });
    fireEvent.click(screen.getByRole("button", { name: "Create team" }));
    await screen.findByText("Team created.");
    expect(methods.createTeam).toHaveBeenCalledExactlyOnceWith("Response team");
    expect(await screen.findByRole("list", { name: "Organization teams" })).toHaveTextContent("Response team");
  });

  it("shows a newly issued token in memory only and clears it before revoking", async () => {
    const storage = vi.spyOn(Storage.prototype, "setItem");
    const { api, methods } = setup(); render(<AdministrationPage api={api} />); await ready();
    fireEvent.change(screen.getByLabelText("Invitation membership role"), { target: { value: "operator" } });
    fireEvent.change(screen.getByLabelText("Invitation team"), { target: { value: teamId } });
    fireEvent.change(screen.getByLabelText("Invitation validity (hours)"), { target: { value: "48" } });
    fireEvent.click(screen.getByRole("button", { name: "Create invitation" }));
    const secret = await screen.findByLabelText("One-time invitation token");
    expect(secret).toHaveValue(token); expect(secret).toHaveAttribute("type", "password");
    expect(methods.issueInvitation).toHaveBeenCalledExactlyOnceWith({ role: "operator", team_id: teamId, expires_in_hours: 48 });
    expect(window.location.href).not.toContain(token); expect(storage).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: `Revoke invitation ${inviteId.slice(0, 8)}` }));
    await screen.findByText("Invitation revoked.");
    expect(methods.revokeInvitation).toHaveBeenCalledExactlyOnceWith(inviteId, 1);
    expect(screen.queryByLabelText("One-time invitation token")).not.toBeInTheDocument();
    storage.mockRestore();
  });

  it("clears private state when API context changes and ignores an old token response", async () => {
    let finish!: (value: { invitation: OrganizationInvitation; token: string }) => void;
    const first = setup({ issueInvitation: vi.fn().mockReturnValue(new Promise((resolve) => { finish = resolve; })) });
    const second = setup();
    const view = render(<AdministrationPage api={first.api} />); await ready();
    fireEvent.click(screen.getByRole("button", { name: "Create invitation" }));
    view.rerender(<AdministrationPage api={second.api} />); await ready();
    await act(async () => finish({ invitation: invite, token }));
    expect(screen.queryByLabelText("One-time invitation token")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create invitation" })).toBeEnabled();
    view.rerender(<AdministrationPage api={first.api} />); await ready();
    expect(screen.queryByLabelText("One-time invitation token")).not.toBeInTheDocument();
  });

  it("refreshes a version conflict without retrying the mutation", async () => {
    const { api, methods } = setup({ saveOrganization: vi.fn().mockRejectedValue(new ApiClientError("Organization changed; reload before retrying", 409, "CONTROL_PLANE_CONFLICT", "conflict-id")) });
    render(<AdministrationPage api={api} />); await ready();
    fireEvent.click(screen.getByRole("button", { name: "Save organization settings" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Organization changed");
    expect(methods.saveOrganization).toHaveBeenCalledOnce(); expect(methods.organization).toHaveBeenCalledTimes(2);
  });

  it("requires an explicit refresh after an ambiguous write instead of retrying it", async () => {
    const { api, methods } = setup({ issueInvitation: vi.fn().mockRejectedValue(new ApiClientError("Request timed out", 0, "REQUEST_TIMEOUT", null)) });
    render(<AdministrationPage api={api} />); await ready();
    fireEvent.click(screen.getByRole("button", { name: "Create invitation" }));
    expect(await screen.findByRole("status")).toHaveTextContent("a change may already have been saved");
    expect(screen.getByRole("button", { name: "Create invitation" })).toBeDisabled();
    expect(methods.issueInvitation).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByRole("button", { name: "Refresh administration" }));
    await ready(); expect(screen.getByRole("button", { name: "Create invitation" })).toBeEnabled();
    expect(methods.issueInvitation).toHaveBeenCalledOnce();
  });

  it("updates member state with CAS while leaving administrator rows read-only", async () => {
    const administrator: OrganizationMember = { ...member, member_id: teamId, subject: "organization-owner", role: "admin" };
    const { api, methods } = setup({ members: vi.fn().mockResolvedValue({ items: [member, administrator] }) });
    render(<AdministrationPage api={api} />); await ready();
    fireEvent.change(screen.getByLabelText("Membership role"), { target: { value: "operator" } });
    fireEvent.click(screen.getByLabelText("Membership active"));
    fireEvent.click(screen.getByRole("button", { name: "Save membership" }));
    await screen.findByText("Membership saved.");
    expect(methods.updateMember).toHaveBeenCalledExactlyOnceWith(memberId, { expected_version: 2, role: "operator", active: false });
    expect(screen.getByText(/organization-owner · administrator/)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Save membership" })).toHaveLength(1);
  });
});

describe("Invitation acceptance", () => {
  it("offers configured MFA after a denied acceptance without retrying or retaining the token", async () => {
    const { api, methods } = setup({ acceptInvitation: vi.fn().mockRejectedValue(new ApiClientError("Step-up required", 403, "MFA_REQUIRED", "mfa-fixture")) });
    const onStepUp = vi.fn(); render(<InvitationAcceptancePage api={api} onStepUp={onStepUp} />);
    fireEvent.change(screen.getByLabelText("Invitation token"), { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "Accept invitation for signed-in identity" }));
    fireEvent.click(await screen.findByRole("button", { name: "Authenticate with MFA" }));
    expect(onStepUp).toHaveBeenCalledOnce(); expect(methods.acceptInvitation).toHaveBeenCalledOnce();
    expect(screen.getByLabelText("Invitation token")).toHaveValue("");
  });

  it("submits only the entered token and clears it before waiting for acceptance", async () => {
    let finish!: (value: OrganizationMember) => void;
    const { api, methods } = setup({ acceptInvitation: vi.fn().mockReturnValue(new Promise((resolve) => { finish = resolve; })) });
    render(<InvitationAcceptancePage api={api} />);
    fireEvent.change(screen.getByLabelText("Invitation token"), { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "Accept invitation for signed-in identity" }));
    expect(screen.getByLabelText("Invitation token")).toHaveValue("");
    expect(methods.acceptInvitation).toHaveBeenCalledExactlyOnceWith(token);
    await act(async () => finish(member));
    expect(await screen.findByRole("status")).toHaveTextContent("identity-provider permissions still apply");
  });

  it("does not retain the entered token or a late acceptance across API changes", async () => {
    let finish!: (value: OrganizationMember) => void;
    const first = setup({ acceptInvitation: vi.fn().mockReturnValue(new Promise((resolve) => { finish = resolve; })) });
    const second = setup();
    const view = render(<InvitationAcceptancePage api={first.api} />);
    fireEvent.change(screen.getByLabelText("Invitation token"), { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "Accept invitation for signed-in identity" }));
    view.rerender(<InvitationAcceptancePage api={second.api} />);
    await act(async () => finish(member));
    expect(screen.getByLabelText("Invitation token")).toHaveValue("");
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(second.methods.acceptInvitation).not.toHaveBeenCalled();
  });
});
