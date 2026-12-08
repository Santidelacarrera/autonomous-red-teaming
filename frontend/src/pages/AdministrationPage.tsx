import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiClientError } from "../api/client";
import { AdministrationApi, type MembershipRole, type OrganizationInvitation, type OrganizationMember, type OrganizationProfile, type OrganizationTeam } from "../api/administration";
import { Panel } from "../components/Panel";
import { ErrorState, LoadingState } from "../components/States";

interface Props { readonly api: AdministrationApi; readonly onStepUp?: () => void; }

export function AdministrationPage({ api, onStepUp }: Props) {
  const [context, setContext] = useState({ api, generation: 0 });
  if (context.api !== api) setContext({ api, generation: context.generation + 1 });
  return <AdministrationForm key={context.generation} api={api} onStepUp={onStepUp} />;
}

function AdministrationForm({ api, onStepUp }: Props) {
  const [profile, setProfile] = useState<OrganizationProfile | null>(null);
  const [displayName, setDisplayName] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [enforceMembership, setEnforceMembership] = useState(false);
  const [teams, setTeams] = useState<OrganizationTeam[]>([]);
  const [invitations, setInvitations] = useState<OrganizationInvitation[]>([]);
  const [members, setMembers] = useState<OrganizationMember[]>([]);
  const [teamName, setTeamName] = useState("");
  const [role, setRole] = useState<MembershipRole>("viewer");
  const [teamId, setTeamId] = useState("");
  const [hours, setHours] = useState("24");
  const [token, setToken] = useState<string | null>(null);
  const [revealed, setRevealed] = useState(false);
  const [loading, setLoading] = useState(true);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const active = useRef(true);
  const pending = useRef(false);
  const generation = useRef(0);

  const clearToken = () => { setToken(null); setRevealed(false); };
  const reload = async () => {
    if (!active.current) return;
    const mine = ++generation.current;
    setLoading(true);
    try {
      const [organization, teamPage, invitationPage, memberPage] = await Promise.all([
        api.organization().catch((reason: unknown) => { if (reason instanceof ApiClientError && reason.status === 404) return null; throw reason; }),
        api.teams(), api.invitations(), api.members(),
      ]);
      if (!active.current || mine !== generation.current) return;
      setProfile(organization); setDisplayName(organization?.display_name ?? "");
      setEnabled(organization?.enabled ?? true); setEnforceMembership(organization?.enforce_membership ?? false);
      setTeams(teamPage.items); setInvitations(invitationPage.items); setMembers(memberPage.items);
      setReady(true);
    } finally { if (active.current && mine === generation.current) setLoading(false); }
  };
  useEffect(() => {
    active.current = true;
    void Promise.resolve().then(reload).catch((reason: unknown) => { if (active.current) { setError(reason); setReady(false); } });
    return () => { active.current = false; };
  // The form is remounted whenever the API context changes.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  const perform = async <T,>(action: () => Promise<T>, message: string): Promise<T | undefined> => {
    if (pending.current || !ready) return undefined;
    pending.current = true; setBusy(true); setError(null); setNotice(null); clearToken();
    try {
      const result = await action();
      if (!active.current) return undefined;
      setNotice(message);
      try { await reload(); }
      catch (reason: unknown) { if (active.current) { setReady(false); setError(reason); setNotice(`${message} Refresh the current state before making another change.`); } }
      return active.current ? result : undefined;
    } catch (reason: unknown) {
      if (!active.current) return undefined;
      if (reason instanceof ApiClientError && reason.status === 409) {
        try { await reload(); } catch { if (active.current) setReady(false); }
      }
      if (reason instanceof ApiClientError && (reason.status === 0 || reason.status >= 500 || reason.code === "INVALID_API_RESPONSE")) {
        setReady(false);
        setNotice("The result could not be confirmed. Refresh before retrying; a change may already have been saved.");
      }
      if (active.current) setError(reason);
      return undefined;
    } finally { pending.current = false; if (active.current) setBusy(false); }
  };
  const refresh = async () => {
    if (busy) return;
    clearToken(); setError(null); setNotice(null);
    try { await reload(); } catch (reason: unknown) { if (active.current) { setReady(false); setError(reason); } }
  };
  const saveProfile = (event: FormEvent) => {
    event.preventDefault();
    void perform(() => api.saveOrganization({ display_name: displayName.trim(), enabled, enforce_membership: enforceMembership, expected_version: profile?.version ?? 0 }), "Organization settings saved. Sign out and sign in again to refresh verified access.");
  };
  const createTeam = async (event: FormEvent) => {
    event.preventDefault();
    const result = await perform(() => api.createTeam(teamName.trim()), "Team created.");
    if (result && active.current) setTeamName("");
  };
  const invite = async (event: FormEvent) => {
    event.preventDefault();
    const result = await perform(() => api.issueInvitation({ role, team_id: teamId || null, expires_in_hours: Number(hours) }), "Invitation created. Share its one-time token privately.");
    if (result && active.current) { setToken(result.token); setRevealed(false); }
  };
  const disabled = busy || loading || !ready;
  return <>
    <Panel title="Organization administration" eyebrow="YOUR ORGANIZATION · EXPLICIT CHANGES" className="administration">
      <div className="inventory-import">
        <p>Manage organization settings, teams and invitations. Membership can restrict access; it cannot grant permissions beyond your identity provider. This does not create users in that provider.</p>
        <button className="secondary-button" disabled={busy || loading} onClick={() => void refresh()}>Refresh administration</button>
        {loading ? <LoadingState /> : null}
        {error ? <ErrorState error={error} /> : null}
        {error instanceof ApiClientError && error.code === "MFA_REQUIRED" && onStepUp ? <button className="secondary-button" onClick={onStepUp}>Authenticate with MFA</button> : null}
        {notice ? <p role="status" className="state">{notice}</p> : null}
        <form onSubmit={saveProfile}>
          <fieldset disabled={disabled}>
            <label htmlFor="organization-name">Organization display name</label>
            <input id="organization-name" required maxLength={120} value={displayName} onChange={(event) => setDisplayName(event.target.value)} />
            <label><input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> Organization enabled</label>
            <label><input type="checkbox" checked={enforceMembership} onChange={(event) => setEnforceMembership(event.target.checked)} /> Require active membership for tenant actions</label>
            <p>Organization administrators retain recovery access to these settings. Existing identity-provider roles remain the permission ceiling.</p>
            <button type="submit" className="primary-button" disabled={!displayName.trim()}>Save organization settings</button>
          </fieldset>
        </form>
      </div>
    </Panel>
    <Panel title="Teams" eyebrow="ORGANIZATION MEMBERSHIP" className="administration">
      <div className="inventory-import">
        <form onSubmit={(event) => void createTeam(event)}><fieldset disabled={disabled || !profile}>
          <label htmlFor="team-name">Team name</label><input id="team-name" required maxLength={120} value={teamName} onChange={(event) => setTeamName(event.target.value)} />
          <button type="submit" className="secondary-button" disabled={!teamName.trim()}>Create team</button>
        </fieldset></form>
        <ul aria-label="Organization teams">{teams.map((team) => <li key={team.team_id}>{team.name}</li>)}</ul>
        {ready && !teams.length ? <p>No teams yet.</p> : null}
      </div>
    </Panel>
    <Panel title="Invitations" eyebrow="ONE-TIME TOKEN · NO EMAIL SENT" className="administration">
      <div className="inventory-import">
        <p>If creation times out, refresh the list before trying again. Tokens cannot be retrieved later; revoke an unwanted pending invitation before replacing it.</p>
        <form onSubmit={(event) => void invite(event)}><fieldset disabled={disabled || !profile}>
          <label htmlFor="invitation-role">Invitation membership role</label><select id="invitation-role" value={role} onChange={(event) => setRole(event.target.value as MembershipRole)}><option value="viewer">Viewer</option><option value="operator">Operator</option></select>
          <label htmlFor="invitation-team">Invitation team</label><select id="invitation-team" value={teamId} onChange={(event) => setTeamId(event.target.value)}><option value="">No team</option>{teams.map((team) => <option key={team.team_id} value={team.team_id}>{team.name}</option>)}</select>
          <label htmlFor="invitation-hours">Invitation validity (hours)</label><input id="invitation-hours" type="number" required min="1" max="168" step="1" value={hours} onChange={(event) => setHours(event.target.value)} />
          <button type="submit" className="secondary-button">Create invitation</button>
        </fieldset></form>
        {token ? <div role="region" aria-label="New invitation token"><p>Shown only for this creation. Share privately with a person already authorized to sign in to this organization; no email was sent. They can open Accept invitation and paste it. Refreshing or leaving clears this copy.</p><input aria-label="One-time invitation token" type={revealed ? "text" : "password"} value={token} readOnly autoComplete="off" spellCheck={false} /><button className="secondary-button" onClick={() => setRevealed(!revealed)}>{revealed ? "Hide invitation token" : "Show invitation token"}</button><button className="secondary-button" onClick={clearToken}>Dismiss invitation token</button></div> : null}
        <div className="table-wrap"><table aria-label="Organization invitations"><thead><tr><th>Invitation</th><th>Role</th><th>Status</th><th>Expires</th><th>Action</th></tr></thead><tbody>{invitations.map((invitation) => <tr key={invitation.invitation_id}><td><code>{invitation.invitation_id}</code></td><td>{invitation.role}</td><td>{invitation.status}</td><td>{invitation.expires_at}</td><td>{invitation.status === "pending" ? <button className="secondary-button" disabled={disabled} onClick={() => void perform(() => api.revokeInvitation(invitation.invitation_id, invitation.version), "Invitation revoked.")}>Revoke invitation {invitation.invitation_id.slice(0, 8)}</button> : "—"}</td></tr>)}</tbody></table></div>
      </div>
    </Panel>
    <Panel title="Members" eyebrow="ACCESS REMAINS LIMITED BY VERIFIED IDENTITY" className="administration">
      <div className="inventory-import">{members.map((member) => <MemberEditor key={`${member.member_id}:${member.version}`} member={member} disabled={disabled} onSave={(next) => void perform(() => api.updateMember(member.member_id, { ...next, expected_version: member.version }), "Membership saved.")} />)}{ready && !members.length ? <p>No membership records yet.</p> : null}</div>
    </Panel>
  </>;
}

function MemberEditor({ member, disabled, onSave }: { readonly member: OrganizationMember; readonly disabled: boolean; readonly onSave: (next: { role: MembershipRole; active: boolean }) => void }) {
  const [role, setRole] = useState<MembershipRole>(member.role === "operator" ? "operator" : "viewer");
  const [active, setActive] = useState(member.active);
  if (member.role === "admin") return <p>{member.subject} · administrator · managed through the identity provider</p>;
  return <form aria-label={`Membership for ${member.subject}`} onSubmit={(event) => { event.preventDefault(); onSave({ role, active }); }}><fieldset disabled={disabled}><legend>{member.subject}</legend><label>Membership role<select value={role} onChange={(event) => setRole(event.target.value as MembershipRole)}><option value="viewer">Viewer</option><option value="operator">Operator</option></select></label><label><input type="checkbox" checked={active} onChange={(event) => setActive(event.target.checked)} /> Membership active</label><button type="submit" className="secondary-button">Save membership</button></fieldset></form>;
}

export function InvitationAcceptancePage({ api, onStepUp }: Props) {
  const [context, setContext] = useState({ api, generation: 0 });
  if (context.api !== api) setContext({ api, generation: context.generation + 1 });
  return <InvitationAcceptanceForm key={context.generation} api={api} onStepUp={onStepUp} />;
}

function InvitationAcceptanceForm({ api, onStepUp }: Props) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [accepted, setAccepted] = useState(false);
  const pending = useRef(false);
  const active = useRef(true);
  useEffect(() => { active.current = true; return () => { active.current = false; }; }, []);
  const accept = async (event: FormEvent) => {
    event.preventDefault(); if (pending.current || !token.trim()) return;
    pending.current = true; setBusy(true); setError(null);
    const submitted = token.trim(); setToken("");
    try { await api.acceptInvitation(submitted); if (active.current) setAccepted(true); }
    catch (reason: unknown) { if (active.current) setError(reason); }
    finally { pending.current = false; if (active.current) setBusy(false); }
  };
  return <Panel title="Accept invitation" eyebrow="SIGNED-IN ORGANIZATION ONLY" className="administration"><div className="inventory-import"><p>Paste a token shared privately by your organization administrator. Acceptance records membership for your signed-in identity. It does not create an identity-provider account or grant roles beyond that provider.</p>{accepted ? <p role="status" className="state">Invitation accepted. Membership is recorded; identity-provider permissions still apply. Sign out and sign in again to refresh verified access.</p> : <form onSubmit={(event) => void accept(event)}><label htmlFor="accept-invitation-token">Invitation token</label><input id="accept-invitation-token" type="password" value={token} maxLength={512} required autoComplete="off" spellCheck={false} disabled={busy} onChange={(event) => setToken(event.target.value)} /><button type="submit" className="primary-button" disabled={busy || !token.trim()}>{busy ? "Accepting invitation…" : "Accept invitation for signed-in identity"}</button></form>}{error ? <ErrorState error={error} /> : null}{error instanceof ApiClientError && error.code === "MFA_REQUIRED" && onStepUp ? <button className="secondary-button" onClick={onStepUp}>Authenticate with MFA</button> : null}</div></Panel>;
}
