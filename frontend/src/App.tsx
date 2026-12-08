import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiClient, ApiClientError } from "./api/client";
import { SimulationApi } from "./api/simulations";
import { OperationsApi } from "./api/operations";
import { AdministrationApi } from "./api/administration";
import { AutomationApi } from "./api/automation";
import { BillingApi } from "./api/billing";
import { AutomationPage } from "./pages/AutomationPage";
import { AdministrationPage, InvitationAcceptancePage } from "./pages/AdministrationPage";
import { OperationsOverview, OperationsPage } from "./pages/OperationsPage";
import type { Page, SimulationRun, SimulationStatus } from "./api/types";
import { AuthProvider } from "./auth/AuthProvider";
import { createBrowserOidcAdapter, readOidcConfig } from "./auth/oidc";
import { SessionExpiryNotice } from "./auth/SessionExpiryNotice";
import { useAuth } from "./auth/useAuth";
import { AppShell, type AppView } from "./components/AppShell";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ErrorState } from "./components/States";
import { DashboardPage } from "./pages/DashboardPage";
import { GovernancePage } from "./pages/GovernancePage";
import { LoginPage } from "./pages/LoginPage";
import { NewSimulationPage } from "./pages/NewSimulationPage";
import { MeshPage } from "./pages/MeshPage";
import { PrioritiesPage } from "./pages/PrioritiesPage";
import { SecurityPage } from "./pages/SecurityPage";
import { SimulationDetailPage } from "./pages/SimulationDetailPage";
import { SimulationListPage } from "./pages/SimulationListPage";
import { UUID_PATTERN } from "./utils/telemetry";

interface Route { readonly view: AppView; readonly runId?: string; readonly incidentId?: string; }
const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

// Development builds sign in with the local dev identity; every other build needs the OIDC issuer/client id baked in at build time.
const developmentAuth = (import.meta.env.VITE_AUTH_MODE ?? (import.meta.env.DEV ? "development" : "oidc")) === "development";
const oidcConfig = developmentAuth ? null : readOidcConfig(import.meta.env, window.location.origin);
const oidcAdapter = oidcConfig ? createBrowserOidcAdapter(oidcConfig) : undefined;

export default function App() {
  return <AuthProvider oidcAdapter={oidcAdapter}><ProtectedApplication /></AuthProvider>;
}

function ProtectedApplication() {
  const auth = useAuth();
  const [credential, setCredential] = useState({ token: auth.token, generation: 0 });
  if (credential.token !== auth.token) setCredential({ token: auth.token, generation: credential.generation + 1 });
  if (!auth.authenticated || !auth.identity) return <LoginPage />;
  return <CommandCenter key={JSON.stringify([credential.generation, auth.identity.issuer, auth.identity.organization_id, auth.identity.subject])} />;
}

function CommandCenter() {
  const auth = useAuth();
  const identity = auth.identity;
  if (!identity) throw new Error("Authenticated application requires an identity");
  const [lastRequestId, setLastRequestId] = useState<string | null>(null);
  const [apiStatus, setApiStatus] = useState<"checking" | "online" | "offline">("checking");
  const [route, setRoute] = useState<Route>(readRoute);
  const [page, setPage] = useState<Page<SimulationRun> | null>(null);
  const [status, setStatus] = useState<SimulationStatus | "">("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const api = useMemo(() => new SimulationApi(new ApiClient(apiBaseUrl, () => auth.token, setLastRequestId, auth.expire)), [auth.token, auth.expire]);
  const operationsApi = useMemo(() => new OperationsApi(new ApiClient(apiBaseUrl, () => auth.token, setLastRequestId, auth.expire)), [auth.token, auth.expire]);
  const administrationApi = useMemo(() => new AdministrationApi(new ApiClient(apiBaseUrl, () => auth.token, setLastRequestId, auth.expire)), [auth.token, auth.expire]);
  const automationApi = useMemo(() => new AutomationApi(new ApiClient(apiBaseUrl, () => auth.token, setLastRequestId, auth.expire)), [auth.token, auth.expire]);
  const billingApi = useMemo(() => new BillingApi(new ApiClient(apiBaseUrl, () => auth.token, setLastRequestId, auth.expire)), [auth.token, auth.expire]);
  const navigate = useCallback((view: Exclude<AppView, "detail">) => { window.location.hash = view === "dashboard" ? "/" : `/${view}`; }, []);
  const openRun = useCallback((runId: string) => { window.location.hash = `/simulations/${runId}`; }, []);
  const openIncident = useCallback((incidentId: string | null) => {
    if (incidentId !== null && !UUID_PATTERN.test(incidentId)) return;
    window.location.hash = incidentId ? `/operations/${incidentId.toLowerCase()}` : "/operations";
  }, []);
  // Only the latest request may update the list: filter/page changes and route entry can overlap and resolve out of order.
  const requestSeq = useRef(0);
  const statusRef = useRef<SimulationStatus | "">("");
  const loadRuns = useCallback(async (offset = 0, nextStatus = statusRef.current) => {
    const mine = ++requestSeq.current;
    setLoading(true);
    try {
      const result = await api.list(20, offset, nextStatus || undefined);
      if (mine === requestSeq.current) { setPage(result); setError(null); }
    } catch (reason: unknown) {
      if (mine === requestSeq.current) setError(reason);
    } finally {
      if (mine === requestSeq.current) setLoading(false);
    }
  }, [api]);
  useEffect(() => { const updateRoute = () => setRoute(readRoute()); window.addEventListener("hashchange", updateRoute); return () => window.removeEventListener("hashchange", updateRoute); }, []);
  useEffect(() => { void fetch(`${apiBaseUrl}/health`).then((response) => setApiStatus(response.ok ? "online" : "offline")).catch(() => setApiStatus("offline")); }, []);
  useEffect(() => { if (route.view === "dashboard" || route.view === "simulations") void Promise.resolve().then(() => loadRuns(0, route.view === "dashboard" ? "" : statusRef.current)); }, [route.view, loadRuns]);
  // Only offered when an OIDC adapter can actually re-authenticate with MFA.
  const onStepUp = auth.oidcProviderName ? () => void auth.loginOidc({ stepUp: true }) : undefined;
  const canCreate = auth.hasPermission("simulation:create");
  const canApprove = auth.hasPermission("simulation:approve") && auth.hasPermission("simulation:reject");
  const canCancel = auth.hasPermission("simulation:cancel");
  const canReadAudit = auth.hasPermission("audit:read");
  const canReadRisk = auth.hasPermission("risk:read");
  const canAdmin = auth.hasPermission("security:admin");
  const selectStatus = (nextStatus: SimulationStatus | "") => { statusRef.current = nextStatus; setStatus(nextStatus); void loadRuns(0, nextStatus); };
  let content: React.ReactNode;
  if (route.view === "dashboard") content = <DashboardPage page={page} loading={loading} error={error} onSelect={openRun} onViewAll={() => navigate("simulations")} onCreate={() => navigate("new-simulation")} canCreate={canCreate} api={canReadRisk ? api : undefined} />;
  else if (route.view === "simulations") content = <SimulationListPage page={page} status={status} loading={loading} error={error} onStatus={selectStatus} onRefresh={() => void loadRuns(page?.offset ?? 0)} onSelect={openRun} onPageChange={(offset) => void loadRuns(offset)} onCreate={() => navigate("new-simulation")} canCreate={canCreate} />;
  else if (route.view === "new-simulation") content = canCreate ? <NewSimulationPage api={api} canCreate onCreated={openRun} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "priorities") content = auth.hasPermission("inventory:read") ? <PrioritiesPage api={api} canWrite={auth.hasPermission("inventory:write")} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "operations") content = auth.hasPermission("incident:read") ? <OperationsPage api={operationsApi} canIngest={auth.hasPermission("telemetry:ingest")} canManage={auth.hasPermission("incident:manage")} canRun={auth.hasPermission("playbook:run")} onStepUp={onStepUp} selectedIncidentId={route.incidentId ?? null} onSelectIncident={openIncident} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "mesh") content = auth.hasPermission("mesh:read") ? <MeshPage api={api} canOperate={auth.hasPermission("mesh:operate")} onStepUp={onStepUp} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "security") content = canAdmin ? <SecurityPage api={api} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "governance") content = auth.hasPermission("compliance:read") || auth.hasPermission("billing:read") ? <GovernancePage api={api} canCompliance={auth.hasPermission("compliance:read")} canBilling={auth.hasPermission("billing:read")} billingApi={billingApi} canManageBilling={canAdmin} onStepUp={onStepUp} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "administration") content = auth.hasPermission("organization:manage") ? <AdministrationPage api={administrationApi} onStepUp={onStepUp} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "automation") content = auth.hasPermission("simulation:read") ? <AutomationPage api={automationApi} canCreate={canCreate} canNotify={canAdmin} onStepUp={onStepUp} /> : <ErrorState error={new ApiClientError("Forbidden", 403, "FORBIDDEN", lastRequestId)} />;
  else if (route.view === "join") content = <InvitationAcceptancePage api={administrationApi} onStepUp={onStepUp} />;
  else content = <SimulationDetailPage key={route.runId} api={api} runId={route.runId ?? ""} canApprove={canApprove} onStepUp={onStepUp} canCancel={canCancel} canReadAudit={canReadAudit} canReadRisk={canReadRisk} canRead={auth.hasPermission} onBack={() => navigate("simulations")} />;
  return <AppShell view={route.view} apiStatus={apiStatus} lastRequestId={lastRequestId} onNavigate={navigate} identity={identity} onLogout={() => void auth.logout()}><SessionExpiryNotice token={auth.token} /><ErrorBoundary key={route.view + (route.runId ?? "")}>{content}{route.view === "dashboard" && auth.hasPermission("incident:read") ? <OperationsOverview api={operationsApi} /> : null}</ErrorBoundary></AppShell>;
}

function readRoute(): Route {
  const path = window.location.hash.replace(/^#/, "") || "/";
  const detail = path.match(/^\/simulations\/([0-9a-f-]{36})$/i);
  if (detail) return { view: "detail", runId: detail[1] };
  if (path === "/simulations") return { view: "simulations" };
  if (path === "/new-simulation") return { view: "new-simulation" };
  if (path === "/security") return { view: "security" };
  if (path === "/governance") return { view: "governance" };
  if (path === "/administration") return { view: "administration" };
  if (path === "/automation") return { view: "automation" };
  if (path === "/join") return { view: "join" };
  if (path === "/priorities") return { view: "priorities" };
  if (path === "/mesh") return { view: "mesh" };
  if (path === "/operations") return { view: "operations" };
  const incidentId = path.startsWith("/operations/") ? path.slice("/operations/".length) : "";
  if (UUID_PATTERN.test(incidentId)) return { view: "operations", incidentId: incidentId.toLowerCase() };
  return { view: "dashboard" };
}
