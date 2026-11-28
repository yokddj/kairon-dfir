import { Suspense, lazy } from "react";
import { useQuery } from "@tanstack/react-query";
import { Navigate, Route, Routes, useLocation, useParams } from "react-router-dom";
import { artifactTypeSearchValues } from "./lib/artifactRegistry";
import { api } from "./api/client";
import Layout from "./components/Layout";
import NoActiveCaseState from "./components/NoActiveCaseState";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { MemoryCapabilityGate } from "./components/MemoryCapabilityGate";
import { MemoryWorkspace } from "./components/MemoryWorkspace";
import { ActiveCaseProvider } from "./context/ActiveCaseContext";
import { useActiveCase } from "./context/ActiveCaseContext";
import { AuthProvider } from "./context/AuthContext";
import { NotificationsProvider } from "./context/NotificationsContext";
import { TimeRangeProvider } from "./context/TimeRangeContext";
import { TimezoneProvider } from "./context/TimezoneContext";

const LoginPage = lazy(() => import("./pages/LoginPage"));
const SetupWizardPage = lazy(() => import("./pages/SetupWizardPage"));
const AdminUsersPage = lazy(() => import("./pages/AdminUsersPage"));
const ServiceTokensPage = lazy(() => import("./pages/ServiceTokensPage"));
const AiSettingsPage = lazy(() => import("./pages/AiSettingsPage"));
const S3SettingsPage = lazy(() => import("./pages/S3SettingsPage"));
const AzureBlobSettingsPage = lazy(() => import("./pages/AzureBlobSettingsPage"));
const ChangePasswordPage = lazy(() => import("./pages/ChangePasswordPage"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const Cases = lazy(() => import("./pages/Cases"));
const CaseDetail = lazy(() => import("./pages/CaseDetail"));
const CaseOverviewPage = lazy(() => import("./pages/CaseOverviewPage"));
const CaseHostsPage = lazy(() => import("./pages/CaseHostsPage"));
const HostInformationPage = lazy(() => import("./pages/HostInformationPage"));
const LateralMovementPage = lazy(() => import("./pages/LateralMovementPage"));
const CaseProcessGraphPage = lazy(() => import("./pages/CaseProcessGraphPage"));
const CommandHistoryPage = lazy(() => import("./pages/CommandHistoryPage"));
const FseventsPage = lazy(() => import("./pages/FseventsPage"));
const BodyfilePage = lazy(() => import("./pages/BodyfilePage"));
const LinuxAuthenticationPage = lazy(() => import("./pages/LinuxAuthenticationPage"));
const DiskFilesPage = lazy(() => import("./pages/DiskFilesPage"));
const CaseFilesPage = lazy(() => import("./pages/CaseFilesPage"));
const IncidentTimelinePage = lazy(() => import("./pages/IncidentTimelinePage"));
const TimelinePage = lazy(() => import("./pages/TimelinePage"));
const CaseReportsPage = lazy(() => import("./pages/CaseReportsPage"));
const EvidenceDetail = lazy(() => import("./pages/EvidenceDetail"));
const Search = lazy(() => import("./pages/Search"));
const SourceTablesPage = lazy(() => import("./pages/SourceTablesPage"));
const Siem = lazy(() => import("./pages/Siem"));
const ActivityPage = lazy(() => import("./pages/ActivityPage"));
const Findings = lazy(() => import("./pages/Findings"));
const Detections = lazy(() => import("./pages/Detections"));
const SystemPage = lazy(() => import("./pages/SystemPage"));
const DocsPage = lazy(() => import("./pages/DocsPage"));
const InvestigationGuidePage = lazy(() => import("./pages/InvestigationGuidePage"));
const ParserCoveragePage = lazy(() => import("./pages/ParserCoveragePage"));
const MemoryEvidencePage = lazy(() => import("./pages/MemoryEvidencePage"));
const WorkbenchOverviewPage = lazy(() => import("./pages/WorkbenchOverviewPage"));
const MemoryProcessEntityPage = lazy(() => import("./pages/MemoryProcessEntityPage"));

function WorkspaceLoadingFallback() {
  return (
    <div className="rounded-2xl border border-zinc-800 bg-zinc-950/70 px-4 py-6 text-sm text-zinc-300">
      Loading workspace...
    </div>
  );
}

function LegacyCaseRoute({ suffix }: { suffix: string }) {
  const { activeCaseId } = useActiveCase();
  if (activeCaseId) {
    return <Navigate to={`/cases/${activeCaseId}${suffix}`} replace />;
  }
  return <NoActiveCaseState />;
}

function appendSearch(path: string, search: string): string {
  if (!search) return path;
  const separator = path.includes("?") ? "&" : "?";
  return `${path}${separator}${search.replace(/^\?/, "")}`;
}

function LegacyCaseParamRedirect({ suffix, fallback = "/cases", preserveQuery = true }: { suffix: string; fallback?: string; preserveQuery?: boolean }) {
  const { caseId = "" } = useParams();
  const location = useLocation();
  if (!caseId) return <Navigate to={fallback} replace />;
  return <Navigate to={preserveQuery ? appendSearch(`/cases/${caseId}${suffix}`, location.search) : `/cases/${caseId}${suffix}`} replace />;
}

// Artifact Views merged into Search: its links land on Search with the same artifact type, whose
// indexed values Search filters by (a view id like "evtx" is indexed as "windows_event").
function ArtifactViewsRedirect() {
  const { caseId = "" } = useParams();
  const location = useLocation();
  if (!caseId) return <Navigate to="/cases" replace />;
  const params = new URLSearchParams(location.search);
  const artifactType = params.get("artifact_type");
  if (artifactType) params.set("artifact_type", artifactTypeSearchValues(artifactType).join(","));
  const query = params.toString();
  return <Navigate to={`/cases/${caseId}/search${query ? `?${query}` : ""}`} replace />;
}

function ActiveCaseCanonicalRedirect({ suffix }: { suffix: string }) {
  const { activeCaseId } = useActiveCase();
  const location = useLocation();
  if (!activeCaseId) {
    return <NoActiveCaseState description="Select or create a case first to open investigation views." />;
  }
  return <Navigate to={appendSearch(`/cases/${activeCaseId}${suffix}`, location.search)} replace />;
}

function memorySegmentFromLegacyTab(value: string | null): string {
  if (value === "graph") return "process-graph";
  if (value === "runs") return "runs";
  return value || "overview";
}

function LegacyMemoryRootRedirect() {
  const { caseId = "" } = useParams();
  const location = useLocation();
  const overviewQuery = useQuery({
    queryKey: ["memory-overview", caseId, "legacy-route"],
    queryFn: () => api.getMemoryOverview(caseId),
    enabled: Boolean(caseId),
    refetchOnWindowFocus: false,
  });
  if (!caseId) return <Navigate to="/cases" replace />;
  if (overviewQuery.isLoading) return <WorkspaceLoadingFallback />;
  const params = new URLSearchParams(location.search);
  const tab = memorySegmentFromLegacyTab(params.get("tab"));
  params.delete("tab");
  const query = params.toString();
  const evidences = overviewQuery.data?.evidences ?? [];
  if (tab === "runs") return <Navigate to={appendSearch(`/cases/${caseId}/m/runs`, query)} replace />;
  if (evidences.length === 1) return <Navigate to={appendSearch(`/cases/${caseId}/m/${evidences[0].id}/${tab}`, query)} replace />;
  return <Navigate to={appendSearch(`/cases/${caseId}/m`, query)} replace />;
}

function LegacyMemoryEvidenceRedirect() {
  const { caseId = "", evidenceId = "", memoryTab = "" } = useParams();
  const location = useLocation();
  if (!caseId) return <Navigate to="/cases" replace />;
  const params = new URLSearchParams(location.search);
  const tab = memorySegmentFromLegacyTab(memoryTab || params.get("tab") || "overview");
  params.delete("tab");
  const query = params.toString();
  if (!evidenceId) return <Navigate to={appendSearch(`/cases/${caseId}/m`, query)} replace />;
  return <Navigate to={appendSearch(`/cases/${caseId}/m/${evidenceId}/${tab}`, query)} replace />;
}

function MemoryRunsPage() {
  const { caseId = "" } = useParams();
  return <MemoryWorkspace caseId={caseId} activeTab="runs" />;
}

function AddEvidenceRedirect({ expectedKind }: { expectedKind?: string }) {
  const { caseId = "" } = useParams();
  if (!caseId) return <Navigate to="/cases" replace />;
  const params = new URLSearchParams({ tab: "evidences", add_evidence: "1" });
  if (expectedKind) params.set("expected_kind", expectedKind);
  return <Navigate to={`/cases/${caseId}?${params.toString()}`} replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<Suspense fallback={<WorkspaceLoadingFallback />}><LoginPage /></Suspense>} />
        <Route path="/setup" element={<Suspense fallback={<WorkspaceLoadingFallback />}><SetupWizardPage /></Suspense>} />
        <Route path="*" element={
          <ProtectedRoute>
            <ActiveCaseProvider>
              <TimezoneProvider>
                <TimeRangeProvider>
                <NotificationsProvider>
                  <Layout>
                    <Suspense fallback={<WorkspaceLoadingFallback />}>
                      <Routes>
                        <Route path="/" element={<Dashboard />} />
                        <Route path="/cases" element={<Cases />} />
                        <Route path="/cases/:caseId/overview" element={<CaseOverviewPage />} />
                        <Route path="/cases/:caseId/hosts" element={<CaseHostsPage />} />
                        <Route path="/cases/:caseId/host-information" element={<HostInformationPage />} />
                        <Route path="/cases/:caseId/lateral-movement" element={<LateralMovementPage />} />
                        <Route path="/cases/:caseId/search" element={<Search />} />
                        <Route path="/cases/:caseId/findings" element={<Findings />} />
                        <Route path="/cases/:caseId/timeline" element={<TimelinePage />} />
                        <Route path="/cases/:caseId/l/access/authentication" element={<LinuxAuthenticationPage />} />
                        <Route path="/cases/:caseId/l/execution/command-history" element={<CommandHistoryPage />} />
                        <Route path="/cases/:caseId/w/execution/stories" element={<CaseProcessGraphPage />} />
                        <Route path="/cases/:caseId/w/execution/command-history" element={<CommandHistoryPage />} />
                        <Route path="/cases/:caseId/mac/execution/command-history" element={<CommandHistoryPage />} />
                        <Route path="/cases/:caseId/mac/filesystem/fsevents" element={<FseventsPage />} />
                        <Route path="/cases/:caseId/files/bodyfile" element={<BodyfilePage />} />
                        <Route path="/cases/:caseId/artifacts" element={<ArtifactViewsRedirect />} />
                        <Route path="/cases/:caseId/tables" element={<SourceTablesPage />} />
                        <Route path="/cases/:caseId/tables/:tableId" element={<SourceTablesPage />} />
                        <Route path="/cases/:caseId/incident-timeline" element={<IncidentTimelinePage />} />
                        <Route path="/cases/:caseId/evidence" element={<CaseDetail />} />
                        <Route path="/cases/:caseId/files" element={<CaseFilesPage />} />
                        <Route path="/cases/:caseId/evidence/:evidenceId/files" element={<DiskFilesPage />} />
                        <Route path="/cases/:caseId/ingest" element={<LegacyCaseParamRedirect suffix="/evidence?tab=processing" preserveQuery={false} />} />
                        <Route path="/cases/:caseId/detections" element={<Detections />} />
                        <Route path="/cases/:caseId/reports" element={<CaseReportsPage />} />
                        <Route path="/cases/:caseId/w" element={<WorkbenchOverviewPage workbenchId="windows" />} />
                        <Route path="/cases/:caseId/l" element={<WorkbenchOverviewPage workbenchId="linux" />} />
                        <Route path="/cases/:caseId/mac" element={<WorkbenchOverviewPage workbenchId="macos" />} />
                        <Route path="/cases/:caseId/m" element={<MemoryCapabilityGate><WorkbenchOverviewPage workbenchId="memory" /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/m/runs" element={<MemoryCapabilityGate><MemoryRunsPage /></MemoryCapabilityGate>} />
                        {/* A single parameterized route -- not one literal <Route> per
                            tab -- so :memoryTab actually lands in useParams(). The 11
                            literal routes this replaced (path="/m/:evidenceId/processes",
                            path="/m/:evidenceId/network", ...) never declared :memoryTab
                            at all, so MemoryEvidencePage's route-based tab resolution
                            (tabFromRouteSegment(memoryTab)) always received memoryTab="",
                            always fell through to the stale/absent ?tab= query param, and
                            a legacy fallback effect kept re-forcing ?tab=overview after
                            every tab click -- every tab silently rendered Overview
                            regardless of which path segment was in the URL. */}
                        <Route path="/cases/:caseId/m/:evidenceId/:memoryTab" element={<MemoryCapabilityGate><MemoryEvidencePage /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/entities/memory-process/:entityId" element={<MemoryCapabilityGate><MemoryProcessEntityPage /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/linux-authentication" element={<LegacyCaseParamRedirect suffix="/l/access/authentication" />} />
                        <Route path="/cases/:caseId/command-history" element={<CommandHistoryPage />} />
                        <Route path="/cases/:caseId/process-graph" element={<LegacyCaseParamRedirect suffix="/w/execution/stories" />} />
                        <Route path="/cases/:caseId/process-tree" element={<LegacyCaseParamRedirect suffix="/w/execution/stories" />} />
                        <Route path="/cases/:caseId/artifact-search" element={<LegacyCaseParamRedirect suffix="/artifacts" />} />
                        <Route path="/cases/:caseId/memory" element={<MemoryCapabilityGate><LegacyMemoryRootRedirect /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/memory/landing" element={<MemoryCapabilityGate><LegacyMemoryRootRedirect /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/memory/upload" element={<AddEvidenceRedirect expectedKind="memory_dump" />} />
                        <Route path="/cases/:caseId/memory/:evidenceId/:memoryTab" element={<MemoryCapabilityGate><LegacyMemoryEvidenceRedirect /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/memory/:evidenceId" element={<MemoryCapabilityGate><LegacyMemoryEvidenceRedirect /></MemoryCapabilityGate>} />
                        <Route path="/cases/:caseId/dashboard" element={<LegacyCaseParamRedirect suffix="/overview" />} />
                        <Route path="/cases/:caseId" element={<LegacyCaseParamRedirect suffix="/evidence" />} />
                        <Route path="/evidences/:evidenceId" element={<EvidenceDetail />} />
                        <Route path="/search" element={<LegacyCaseRoute suffix="/search" />} />
                        <Route path="/artifacts/explorer" element={<LegacyCaseRoute suffix="/artifacts" />} />
                        <Route path="/activity" element={<ActivityPage />} />
                        <Route path="/siem" element={<Siem />} />
                        <Route path="/timeline" element={<ActiveCaseCanonicalRedirect suffix="/timeline" />} />
                        <Route path="/process-tree" element={<ActiveCaseCanonicalRedirect suffix="/w/execution/stories" />} />
                        <Route path="/command-history" element={<ActiveCaseCanonicalRedirect suffix="/command-history" />} />
                        <Route path="/dashboard" element={<ActiveCaseCanonicalRedirect suffix="/overview" />} />
                        <Route path="/analysis/semi-auto" element={<ActiveCaseCanonicalRedirect suffix="/findings" />} />
                        <Route path="/semi-auto" element={<ActiveCaseCanonicalRedirect suffix="/findings" />} />
                        <Route path="/detections" element={<LegacyCaseRoute suffix="/detections" />} />
                        <Route path="/findings" element={<LegacyCaseRoute suffix="/findings" />} />
                        <Route path="/docs" element={<DocsPage />} />
                        <Route path="/docs/:slug" element={<DocsPage />} />
                        <Route path="/guide" element={<InvestigationGuidePage />} />
                        <Route path="/parser-coverage" element={<ParserCoveragePage />} />
                        <Route path="/system" element={<SystemPage />} />
                        <Route path="/system/performance" element={<SystemPage />} />
                        <Route path="/admin/users" element={<AdminUsersPage />} />
                        <Route path="/admin/service-tokens" element={<ServiceTokensPage />} />
                        <Route path="/settings/ai" element={<AiSettingsPage />} />
                        <Route path="/settings/s3" element={<S3SettingsPage />} />
                        <Route path="/settings/azure-blob" element={<AzureBlobSettingsPage />} />
                        <Route path="/account/change-password" element={<ChangePasswordPage />} />
                        <Route path="*" element={<Navigate to="/" replace />} />
                      </Routes>
                    </Suspense>
                  </Layout>
                </NotificationsProvider>
                </TimeRangeProvider>
              </TimezoneProvider>
            </ActiveCaseProvider>
          </ProtectedRoute>
        } />
      </Routes>
    </AuthProvider>
  );
}
