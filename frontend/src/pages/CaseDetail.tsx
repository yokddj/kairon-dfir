import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, Navigate, useParams, useSearchParams } from "react-router-dom";
import { api, type Evidence, type ProcessingEvidenceItem, type ResumableUploadSessionRead } from "../api/client";
import EvidenceIngestionWizard from "../components/EvidenceIngestionWizard";
import { InvestigationBreadcrumbs } from "../components/InvestigationContext";
import { useActiveCase } from "../context/ActiveCaseContext";
import { useHostContext } from "../hooks/useHostContext";
import { evidenceRoute, memoryEvidenceRoute } from "../lib/canonicalRoutes";
import { evidenceTypeLabel, formatBytes } from "../lib/evidenceDetailFormatting";
import { useInvestigationBreadcrumbs } from "../lib/useInvestigationBreadcrumbs";

type ExpectedEvidenceKind = "disk_image" | "memory_dump" | "collection" | "archive" | "unknown";

// This page is the case's evidence list. Its old tabs grew into their own
// pages; their ?tab= links still land there. "evidences" and "processing"
// both show this one list.
function redirectTargetForTab(tab: string, caseId: string): string | null {
  switch (tab) {
    case "overview":
      return `/cases/${caseId}/overview`;
    case "artifacts":
    case "artifact_explorer":
      return `/cases/${caseId}/artifacts`;
    case "search":
      return `/cases/${caseId}/search`;
    case "process_tree":
      return `/cases/${caseId}/w/execution/stories`;
    case "investigation_timeline":
      return `/cases/${caseId}/incident-timeline`;
    case "detections":
      return `/cases/${caseId}/detections`;
    case "findings":
      return `/cases/${caseId}/findings`;
    case "activity":
      return "/activity";
    default:
      return null;
  }
}

function expectedEvidenceKind(value: string | null): ExpectedEvidenceKind | null {
  if (value === "disk_image" || value === "memory_dump" || value === "collection" || value === "archive" || value === "unknown") return value;
  return null;
}

type Row = {
  id: string;
  name: string;
  host: string;
  kind: string;
  status: string;
  sizeBytes: number | null;
  processedAt: string | null;
  records: number | null;
  lastError: string | null;
  sourceMissing: boolean;
  route: string;
};

const ACTIVE = new Set(["pending", "queued", "running", "processing"]);

function statusPill(status: string): { label: string; tone: string } {
  if (status === "completed") return { label: "Ready", tone: "border-mint/30 bg-mint/10 text-mint" };
  if (status === "completed_with_warnings") return { label: "Ready · warnings", tone: "border-amber/30 bg-amber/10 text-amber" };
  if (status === "failed") return { label: "Failed", tone: "border-danger/30 bg-danger/10 text-danger" };
  if (status === "running" || status === "processing") return { label: "Processing", tone: "border-accent/30 bg-accent/10 text-accent" };
  if (status === "queued" || status === "pending") return { label: "Queued", tone: "border-accent/30 bg-accent/10 text-accent" };
  if (status === "cancelled") return { label: "Cancelled", tone: "border-line bg-abyss/60 text-muted" };
  return { label: status.replaceAll("_", " ") || "Unknown", tone: "border-line bg-abyss/60 text-muted" };
}

function buildRows(caseId: string, evidences: Evidence[], processing: ProcessingEvidenceItem[]): Row[] {
  const byId = new Map(processing.map((item) => [item.evidence_id, item]));
  return evidences.map((evidence) => {
    const item = byId.get(evidence.id);
    const records = evidence.searchable_documents_count ?? 0;
    return {
      id: evidence.id,
      name: evidence.original_filename,
      host: item?.host || evidence.detected_host || evidence.provided_host || "",
      kind: evidenceTypeLabel(evidence.evidence_type),
      status: item?.processing_status || evidence.ingest_status,
      sizeBytes: evidence.size_bytes ?? null,
      processedAt: item?.last_run_finished_at || item?.last_run_started_at || evidence.last_processed_at || null,
      records: records > 0 ? records : null,
      lastError: item?.last_error || null,
      sourceMissing: evidence.source_available === false,
      route: evidenceRoute({ ...evidence, case_id: caseId }),
    };
  });
}

function formatDateTime(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function CaseDetail() {
  const { caseId = "" } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const { activeCaseId, setActiveCase } = useActiveCase();
  const { activeHost, activeHostId, hasHostFilter, clearHostFilter } = useHostContext();
  const expectedKind = expectedEvidenceKind(searchParams.get("expected_kind"));
  const breadcrumbs = useInvestigationBreadcrumbs({ currentLabel: "Evidence" });
  const [ingestionWizardOpen, setIngestionWizardOpen] = useState(false);
  const [resumeCandidate, setResumeCandidate] = useState<ResumableUploadSessionRead | null>(null);

  const caseQuery = useQuery({ queryKey: ["case", caseId], queryFn: () => api.getCase(caseId), enabled: Boolean(caseId), staleTime: 15_000, refetchOnWindowFocus: false });
  const evidencesQuery = useQuery({ queryKey: ["evidences", caseId, activeHostId, activeHost], queryFn: () => api.listEvidences(caseId, { host_id: activeHostId || undefined, host: activeHost || undefined }), enabled: Boolean(caseId), staleTime: 10_000, refetchOnWindowFocus: false });
  const processingQuery = useQuery({
    queryKey: ["case-processing", caseId, activeHostId, activeHost],
    queryFn: () => api.getCaseProcessing(caseId, { host_id: activeHostId || undefined, host: activeHost || undefined }),
    enabled: Boolean(caseId),
    refetchOnWindowFocus: false,
    // Poll only while something is being processed.
    refetchInterval: (query) => ((query.state.data?.items ?? []).some((item) => ACTIVE.has(item.processing_status)) ? 5000 : false),
  });
  // Interrupted or active uploads stay findable here after a browser reload.
  const resumableUploadsQuery = useQuery({ queryKey: ["resumable-evidence-uploads", caseId], queryFn: () => api.listResumableEvidenceUploads(caseId), enabled: Boolean(caseId), staleTime: 5_000, refetchInterval: 20_000 });
  // A session at 100% is done or finalizing, not interrupted.
  const resumableUploads = (resumableUploadsQuery.data?.sessions ?? []).filter((candidate) => candidate.progress_percent === null || candidate.progress_percent < 100);

  useEffect(() => {
    if (caseQuery.data && caseQuery.data.id !== activeCaseId) setActiveCase(caseQuery.data);
  }, [activeCaseId, caseQuery.data, setActiveCase]);

  useEffect(() => {
    if (searchParams.get("resume_session") || searchParams.get("add_evidence")) setIngestionWizardOpen(true);
  }, [searchParams]);

  const rows = useMemo(
    () => buildRows(caseId, evidencesQuery.data ?? [], processingQuery.data?.items ?? []),
    [caseId, evidencesQuery.data, processingQuery.data?.items],
  );

  const redirectTarget = redirectTargetForTab(searchParams.get("tab") || "", caseId);
  if (redirectTarget) {
    const preserved = new URLSearchParams(searchParams);
    preserved.delete("tab");
    const query = preserved.toString();
    return <Navigate to={query ? `${redirectTarget}?${query}` : redirectTarget} replace />;
  }

  const hosts = new Set(rows.map((row) => row.host).filter(Boolean)).size;
  const ready = rows.filter((row) => row.status === "completed" || row.status === "completed_with_warnings").length;
  const working = rows.filter((row) => ACTIVE.has(row.status)).length;
  const failed = rows.filter((row) => row.status === "failed").length;
  const caseStatus = caseQuery.data?.status === "open" ? "active" : caseQuery.data?.status;
  const loaded = evidencesQuery.isFetched;

  return (
    <div className="min-w-0 space-y-4">
      <InvestigationBreadcrumbs items={breadcrumbs} />
      {caseQuery.error instanceof Error ? <div className="rounded-2xl border border-danger/30 bg-danger/10 p-4 text-sm text-danger">{caseQuery.error.message}</div> : null}
      {caseStatus === "archived" ? (
        <div className="rounded-2xl border border-amber/30 bg-amber/10 p-4 text-sm text-amber">This case is archived. It is hidden from the default case list but evidence is preserved. Unarchive it from <Link to="/cases" className="underline underline-offset-4">Cases</Link>.</div>
      ) : null}
      {caseStatus === "closed" ? (
        <div className="rounded-2xl border border-line bg-panel/60 p-4 text-sm text-muted">This case is closed. Reopen it from <Link to="/cases" className="text-accent underline underline-offset-4">Cases</Link> to continue the investigation.</div>
      ) : null}

      <header className="rounded-3xl border border-line bg-panel/75 p-5 shadow-panel" data-testid="case-evidence-header">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-2xl font-semibold text-ink">Evidence</h2>
            {loaded && rows.length ? (
              <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-sm text-muted" data-testid="case-evidence-summary">
                <span><span className="font-semibold text-ink">{rows.length}</span> {rows.length === 1 ? "evidence" : "evidences"}</span>
                <span><span className="font-semibold text-ink">{hosts}</span> {hosts === 1 ? "host" : "hosts"}</span>
                <span><span className="font-semibold text-ink">{ready}</span> ready</span>
                {working ? <span className="text-accent">{working} processing</span> : null}
                {failed ? <span className="text-danger">{failed} failed</span> : null}
              </p>
            ) : null}
          </div>
          <button type="button" onClick={() => { setResumeCandidate(null); setIngestionWizardOpen(true); }} className="rounded-xl bg-accent px-4 py-2 text-sm font-semibold text-abyss">
            Add Evidence
          </button>
        </div>
      </header>

      {resumableUploads.length ? (
        <div className="rounded-3xl border border-amber-400/30 bg-amber-400/5 p-5 shadow-panel" data-testid="case-resumable-uploads-panel">
          <p className="font-mono text-xs uppercase tracking-[0.18em] text-amber-300">Interrupted or active uploads</p>
          <div className="mt-3 space-y-2">
            {resumableUploads.map((candidate) => (
              <div key={candidate.id} className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-line bg-abyss/60 p-3">
                <div className="min-w-0">
                  <p className="truncate text-sm font-semibold text-ink">{candidate.original_filename}</p>
                  <p className="mt-0.5 text-xs text-muted">
                    {candidate.category ?? "evidence"} &middot; {candidate.status}
                    {candidate.progress_percent !== null ? ` · ${candidate.progress_percent.toFixed(0)}%` : ""}
                  </p>
                </div>
                {candidate.status === "promoted" && candidate.promoted_evidence_id ? (
                  <Link to={candidate.category === "memory_dump" ? memoryEvidenceRoute(caseId, candidate.promoted_evidence_id) : `/evidences/${candidate.promoted_evidence_id}`} className="rounded-xl bg-accent px-3 py-1.5 text-xs font-semibold text-abyss">
                    Open evidence
                  </Link>
                ) : candidate.resumable || candidate.status === "staged" ? (
                  <button type="button" onClick={() => { setResumeCandidate(candidate); setIngestionWizardOpen(true); }} className="rounded-xl bg-accent px-3 py-1.5 text-xs font-semibold text-abyss">
                    Resume
                  </button>
                ) : null}
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {processingQuery.error instanceof Error ? <div className="rounded-2xl border border-danger/30 bg-danger/10 p-4 text-sm text-danger">{processingQuery.error.message}</div> : null}

      {loaded && !rows.length ? (
        <div className="rounded-3xl border border-line bg-panel/40 p-5 text-sm text-muted" data-testid="case-evidence-empty">
          {hasHostFilter ? (
            <>No evidence associated with {activeHost}. <button type="button" onClick={clearHostFilter} className="text-accent underline underline-offset-4">Clear host filter</button> to see all evidence, including unassigned evidence.</>
          ) : (
            "No evidence yet. Add Evidence detects disk images, memory, archives, collections, EVTX and folders before anything is processed."
          )}
        </div>
      ) : null}

      {rows.length ? (
        <div className="overflow-hidden rounded-3xl border border-line bg-panel/70 shadow-panel" data-testid="case-evidence-list">
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead className="border-b border-line bg-abyss/70 font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
                <tr>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Evidence</th>
                  <th className="px-4 py-3">Host</th>
                  <th className="px-4 py-3">Kind</th>
                  <th className="px-4 py-3 text-right">Size</th>
                  <th className="px-4 py-3">Processed</th>
                  <th className="px-4 py-3 text-right">Records</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {rows.map((row) => {
                  const pill = statusPill(row.status);
                  return (
                    <tr key={row.id} className="bg-panel/40 hover:bg-abyss/40" data-testid={`case-evidence-row-${row.id}`}>
                      <td className="px-4 py-3">
                        <span className={`whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-medium ${pill.tone}`}>{pill.label}</span>
                      </td>
                      <td className="max-w-[340px] px-4 py-3">
                        <Link to={row.route} className="block truncate font-semibold text-ink hover:text-accent" title={row.name}>
                          {row.name}
                        </Link>
                        {row.sourceMissing ? <span className="mt-1 inline-block rounded-full border border-amber/30 bg-amber/10 px-2 py-0.5 text-[11px] text-amber">Source missing</span> : null}
                        {row.lastError && row.status === "failed" ? <p className="mt-1 truncate text-xs text-danger" title={row.lastError}>{row.lastError}</p> : null}
                      </td>
                      <td className="max-w-[160px] truncate px-4 py-3 text-muted" title={row.host || "Unassigned"}>{row.host || "Unassigned"}</td>
                      <td className="whitespace-nowrap px-4 py-3 text-muted">{row.kind}</td>
                      <td className="whitespace-nowrap px-4 py-3 text-right tabular-nums text-muted">{row.sizeBytes ? formatBytes(row.sizeBytes) : "—"}</td>
                      <td className="whitespace-nowrap px-4 py-3 text-muted">{formatDateTime(row.processedAt)}</td>
                      <td className="whitespace-nowrap px-4 py-3 text-right tabular-nums text-muted">{row.records !== null ? row.records.toLocaleString() : "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      <EvidenceIngestionWizard
        open={ingestionWizardOpen}
        caseId={caseId}
        resumeSessionId={searchParams.get("resume_session") ?? undefined}
        resumeCandidate={resumeCandidate}
        expectedKind={expectedKind}
        onClose={() => {
          setIngestionWizardOpen(false);
          setResumeCandidate(null);
          if (searchParams.get("resume_session") || searchParams.get("add_evidence") || searchParams.get("expected_kind")) {
            const next = new URLSearchParams(searchParams);
            next.delete("resume_session");
            next.delete("add_evidence");
            next.delete("expected_kind");
            setSearchParams(next, { replace: true });
          }
        }}
      />
    </div>
  );
}
