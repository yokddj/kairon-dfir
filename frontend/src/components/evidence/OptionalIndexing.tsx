import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api } from "../../api/client";
import { useNotifications } from "../../context/NotificationsContext";

type Row = { id: string; label: string; state: string; detail?: string; link?: string; actions: Array<{ label: string; run: () => void; confirm?: string }> };

/**
 * Sources indexed on demand (full MFT, the raw USN journal, registry persistence and
 * user activity, PyrsistenceSniper persistence checks). Rendered only for the ones the evidence holds.
 */
export default function OptionalIndexing({ caseId, evidenceId, locked }: { caseId?: string; evidenceId: string; locked: boolean }) {
  const queryClient = useQueryClient();
  const { notify } = useNotifications();
  const mftQuery = useQuery({ queryKey: ["evidence-mft-diagnostic", evidenceId], queryFn: () => api.getEvidenceMftDiagnostic(evidenceId), staleTime: 30_000 });
  const registryQuery = useQuery({ queryKey: ["evidence-registry-diagnostic", evidenceId], queryFn: () => api.getEvidenceRegistryDiagnostic(evidenceId), staleTime: 30_000 });
  const checksQuery = useQuery({ queryKey: ["evidence-persistence-checks", evidenceId], queryFn: () => api.getEvidencePersistenceChecks(evidenceId), staleTime: 30_000 });
  const usnQuery = useQuery({ queryKey: ["evidence-usn-journal", evidenceId], queryFn: () => api.getEvidenceUsnJournal(evidenceId), staleTime: 30_000 });

  const queue = useMutation({
    mutationFn: async (job: "mft_summary" | "mft_full" | "usn_journal" | "registry_persistence" | "user_activity" | "persistence_checks") => {
      if (job === "usn_journal") return api.indexEvidenceUsnJournal(evidenceId, { force: true });
      if (job === "persistence_checks") return api.indexEvidencePersistenceChecks(evidenceId, { force: true });
      if (job === "mft_summary") return api.indexEvidenceMftSummary(evidenceId);
      if (job === "mft_full") return api.indexEvidenceMftFull(evidenceId, { force: true });
      if (job === "registry_persistence") return api.indexEvidenceRegistryPersistenceSummary(evidenceId, { force: true });
      return api.indexEvidenceRecmdUserActivity(evidenceId, { force: true });
    },
    onSuccess: () => {
      notify({ title: "Indexing queued", description: "Progress shows at the top of this page.", tone: "success" });
      for (const key of ["evidence", "evidence-runs", "evidence-search-summary", "evidence-mft-diagnostic", "evidence-registry-diagnostic", "evidence-persistence-checks", "evidence-usn-journal"]) {
        void queryClient.invalidateQueries({ queryKey: [key, evidenceId] });
      }
    },
    onError: (error) => notify({ title: "Could not queue indexing", description: error instanceof Error ? error.message : "", tone: "error" }),
  });

  const rows: Row[] = [];
  const mft = mftQuery.data;
  const mftStatus = mft?.mft_status;
  if (mft && (mft.mft_present_in_evidence || mftStatus?.available || mftStatus?.raw_mft_found)) {
    const docs = Number(mftStatus?.indexed_docs ?? mft.mft_indexed_docs ?? 0);
    const tool = Boolean(mftStatus?.tool_available ?? mft.mft_backend_available);
    const running = mftStatus?.status === "indexing" || ["queued", "running"].includes(String(mft.mft_summary_status)) || ["queued", "running"].includes(String(mft.mft_full_status));
    rows.push({
      id: "mft",
      label: "File system ($MFT)",
      state: running ? "indexing…" : docs ? `${docs.toLocaleString()} records` : tool ? "not indexed" : "needs MFTECmd",
      actions: tool && !running
        ? [
            { label: docs ? "Re-index summary" : "Index summary", run: () => queue.mutate("mft_summary") },
            { label: docs ? "Re-index full" : "Index full", run: () => queue.mutate("mft_full"), confirm: "Index the full MFT? It can add millions of records and take a while." },
          ]
        : [],
    });
  }
  const usn = usnQuery.data;
  if (usn?.source_present) {
    const running = ["queued", "running"].includes(usn.status);
    const ran = ["completed", "no_data"].includes(usn.status);
    rows.push({
      id: "usn_journal",
      label: "USN journal ($J)",
      state: running
        ? "indexing…"
        : usn.status === "failed"
          ? `failed${usn.error ? `: ${usn.error}` : ""}`
          : ran
            ? `${usn.records_indexed.toLocaleString()} records`
            : usn.tool_available
              ? "not indexed"
              : "needs MFTECmd",
      // Without the volume's $MFT, MFTECmd cannot rebuild the folders a record sits in.
      detail: ran && usn.records_indexed && usn.sources_total > usn.sources_with_mft ? "No $MFT beside the journal: records show the file name without its folder." : undefined,
      link: ran && usn.records_indexed && caseId ? `/cases/${caseId}/search?evidence_id=${encodeURIComponent(evidenceId)}&artifact_type=usn` : undefined,
      actions: usn.tool_available && !running ? [{ label: ran ? "Rebuild" : "Index", run: () => queue.mutate("usn_journal") }] : [],
    });
  }
  const registry = registryQuery.data;
  if (registry?.hives_present) {
    const persistenceStatus = String(registry.registry_status?.persistence_summary_status ?? registry.persistence_summary_status ?? "");
    const persistenceDocs = Number(registry.registry_status?.persistence_summary_docs ?? registry.registry_persistence_docs ?? 0);
    const activityStatus = String(registry.user_activity_status ?? "");
    const activityDocs = Number(registry.user_activity_docs ?? 0);
    const tool = Boolean(registry.tool_available);
    const busy = (value: string) => ["queued", "running", "indexing"].includes(value);
    rows.push({
      id: "registry_persistence",
      label: "Registry persistence",
      state: busy(persistenceStatus) ? "indexing…" : persistenceDocs ? `${persistenceDocs.toLocaleString()} keys` : "not indexed",
      actions: tool && !busy(persistenceStatus) ? [{ label: persistenceDocs ? "Rebuild" : "Index", run: () => queue.mutate("registry_persistence") }] : [],
    });
    rows.push({
      id: "user_activity",
      label: "Registry user activity",
      state: busy(activityStatus) ? "indexing…" : activityDocs ? `${activityDocs.toLocaleString()} records` : "not indexed",
      actions: tool && !busy(activityStatus) ? [{ label: activityDocs ? "Rebuild" : "Index", run: () => queue.mutate("user_activity") }] : [],
    });
  }
  const checks = checksQuery.data;
  // A run that found no Windows or Linux system folder is not worth a row.
  const noSystemFolder = checks?.status === "no_data" && !checks.roots.length;
  if (checks?.source_present && !noSystemFolder) {
    const running = ["queued", "running"].includes(checks.status);
    const findings = checks.records_indexed;
    const ran = ["completed", "no_data"].includes(checks.status);
    rows.push({
      id: "persistence_checks",
      label: "Persistence checks (PyrsistenceSniper)",
      state: running
        ? "running…"
        : checks.status === "failed"
          ? `failed${checks.error ? `: ${checks.error}` : ""}`
          : ran
            ? `${findings.toLocaleString()} findings`
            : checks.tool_available
              ? "not run"
              : "tool not installed",
      detail: ran && checks.not_read.length ? notReadDetail(checks.not_read) : undefined,
      // The findings themselves, as Search lists them for this evidence.
      link: ran && findings && caseId ? `/cases/${caseId}/search?evidence_id=${encodeURIComponent(evidenceId)}&artifact_type=persistence_sniper` : undefined,
      actions: checks.tool_available && !running ? [{ label: ran ? "Rebuild" : "Run", run: () => queue.mutate("persistence_checks") }] : [],
    });
  }
  if (!rows.length) return null;

  return (
    <div className="mt-5 border-t border-line pt-4" data-testid="evidence-optional-indexing">
      <p className="text-sm text-muted">Indexed on demand</p>
      <ul className="mt-2 divide-y divide-line/60">
        {rows.map((row) => (
          <li key={row.id} className="flex flex-wrap items-center justify-between gap-3 py-2 text-sm">
            <span className="text-ink">
              {row.label}{" "}
              {row.link ? (
                <Link to={row.link} className="text-accent hover:underline">
                  · {row.state}
                </Link>
              ) : (
                <span className="text-muted">· {row.state}</span>
              )}
              {row.detail ? <span className="block text-xs text-muted">{row.detail}</span> : null}
            </span>
            <span className="flex gap-2">
              {row.actions.map((action) => (
                <button
                  key={action.label}
                  type="button"
                  disabled={locked || queue.isPending}
                  onClick={() => {
                    if (!action.confirm || window.confirm(action.confirm)) action.run();
                  }}
                  className="rounded-full border border-line px-3 py-1 text-xs text-muted hover:border-accent/50 hover:text-accent disabled:opacity-40"
                >
                  {action.label}
                </button>
              ))}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** What a run could not read. Sources missing from the collection are said plainly: that is the collection, not an error. */
function notReadDetail(gaps: Array<{ source?: string | null; outcome?: string | null }>) {
  const missing = gaps.filter((gap) => gap.outcome === "NOT_COLLECTED").map((gap) => gap.source).filter(Boolean);
  const other = gaps.filter((gap) => gap.outcome !== "NOT_COLLECTED").map((gap) => [gap.source, gap.outcome].filter(Boolean).join(" "));
  return [missing.length ? `Not in the collection, so not checked: ${missing.join(", ")}` : "", other.length ? `Not read: ${other.join("; ")}` : ""].filter(Boolean).join(" · ");
}
