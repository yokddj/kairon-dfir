import { useQuery } from "@tanstack/react-query";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useActiveCase } from "../context/ActiveCaseContext";
import { useOptionalTimeRangeContext } from "../context/TimeRangeContext";
import { useTimezonePreference } from "../context/TimezoneContext";
import { formatTimestamp } from "../lib/time";
import { useHostContext } from "../hooks/useHostContext";
import { useUpdateStatus } from "../hooks/useUpdateStatus";

const CASE_WARNING_TEXT: Record<string, string> = {
  failed_evidence_present: "Some evidence failed to process",
  parser_errors_present: "Some artifacts had parser errors",
};

function formatEvidenceStatus(status: string) {
  if (!status) return "unknown";
  return status.replaceAll("_", " ");
}

export default function Topbar() {
  const navigate = useNavigate();
  const location = useLocation();
  const {
    activeCase,
    activeCaseId,
    caseContext,
    isCaseContextLoading,
    selectedEvidenceId,
    setActiveCase,
    clearActiveCase,
    setSelectedEvidenceId,
    clearSelectedEvidenceId,
  } = useActiveCase();
  const { activeHostId, activeHostSummary, setHostFilter, clearHostFilter } = useHostContext();
  const { timezoneMode, setTimezoneMode, effectiveTimezone, userTimezone } = useTimezonePreference();
  const { data: cases } = useQuery({ queryKey: ["cases"], queryFn: api.listCases });
  const { updateAvailable, status: updateStatus } = useUpdateStatus();
  const timeRangeContext = useOptionalTimeRangeContext();
  const timeRange = timeRangeContext?.timeRange ?? { from: "", to: "" };
  const timeRangeActive = Boolean(activeCase && (timeRange.from || timeRange.to));
  const selectedEvidence = caseContext?.evidences.find((item) => item.id === selectedEvidenceId) ?? null;
  // Only warnings the analyst can act on reach the top bar; informational codes such as
  // multi_host_case are already visible in the host selector.
  const warnings = (caseContext?.summary.warnings ?? []).flatMap((code) => (CASE_WARNING_TEXT[code] ? [CASE_WARNING_TEXT[code]] : []));

  function handleCaseChange(caseId: string) {
    const nextCase = (cases ?? []).find((item) => item.id === caseId) ?? null;
    setActiveCase(nextCase);
    if (nextCase) {
      navigate(`/cases/${nextCase.id}/overview`);
      return;
    }
    navigate("/cases");
  }

  return (
    <header className="overflow-x-hidden border-b border-line/80 bg-panel/30 px-4 py-4 backdrop-blur md:px-6">
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="font-mono text-xs uppercase tracking-[0.32em] text-accent">Kairon DFIR</p>
          <h1 className="mt-1 text-lg font-semibold text-ink">Evidence Console</h1>
          <p className="mt-2 text-xs text-muted">
            {activeCase ? `Case: ${activeCase.name}` : "No active case selected"} · Timezone: {effectiveTimezone}
          </p>
        </div>
        <div className="flex min-w-0 max-w-full flex-wrap items-center justify-end gap-2">
          <label className="block">
            <span className="sr-only">Active case</span>
            <select
              aria-label="Active case"
              value={activeCaseId}
              onChange={(event) => handleCaseChange(event.target.value)}
              className="rounded-full border border-line bg-abyss/80 px-4 py-2 text-xs text-muted"
            >
              <option value="">Case: Select case</option>
              {(cases ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="sr-only">Host filter</span>
            <select
              aria-label="Host filter"
              value={activeHostId}
              disabled={!activeCaseId || isCaseContextLoading}
              onChange={(event) => {
                if (!event.target.value) clearHostFilter();
                else setHostFilter(event.target.value);
              }}
              className="rounded-full border border-line bg-abyss/80 px-4 py-2 text-xs text-muted disabled:opacity-50"
            >
              <option value="">Host: All hosts</option>
              {(caseContext?.hosts ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {`${item.display_name} · ${item.evidence_count} evidence · ${item.event_count} events`}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="sr-only">Evidence filter</span>
            <select
              aria-label="Evidence filter"
              value={selectedEvidenceId}
              disabled={!activeCaseId || isCaseContextLoading}
              onChange={(event) => {
                if (!event.target.value) clearSelectedEvidenceId();
                else setSelectedEvidenceId(event.target.value);
              }}
              className="max-w-[240px] rounded-full border border-line bg-abyss/80 px-4 py-2 text-xs text-muted disabled:opacity-50"
            >
              <option value="">Evidence: All evidence</option>
              {(caseContext?.evidences ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {`${item.name} · ${formatEvidenceStatus(item.status)}`}
                </option>
              ))}
            </select>
          </label>
          <button
            onClick={() => {
              clearActiveCase();
              navigate("/cases");
            }}
            className="rounded-full border border-line bg-abyss/80 px-4 py-2 font-mono text-[11px] text-muted"
          >
            Clear case
          </button>
          <select value={timezoneMode} onChange={(event) => setTimezoneMode(event.target.value as "user" | "case" | "utc")} className="rounded-full border border-line bg-abyss/80 px-4 py-2 text-xs text-muted">
            <option value="user">TZ: User ({userTimezone})</option>
            <option value="case">TZ: Case</option>
            <option value="utc">TZ: UTC</option>
          </select>
          {updateAvailable ? (
            <Link
              to="/system?tab=updates"
              data-testid="topbar-update-available"
              title={`${updateStatus?.commits_behind ?? ""} new commits on ${updateStatus?.branch ?? "main"}`}
              className="flex items-center gap-2 rounded-full border border-accent/40 bg-accent/10 px-4 py-2 text-xs text-accent"
            >
              <span className="h-2 w-2 rounded-full bg-accent" aria-hidden="true" />
              Update available
            </Link>
          ) : null}
          {warnings.length && activeCase ? (
            <Link
              to={`/cases/${activeCase.id}/evidence`}
              title={warnings.join("\n")}
              className="rounded-full border border-warning/40 bg-warning/10 px-4 py-2 text-xs text-warning"
            >
              {warnings[0]}
              {warnings.length > 1 ? ` (+${warnings.length - 1})` : ""}
            </Link>
          ) : null}
        </div>
      </div>

      {!activeCase || activeHostSummary || selectedEvidence || timeRangeActive || location.pathname === "/" ? (
      <div className="mt-4 flex min-w-0 flex-wrap items-center gap-2 text-xs text-muted">
        {activeCase ? (
          <>
            {activeHostSummary ? (
              <span className="flex items-center gap-2 rounded-full border border-accent/30 bg-accent/10 px-3 py-1.5 text-accent">
                {`Host: ${activeHostSummary.display_name}${activeHostSummary.alias_count ? ` · includes ${activeHostSummary.alias_count} aliases` : ""}`}
                <button type="button" onClick={clearHostFilter} aria-label="Clear host filter" className="text-muted hover:text-ink">
                  ✕
                </button>
              </span>
            ) : null}
            {selectedEvidence ? (
              <span className="flex max-w-[320px] items-center gap-2 rounded-full border border-accent/30 bg-accent/10 px-3 py-1.5 text-accent">
                <span className="truncate">{`Evidence: ${selectedEvidence.name}`}</span>
                <button type="button" onClick={clearSelectedEvidenceId} aria-label="Clear evidence filter" className="text-muted hover:text-ink">
                  ✕
                </button>
              </span>
            ) : null}
            {timeRangeActive ? (
              <span className="flex items-center gap-2 rounded-full border border-accent/30 bg-accent/10 px-3 py-1.5 text-accent" data-testid="global-time-range-chip" title="Case time window, applied by Search, Timeline, Artifact Views and the other event views">
                {`Time: ${timeRange.from ? formatTimestamp(timeRange.from, effectiveTimezone) : "…"} → ${timeRange.to ? formatTimestamp(timeRange.to, effectiveTimezone) : "…"}`}
                <button type="button" onClick={() => timeRangeContext?.clearTimeRange()} aria-label="Clear time window" className="text-muted hover:text-ink">
                  ✕
                </button>
              </span>
            ) : null}
          </>
        ) : (
          <div className="rounded-full border border-line bg-abyss/70 px-3 py-1.5">
            No active case selected. Select or create a case to start investigating.
          </div>
        )}
        {location.pathname === "/" && activeCase ? (
          <button type="button" onClick={() => navigate(`/cases/${activeCase.id}/overview`)} className="rounded-full border border-accent/30 bg-accent/8 px-3 py-1.5 text-accent">
            Open active case workspace
          </button>
        ) : null}
      </div>
      ) : null}
    </header>
  );
}
