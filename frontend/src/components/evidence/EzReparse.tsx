import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api } from "../../api/client";
import { useNotifications } from "../../context/NotificationsContext";

// Kairon parses these itself; Eric Zimmerman's tools can parse them again and add a few fields.
// Their rows are kept apart (backend variant "advanced"), next to Kairon's, never replacing them.
const EZ_TOOLS = [
  { type: "lnk", label: "LNK shortcuts", tool: "LECmd", adds: "target and argument details" },
  { type: "jumplist", label: "Jump Lists", tool: "JLECmd", adds: "AppId, MRU order and target details" },
  { type: "amcache", label: "Amcache", tool: "AmcacheParser", adds: "path, hash, publisher and version" },
  { type: "shimcache", label: "Shimcache", tool: "AppCompatCacheParser", adds: "cache order and timestamps" },
] as const;

/** Re-parse with EZ tools: an action of the evidence, shown only for the sources it holds. */
export default function EzReparse({ caseId, evidenceId, artifactTypeCounts, locked }: { caseId: string; evidenceId: string; artifactTypeCounts: Record<string, number>; locked: boolean }) {
  const queryClient = useQueryClient();
  const { notify } = useNotifications();
  const rebuild = useMutation({
    mutationFn: (artifactType: string) => api.rebuildEvidenceCoreEzArtifact(evidenceId, artifactType, { force: true }),
    onSuccess: (result) => {
      notify({ title: `${result.tool} queued`, description: "Its rows appear in Search next to Kairon's when the job ends.", tone: "success" });
      void queryClient.invalidateQueries({ queryKey: ["evidence-runs", evidenceId] });
    },
    onError: (error) => notify({ title: "Could not queue the re-parse", description: error instanceof Error ? error.message : "", tone: "error" }),
  });
  const rows = EZ_TOOLS.filter((item) => (artifactTypeCounts[item.type] ?? 0) > 0);
  if (!rows.length) return null;

  return (
    <div className="mt-5 border-t border-line pt-4" data-testid="evidence-ez-reparse">
      <p className="text-sm text-muted">Re-parse with EZ tools</p>
      <ul className="mt-2 divide-y divide-line/60">
        {rows.map((item) => {
          const compare = new URLSearchParams({ evidence_id: evidenceId, artifact_type: item.type, backend_variant: "all" });
          return (
            <li key={item.type} className="flex flex-wrap items-center justify-between gap-3 py-2 text-sm">
              <span className="text-ink">
                {item.label} <span className="text-muted">· {item.tool} adds {item.adds}</span>
              </span>
              <span className="flex gap-2">
                <button
                  type="button"
                  disabled={locked || rebuild.isPending}
                  onClick={() => rebuild.mutate(item.type)}
                  className="rounded-full border border-line px-3 py-1 text-xs text-muted hover:border-accent/50 hover:text-accent disabled:opacity-40"
                >
                  Re-parse with {item.tool}
                </button>
                <Link to={`/cases/${caseId}/search?${compare.toString()}`} className="rounded-full border border-line px-3 py-1 text-xs text-muted hover:border-accent/50 hover:text-accent" title="Kairon's rows and the EZ tool's, together">
                  Both in Search
                </Link>
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
