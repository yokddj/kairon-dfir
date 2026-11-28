import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api, type CaseHostCandidate } from "../api/client";

function candidateTitle(candidate: CaseHostCandidate): string {
  if (candidate.candidate_type === "evidence_hostname_mismatch") return "The evidence names its host differently";
  return "Possibly the same machine";
}

function hostNames(host: CaseHostCandidate["hosts"][number]): string[] {
  // The alias rows move with the merge; the display name is only a fallback for an old payload.
  const names = [...(host.names ?? []), ...(host.aliases ?? [])].filter(Boolean);
  return [...new Set(names.length ? names : [host.display_name])];
}

/**
 * Hosts that look like one machine under two names: an evidence that names itself differently
 * from the host it was assigned to, or two hosts sharing a short name. "banner" points to the
 * hosts page; "full" lets the analyst merge, add the name, or say they are different machines.
 */
export default function HostIdentityNotice({ caseId, mode }: { caseId: string; mode: "banner" | "full" }) {
  const queryClient = useQueryClient();
  const hostsQuery = useQuery({
    queryKey: ["case-hosts", caseId],
    queryFn: () => api.getCaseHosts(caseId),
    enabled: Boolean(caseId),
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ["case-hosts", caseId] }),
      queryClient.invalidateQueries({ queryKey: ["case-context", caseId] }),
      queryClient.invalidateQueries({ queryKey: ["case-host-audit", caseId] }),
    ]);
  const mergeMutation = useMutation({
    mutationFn: ({ keep, other }: { keep: CaseHostCandidate["hosts"][number]; other: CaseHostCandidate["hosts"][number] }) =>
      api.mergeCaseHosts(caseId, { canonical_host_id: keep.id, aliases: hostNames(other), reason: "Same machine (suggested by Kairon)" }),
    onSuccess: refresh,
  });
  const aliasMutation = useMutation({
    mutationFn: ({ hostId, name }: { hostId: string; name: string }) => api.addCaseHostAliases(caseId, hostId, { aliases: [name], reason: "Name the evidence gives itself" }),
    onSuccess: refresh,
  });
  const dismissMutation = useMutation({
    mutationFn: (key: string) => api.dismissCaseHostCandidate(caseId, { key, reason: "Analyst: different machines" }),
    onSuccess: refresh,
  });

  const candidates = (hostsQuery.data?.host_candidates ?? []).filter((item) => Array.isArray(item.hosts) && item.hosts.length > 0);
  if (!candidates.length) return null;
  const busy = mergeMutation.isPending || aliasMutation.isPending || dismissMutation.isPending;
  const error = [mergeMutation.error, aliasMutation.error, dismissMutation.error].find((item) => item instanceof Error) as Error | undefined;

  if (mode === "banner") {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber/40 bg-amber/10 px-4 py-3 text-sm" data-testid="host-identity-banner">
        <p className="min-w-0 text-ink">
          <span className="font-semibold text-amber">{candidateTitle(candidates[0])}.</span> {candidates[0].reason}
          {candidates.length > 1 ? <span className="text-muted"> ({candidates.length - 1} more)</span> : null}
        </p>
        <Link to={`/cases/${caseId}/hosts`} className="shrink-0 rounded-xl border border-amber/40 px-3 py-1.5 text-xs text-amber hover:bg-amber/10">
          Review hosts
        </Link>
      </div>
    );
  }

  return (
    <section className="rounded-[28px] border border-amber/40 bg-amber/10 p-6" data-testid="host-identity-candidates">
      <p className="font-mono text-xs uppercase tracking-[0.18em] text-amber">Check these hosts</p>
      <div className="mt-4 space-y-3">
        {candidates.map((candidate) => {
          const [first, second] = candidate.hosts;
          return (
            <article key={candidate.key ?? candidate.reason} className="rounded-2xl border border-amber/30 bg-abyss/60 p-4" data-testid="host-identity-candidate">
              <p className="font-semibold text-ink">{candidateTitle(candidate)}</p>
              <p className="mt-1 text-sm text-muted">{candidate.reason}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                {second ? (
                  <>
                    <button type="button" disabled={busy} onClick={() => mergeMutation.mutate({ keep: first, other: second })} className="rounded-xl border border-amber/40 px-3 py-1.5 text-xs text-amber disabled:opacity-50">
                      Merge as {first.display_name}
                    </button>
                    <button type="button" disabled={busy} onClick={() => mergeMutation.mutate({ keep: second, other: first })} className="rounded-xl border border-amber/40 px-3 py-1.5 text-xs text-amber disabled:opacity-50">
                      Merge as {second.display_name}
                    </button>
                  </>
                ) : candidate.reported_name ? (
                  <button type="button" disabled={busy} onClick={() => aliasMutation.mutate({ hostId: first.id, name: candidate.reported_name! })} className="rounded-xl border border-amber/40 px-3 py-1.5 text-xs text-amber disabled:opacity-50">
                    Add {candidate.reported_name} as a name of {first.display_name}
                  </button>
                ) : null}
                {candidate.key ? (
                  <button type="button" disabled={busy} onClick={() => dismissMutation.mutate(candidate.key!)} className="rounded-xl border border-line px-3 py-1.5 text-xs text-muted disabled:opacity-50">
                    {second ? "Different machines" : "Leave as is"}
                  </button>
                ) : null}
              </div>
            </article>
          );
        })}
      </div>
      {error ? <p className="mt-3 text-sm text-danger">{error.message}</p> : null}
    </section>
  );
}
