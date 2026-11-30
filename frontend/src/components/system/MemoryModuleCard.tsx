import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { AgentActionButton, AgentRequestStatus, latestRequest, useHostAgent } from "./HostAgent";
import { recentRequest } from "./UpdatesSection";

export const MEMORY_MODULE_QUERY_KEY = ["admin-memory-module"];

const ENABLE_CONFIRM =
  "Turn memory analysis on? The host agent backs up the database, builds the memory worker (it downloads Volatility 3 and MemProcFS, which takes several minutes) and restarts Kairon. " +
  "MemProcFS is licensed under the AGPL-3.0 and Volatility 3 under its own license; the YARA rules of MemProcFS stay off until accepted separately below.";
const DISABLE_CONFIRM =
  "Turn memory analysis off? The host agent backs up the database, stops the memory worker and restarts Kairon. Memory images already in cases are kept, but cannot be analysed until it is turned on again.";

/** Whether this deployment has memory analysis, with the action to turn it on or off. */
export default function MemoryModuleCard() {
  const queryClient = useQueryClient();
  const moduleQuery = useQuery({ queryKey: MEMORY_MODULE_QUERY_KEY, queryFn: api.getMemoryModule, retry: false });
  const agent = useHostAgent();
  const request = recentRequest(latestRequest(agent.data, "memory"));
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    // Once the agent has switched it, read the new state and the settings it shows or hides.
    if (request?.state === "done") {
      void queryClient.invalidateQueries({ queryKey: MEMORY_MODULE_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: ["admin-instance-settings"] });
      void queryClient.invalidateQueries({ queryKey: ["system-capabilities"] });
    }
  }, [request?.id, request?.state, queryClient]);

  const data = moduleQuery.data;
  if (!data) {
    return moduleQuery.isError ? (
      <div className="rounded-3xl border border-line bg-panel/70 p-5 shadow-panel" data-testid="memory-module">
        <p className="font-mono text-xs uppercase tracking-[0.18em] text-accent">Memory analysis</p>
        <p className="mt-2 text-sm text-muted">Whether memory analysis is on could not be read.</p>
      </div>
    ) : null;
  }
  const target = data.enabled ? "off" : "on";
  const command = `./scripts/setup.sh --set-memory ${target}`;
  const workerDown = data.enabled && data.worker_online === false;

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="rounded-3xl border border-line bg-panel/70 p-5 shadow-panel" data-testid="memory-module">
      <p className="font-mono text-xs uppercase tracking-[0.18em] text-accent">Memory analysis</p>
      <p className="mt-2 text-sm font-semibold text-ink" data-testid="memory-module-state">
        {data.enabled ? "On" : "Off"}
      </p>
      <p className="mt-1 text-sm text-muted">
        {data.enabled
          ? "Memory images (RAM dumps) can be uploaded and analysed with Volatility 3 and MemProcFS."
          : "Memory images (RAM dumps) cannot be uploaded or analysed. Turning it on builds the memory worker with Volatility 3 and MemProcFS."}
      </p>
      {workerDown ? (
        <p className="mt-2 text-sm text-amber" data-testid="memory-module-worker-down">
          No memory worker is running, so memory analyses wait in the queue. On the server: docker compose --profile memory up -d memory-worker
        </p>
      ) : null}
      {agent.data?.available ? (
        <AgentActionButton
          label={data.enabled ? "Turn memory analysis off" : "Turn memory analysis on"}
          confirmText={data.enabled ? DISABLE_CONFIRM : ENABLE_CONFIRM}
          payload={{ action: "memory", memory: target }}
        />
      ) : (
        <div className="mt-3">
          <p className="text-xs text-slate-400">To turn it {target}, run on the server, from the Kairon DFIR directory (or enable the host agent to do it from here: ./scripts/host-agent.sh enable):</p>
          <pre className="mt-2 overflow-x-auto rounded-xl bg-abyss/90 p-3 text-sm text-slate-200">{command}</pre>
          <button type="button" onClick={() => void copy()} className="mt-2 rounded-2xl border border-line bg-abyss/80 px-4 py-2 text-sm text-muted">
            {copied ? "Copied" : "Copy command"}
          </button>
        </div>
      )}
      {request ? <AgentRequestStatus request={request} /> : null}
    </div>
  );
}
