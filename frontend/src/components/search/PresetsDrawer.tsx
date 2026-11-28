import { useEffect, useState } from "react";

import type { SearchPreset, SearchPresetsResponse } from "../../api/client";

const OS_LABELS: Record<string, string> = { windows: "Windows", linux: "Linux", macos: "macOS" };
const GROUP_ORDER = ["Triage", "Execution", "Persistence", "Logons & accounts", "Browsers & downloads", "System logs", "Files", "Devices & cloud", "Memory"];

/**
 * The predefined searches, by OS and group. Those the case cannot answer stay visible, dimmed,
 * with the reason, so an empty list never reads as "nothing happened".
 */
export default function PresetsDrawer({ data, onApply, onClose }: { data: SearchPresetsResponse | undefined; onApply: (preset: SearchPreset) => void; onClose: () => void }) {
  const platforms = data?.platforms?.length ? data.platforms : ["windows", "linux", "macos"];
  const [os, setOs] = useState(platforms[0]);
  useEffect(() => {
    if (!platforms.includes(os)) setOs(platforms[0]);
  }, [os, platforms]);
  const items = (data?.items ?? []).filter((item) => item.os.includes(os));
  const groups = GROUP_ORDER.map((group) => ({ group, items: items.filter((item) => item.group === group) })).filter((entry) => entry.items.length);
  const available = items.filter((item) => item.available).length;

  return (
    <section className="mt-4 rounded-[24px] border border-amber/40 bg-abyss/70 p-5" data-testid="search-presets-drawer" aria-label="Predefined searches">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-ink">Predefined searches</h3>
          <p className="mt-1 text-sm text-muted">
            {available} of {items.length} can run on this case. The rest need data the case does not have; each says what.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="inline-flex overflow-hidden rounded-xl border border-line" role="group" aria-label="Operating system">
            {["windows", "linux", "macos"].map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={os === value}
                onClick={() => setOs(value)}
                className={`px-3 py-1.5 text-xs ${os === value ? "bg-amber/15 text-amber" : "text-muted hover:text-ink"}`}
              >
                {OS_LABELS[value]}
                {data?.platforms?.includes(value) ? " · in case" : ""}
              </button>
            ))}
          </div>
          <button type="button" onClick={onClose} className="rounded-xl border border-line px-3 py-1.5 text-xs text-muted hover:text-ink">
            Close
          </button>
        </div>
      </header>
      {!data ? <p className="mt-4 text-sm text-muted">Loading...</p> : null}
      <div className="mt-4 grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {groups.map(({ group, items: groupItems }) => (
          <div key={group}>
            <p className="mb-2 font-mono text-[11px] uppercase tracking-[0.16em] text-muted">{group}</p>
            <div className="space-y-2">
              {groupItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-disabled={!item.available}
                  onClick={() => {
                    if (item.available) onApply(item);
                  }}
                  title={item.available ? item.description : `${item.reason}. ${item.description}`}
                  className={`block w-full rounded-2xl border px-3 py-2.5 text-left ${item.available ? "border-line bg-panel/60 hover:border-amber/50" : "cursor-default border-line/60 opacity-45"}`}
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium text-ink">{item.label}</span>
                    {item.source === "memory" ? <span className="rounded-full border border-line px-2 py-0.5 font-mono text-[10px] uppercase tracking-[0.12em] text-muted">memory</span> : null}
                  </span>
                  <span className="mt-0.5 block text-xs text-muted">{item.available ? item.description : item.reason}</span>
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
