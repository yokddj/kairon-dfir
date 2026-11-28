import { ARTIFACT_CATEGORIES, type ArtifactTypeEntry } from "../../lib/artifactCategories";

type Origin = "" | "disk" | "memory";

function formatCount(value: number): string {
  return value.toLocaleString("en-US");
}

/**
 * Category cards and one "Artifact type" list narrowed to the chosen category: the two levels
 * of the same choice, so the type is never offered twice. Disk/Memory appears only when the
 * case holds both.
 */
export default function ArtifactPicker({
  entries,
  category,
  artifactType,
  origin,
  hasDisk,
  hasMemory,
  onChange,
}: {
  entries: ArtifactTypeEntry[];
  category: string;
  artifactType: string;
  origin: Origin;
  hasDisk: boolean;
  hasMemory: boolean;
  onChange: (next: { category: string; artifactType: string; origin: Origin }) => void;
}) {
  const visible = entries.filter((entry) => (origin === "memory" ? entry.memory : origin === "disk" ? !entry.memory : true));
  const total = visible.reduce((sum, entry) => sum + entry.count, 0);
  const categoryLabel = ARTIFACT_CATEGORIES.find((item) => item.id === category)?.label;
  const inCategory = category ? visible.filter((entry) => entry.category === category) : visible;
  const groups = ARTIFACT_CATEGORIES.filter((item) => !category || item.id === category)
    .map((item) => ({ ...item, entries: inCategory.filter((entry) => entry.category === item.id) }))
    .filter((group) => group.entries.length);
  // A type picked before the list was narrowed stays selectable, so the select never loses its value.
  const selectedMissing = artifactType && !inCategory.some((entry) => entry.value === artifactType);

  return (
    <div className="mt-5 space-y-3" data-testid="artifact-picker">
      <div className="flex gap-2 overflow-x-auto pb-1" role="group" aria-label="Artifact category">
        <button
          type="button"
          aria-pressed={!category}
          onClick={() => onChange({ category: "", artifactType: "", origin })}
          className={`min-w-[104px] shrink-0 rounded-2xl border px-3.5 py-2 text-left ${!category ? "border-accent/50 bg-accent/10" : "border-line bg-panel/60 hover:border-accent/30"}`}
        >
          <span className={`block text-sm font-medium ${!category ? "text-accent" : "text-ink"}`}>All</span>
          <span className="block font-mono text-[11px] text-muted">{formatCount(total)}</span>
        </button>
        {ARTIFACT_CATEGORIES.map((item) => {
          const items = visible.filter((entry) => entry.category === item.id);
          const count = items.reduce((sum, entry) => sum + entry.count, 0);
          const active = category === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-pressed={active}
              disabled={!items.length}
              title={items.length ? items.map((entry) => entry.label).join(", ") : "Nothing of this kind in the case"}
              onClick={() => onChange({ category: item.id, artifactType: "", origin })}
              className={`min-w-[104px] shrink-0 rounded-2xl border px-3.5 py-2 text-left disabled:cursor-default disabled:opacity-35 ${active ? "border-accent/50 bg-accent/10" : "border-line bg-panel/60 hover:border-accent/30"}`}
            >
              <span className={`block whitespace-nowrap text-sm font-medium ${active ? "text-accent" : "text-ink"}`}>{item.label}</span>
              <span className="block font-mono text-[11px] text-muted">{items.length ? formatCount(count) : "none"}</span>
            </button>
          );
        })}
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2">
          <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted">Artifact type</span>
          <select
            aria-label="Artifact type"
            value={artifactType}
            onChange={(event) => onChange({ category, artifactType: event.target.value, origin })}
            className="min-w-[260px] max-w-full rounded-xl border border-accent/40 bg-abyss/80 px-3 py-2 text-sm outline-none focus:border-accent/60"
          >
            <option value="">{categoryLabel ? `All in ${categoryLabel}` : "All artifact types"} ({inCategory.length})</option>
            {selectedMissing ? <option value={artifactType}>{artifactType}</option> : null}
            {groups.map((group) => (
              <optgroup key={group.id} label={group.label}>
                {group.entries.map((entry) => (
                  <option key={entry.value} value={entry.value}>
                    {entry.label} · {formatCount(entry.count)}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </label>
        {hasDisk && hasMemory ? (
          <div className="inline-flex overflow-hidden rounded-xl border border-line" role="group" aria-label="Source">
            {(
              [
                ["", "Disk + memory"],
                ["disk", "Disk"],
                ["memory", "Memory"],
              ] as const
            ).map(([value, label]) => (
              <button
                key={value || "both"}
                type="button"
                aria-pressed={origin === value}
                onClick={() => onChange({ category: "", artifactType: "", origin: value })}
                className={`px-3 py-2 text-xs ${origin === value ? "bg-accent/15 text-accent" : "text-muted hover:text-ink"}`}
              >
                {label}
              </button>
            ))}
          </div>
        ) : null}
      </div>
    </div>
  );
}
