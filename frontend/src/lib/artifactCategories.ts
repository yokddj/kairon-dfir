import { canonicalArtifactView } from "./artifactRegistry";

/** The groups Search offers above the artifact type list: one click narrows to all of them. */
export const ARTIFACT_CATEGORIES = [
  { id: "execution", label: "Execution" },
  { id: "persistence", label: "Persistence" },
  { id: "logons", label: "Logons & accounts" },
  { id: "browsers", label: "Browsers & downloads" },
  { id: "logs", label: "System logs" },
  { id: "files", label: "Files" },
  { id: "devices", label: "Devices, network & cloud" },
  { id: "system", label: "System & registry" },
  { id: "memory", label: "Memory" },
] as const;

export type ArtifactCategoryId = (typeof ARTIFACT_CATEGORIES)[number]["id"];

// By canonical artifact id (see artifactRegistry); aliases resolve to it first.
const CATEGORY_BY_ARTIFACT: Record<string, ArtifactCategoryId> = {
  prefetch: "execution", amcache: "execution", shimcache: "execution", userassist: "execution", srum: "execution", bits: "execution",
  powershell: "execution", linux_shell_history: "execution", linux_app_history: "execution", macos_knowledgec: "execution",
  macos_ul_app_execution: "execution", process: "execution", runmru: "execution", wer: "execution",
  service: "persistence", scheduled_task: "persistence", autoruns: "persistence", startup_persistence: "persistence", wmi: "persistence",
  linux_persistence: "persistence", linux_cron: "persistence", linux_systemd: "persistence", linux_sudoers: "persistence",
  macos_launchd: "persistence", netscaler_config: "persistence",
  linux_auth: "logons", linux_lastlog: "logons", linux_identity: "logons", linux_ssh: "logons", macos_accounts: "logons",
  macos_ul_accounts: "logons", macos_ul_remote_access: "logons", macos_ul_sessions: "logons", macos_tcc: "logons",
  windows_sam_identity: "logons", windows_profile_list: "logons",
  browser: "browsers", motw: "browsers", macos_quarantine: "browsers", email: "browsers",
  evtx: "logs", defender: "logs", detection: "logs", linux_journal: "logs", linux_syslog: "logs", linux_audit: "logs",
  linux_apache: "logs", linux_exim: "logs", linux_generic_log: "logs", linux_fail2ban: "logs", linux_k8s_audit: "logs",
  linux_cloud_init: "logs", linux_vpn: "logs", linux_database: "logs", macos_logs: "logs", macos_ul_installs: "logs",
  macos_ul_kernel_extensions: "logs", macos_ul_other: "logs", macos_unified_logs: "logs", linux_packages: "logs",
  generic_csv: "logs", generic_json: "logs",
  mft: "files", ntfs: "files", recycle_bin: "files", shellbags: "files", lnk: "files", jumplist: "files", recentdocs: "files",
  opensavemru: "files", macos_recent_items: "files", uac_bodyfile: "files", macos_fsevents: "files", user_activity: "files",
  windows_ui: "files",
  usb: "devices", cloud_sync: "devices", network: "devices", dns: "devices", linux_network: "devices", linux_container: "devices",
  macos_ul_disks: "devices",
  registry: "system", windows_system_hive_facts: "system", linux_os_info: "system", linux_timezone: "system",
  macos_system_info: "system", uac_live_response: "system",
};

/**
 * Families of the memory index (Volatility and MemProcFS results). Search reaches them by artifact
 * type like any other; command_lines and raw_observations are other views of the same processes,
 * so they are not listed on their own.
 */
export const MEMORY_FAMILY_LABELS: Record<string, string> = {
  processes: "Processes",
  network: "Network connections",
  modules: "DLLs and modules",
  handles: "Handles",
  kernel: "Kernel modules",
  drivers: "Drivers",
  suspicious: "Injected code (malfind)",
  vads: "VADs",
  registry: "Registry (memory)",
  shell_history: "Console and shell history",
  environment: "Environment variables",
  sids: "SIDs",
  privileges: "Privileges",
  system: "System info",
};

// Timelines MemProcFS's forensic scan recovered from a memory image, indexed as memprocfs_<name>.
const MEMPROCFS_TYPE_LABELS: Record<string, string> = {
  amcache: "Amcache", eventlog: "Event logs", kernelobject: "Kernel objects", ntfs: "NTFS files",
  prefetch: "Prefetch", registry: "Registry", task: "Scheduled tasks", web: "Web history",
  process: "Processes", net: "Network", thread: "Threads", shtask: "Scheduled tasks",
};

/** "memprocfs_ntfs" reads "MemProcFS: NTFS files"; other values are left to the caller's labels. */
export function memprocfsTypeLabel(value: string): string | null {
  if (!value.startsWith("memprocfs_")) return null;
  const name = value.slice("memprocfs_".length);
  const label = MEMPROCFS_TYPE_LABELS[name] ?? name.replace(/_/g, " ").replace(/^./, (first) => first.toUpperCase());
  return `MemProcFS: ${label}`;
}

export function isMemoryFamily(value: string): boolean {
  return value in MEMORY_FAMILY_LABELS;
}

/** The category an indexed artifact type belongs to; anything unknown is shown under System logs. */
export function artifactCategory(artifactType: string): ArtifactCategoryId {
  const value = String(artifactType || "").toLowerCase();
  if (value.startsWith("memprocfs_")) return "memory";
  return CATEGORY_BY_ARTIFACT[canonicalArtifactView(value)] ?? CATEGORY_BY_ARTIFACT[value] ?? "logs";
}

export type ArtifactTypeEntry = { value: string; label: string; category: ArtifactCategoryId; count: number; memory: boolean };

/** Memory families are kept apart from disk types that share a name ("network", "registry"). */
export const MEMORY_PREFIX = "memory:";

/**
 * One entry per artifact type the case holds: disk types from the facet counts, memory families
 * from the memory index (as "memory:<family>"). The caller leaves out types Search hides.
 */
export function caseArtifactTypes(diskCounts: Record<string, number>, memoryCounts: Record<string, number>, labelFor: (value: string) => string): ArtifactTypeEntry[] {
  const entries: ArtifactTypeEntry[] = Object.entries(diskCounts)
    .filter(([value, count]) => value && count > 0)
    .map(([value, count]) => ({ value, label: memprocfsTypeLabel(value) ?? labelFor(value), category: artifactCategory(value), count, memory: value.startsWith("memprocfs_") }));
  for (const [family, count] of Object.entries(memoryCounts)) {
    if (MEMORY_FAMILY_LABELS[family] && count > 0) entries.push({ value: `${MEMORY_PREFIX}${family}`, label: MEMORY_FAMILY_LABELS[family], category: "memory", count, memory: true });
  }
  return entries.sort((left, right) => left.label.localeCompare(right.label));
}

export type ArtifactSelection = { artifact_type: string[]; exclude_artifact_type: string[]; source_category: string };

/**
 * What Search sends for a choice of category, type and origin. Memory families lose their prefix;
 * a choice made only of memory families searches the memory index alone.
 */
export function resolveArtifactSelection(
  entries: ArtifactTypeEntry[],
  { types, category, origin }: { types: string[]; category: string; origin: "" | "disk" | "memory" },
): ArtifactSelection {
  const strip = (value: string) => (value.startsWith(MEMORY_PREFIX) ? value.slice(MEMORY_PREFIX.length) : value);
  let chosen = types.length ? types : category ? entries.filter((entry) => entry.category === category).map((entry) => entry.value) : [];
  const memoryValues = new Set(entries.filter((entry) => entry.memory).map((entry) => entry.value));
  const isMemory = (value: string) => memoryValues.has(value) || value.startsWith(MEMORY_PREFIX) || value.startsWith("memprocfs_");
  if (origin === "memory") chosen = chosen.length ? chosen.filter(isMemory) : [...memoryValues];
  const exclude = origin === "disk" ? [...memoryValues].map(strip) : [];
  if (origin === "disk") chosen = chosen.filter((value) => !isMemory(value));
  const onlyMemoryIndex = chosen.length > 0 && chosen.every((value) => value.startsWith(MEMORY_PREFIX));
  return {
    artifact_type: chosen.map(strip),
    exclude_artifact_type: exclude,
    source_category: onlyMemoryIndex ? "Memory" : "",
  };
}
