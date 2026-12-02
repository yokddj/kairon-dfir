import type { EventView } from "../components/EventTable";

export type UiArtifactDefinition = {
  id: string;
  label: string;
  aliases?: string[];
  platforms: string[];
  view: EventView | "execution" | "persistence" | "auto";
  hiddenFromMain?: boolean;
  platformShortcut?: boolean;
};

const ARTIFACT_REGISTRY: UiArtifactDefinition[] = [
  { id: "evtx", label: "Windows Events", aliases: ["windows_event"], platforms: ["windows"], view: "evtx" },
  { id: "powershell", label: "PowerShell", platforms: ["windows"], view: "powershell" },
  { id: "prefetch", label: "Prefetch", platforms: ["windows"], view: "execution" },
  { id: "shimcache", label: "Shimcache", aliases: ["appcompat"], platforms: ["windows"], view: "execution_artifacts" },
  { id: "amcache", label: "Amcache", platforms: ["windows"], view: "execution_artifacts" },
  { id: "lnk", label: "LNK / Shortcuts", platforms: ["windows"], view: "execution" },
  { id: "wer", label: "Crash & hang reports (WER)", aliases: ["wer_report"], platforms: ["windows"], view: "auto" },
  { id: "jumplist", label: "Jump Lists", platforms: ["windows"], view: "jumplist" },
  { id: "browser", label: "Browser History", platforms: ["windows", "linux", "macos"], view: "browser" },
  { id: "service", label: "Services", aliases: ["services"], platforms: ["windows"], view: "persistence" },
  { id: "scheduled_task", label: "Scheduled Tasks", aliases: ["scheduled_tasks"], platforms: ["windows"], view: "persistence" },
  { id: "registry", label: "Registry", aliases: ["registry_event", "registry_command"], platforms: ["windows", "memory"], view: "registry" },
  { id: "defender", label: "Defender", platforms: ["windows"], view: "defender" },
  { id: "usb", label: "USB", platforms: ["windows"], view: "usb" },
  { id: "recycle_bin", label: "Recycle Bin", platforms: ["windows"], view: "recycle_bin" },
  { id: "shellbags", label: "Shellbags", aliases: ["shellbag"], platforms: ["windows"], view: "shellbags" },
  { id: "cloud_sync", label: "Cloud Sync", aliases: ["cloud"], platforms: ["windows"], view: "cloud_sync" },
  { id: "autoruns", label: "Autoruns", aliases: ["autorun"], platforms: ["windows"], view: "autoruns" },
  { id: "startup_persistence", label: "Startup & Persistence", aliases: ["registry_persistence"], platforms: ["windows"], view: "autoruns" },
  { id: "persistence_sniper", label: "Persistence checks (PyrsistenceSniper)", platforms: ["windows", "linux"], view: "auto" },
  { id: "bits", label: "BITS", platforms: ["windows"], view: "bits" },
  { id: "wmi", label: "WMI", platforms: ["windows"], view: "wmi" },
  { id: "windows_ui", label: "Windows UI", platforms: ["windows"], view: "auto" },
  { id: "srum", label: "SRUM", platforms: ["windows"], view: "srum" },
  { id: "mft", label: "MFT", platforms: ["windows"], view: "mft" },
  { id: "ntfs", label: "NTFS / USN Journal", aliases: ["usn"], platforms: ["windows"], view: "filesystem" },
  { id: "motw", label: "MOTW / Downloaded Files", aliases: ["zone_identifier"], platforms: ["windows"], view: "auto" },
  { id: "email", label: "Email Artifacts", platforms: ["windows", "linux"], view: "auto" },
  { id: "user_activity", label: "User Activity", platforms: ["windows"], view: "auto" },
  { id: "userassist", label: "UserAssist", platforms: ["windows"], view: "auto" },
  { id: "recentdocs", label: "RecentDocs", platforms: ["windows"], view: "auto" },
  { id: "runmru", label: "RunMRU", platforms: ["windows"], view: "auto" },
  { id: "opensavemru", label: "OpenSaveMRU", platforms: ["windows"], view: "auto" },
  { id: "network", label: "Network", platforms: ["windows", "linux", "memory"], view: "network" },
  // DNS activity rarely has its own artifact.type facet -- most of it lives
  // inside Windows Events (Sysmon 22 "sysmon_dns_query") or a dedicated
  // network export (event.type dns_query/dns_query_failed/dns_cache_entry/
  // dns_config). This entry is matched by event type, not artifact type --
  // see DNS_EVENT_TYPES in ArtifactExplorer.tsx -- so it always appears as
  // its own selectable view instead of only when a standalone "dns"
  // artifact.type facet happens to exist.
  { id: "dns", label: "DNS", platforms: ["windows", "linux"], view: "network" },
  { id: "linux_journal", label: "Journal", platforms: ["linux"], view: "evtx", platformShortcut: true },
  { id: "linux_auth", label: "Auth Logs", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_lastlog", label: "Lastlog", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_syslog", label: "Syslog", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_container", label: "Containers", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_database", label: "Databases", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_vpn", label: "VPN", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_k8s_audit", label: "Kubernetes Audit", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_persistence", label: "Persistence Config", platforms: ["linux", "macos"], view: "persistence", platformShortcut: true },
  { id: "linux_cloud_init", label: "cloud-init", platforms: ["linux"], view: "auto", platformShortcut: true },
  { id: "linux_fail2ban", label: "fail2ban", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_generic_log", label: "Other Text Logs", platforms: ["linux", "macos"], view: "network", platformShortcut: true },
  { id: "linux_audit", label: "Audit (auditd)", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_apache", label: "Web Server Logs", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_exim", label: "Exim Logs", platforms: ["linux"], view: "network", platformShortcut: true },
  { id: "linux_shell_history", label: "Shell History", platforms: ["linux", "macos"], view: "execution", platformShortcut: true },
  { id: "linux_app_history", label: "Application History", platforms: ["linux"], view: "execution", platformShortcut: true },
  { id: "linux_ssh", label: "SSH", platforms: ["linux", "macos"], view: "network", platformShortcut: true },
  { id: "linux_network", label: "Network Config", platforms: ["linux", "macos"], view: "network", platformShortcut: true },
  { id: "linux_cron", label: "Cron", platforms: ["linux", "macos"], view: "persistence", platformShortcut: true },
  { id: "linux_systemd", label: "Systemd Units", platforms: ["linux"], view: "persistence", platformShortcut: true },
  { id: "linux_identity", label: "Users & Groups", platforms: ["linux"], view: "auto", platformShortcut: true },
  { id: "linux_sudoers", label: "Sudoers", platforms: ["linux", "macos"], view: "persistence", platformShortcut: true },
  { id: "linux_packages", label: "Packages", platforms: ["linux"], view: "auto", platformShortcut: true },
  { id: "linux_os_info", label: "OS Info", platforms: ["linux"], view: "auto", platformShortcut: true },
  { id: "linux_timezone", label: "Timezone", platforms: ["linux", "macos"], view: "auto", platformShortcut: true },
  { id: "macos_launchd", label: "LaunchAgents & LaunchDaemons", aliases: ["launch_agent", "launch_daemon"], platforms: ["macos"], view: "persistence", platformShortcut: true },
  { id: "macos_quarantine", label: "Quarantine (downloads)", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_knowledgec", label: "KnowledgeC (app & device usage)", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_tcc", label: "TCC privacy permissions", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_logs", label: "System logs (install, wifi, launchd)", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_accounts", label: "Local accounts (dslocal)", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_sessions", label: "Unified Logs: sessions & screen", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_app_execution", label: "Unified Logs: app execution (Gatekeeper, XProtect)", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_installs", label: "Unified Logs: installations", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_disks", label: "Unified Logs: disks & USB", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_accounts", label: "Unified Logs: accounts & authorization", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_remote_access", label: "Unified Logs: sudo, SSH & screen sharing", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_kernel_extensions", label: "Unified Logs: kernel extensions", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "macos_ul_other", label: "Unified Logs: other (all mode)", platforms: ["macos"], view: "auto", platformShortcut: false },
  { id: "macos_unified_logs", label: "Unified Logs (source)", platforms: ["macos"], view: "auto" },
  { id: "macos_recent_items", label: "Recent items & favourites", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "uac_bodyfile", label: "File listing (UAC bodyfile)", platforms: ["linux", "macos"], view: "auto" },
  { id: "macos_fsevents", label: "FSEvents (searched on demand)", platforms: ["macos"], view: "auto" },
  { id: "macos_system_info", label: "System version", platforms: ["macos"], view: "auto", platformShortcut: true },
  { id: "uac_live_response", label: "UAC live response", platforms: ["linux", "macos"], view: "auto", platformShortcut: true },
  { id: "netscaler_config", label: "NetScaler Config (ns.conf)", platforms: ["bsd"], view: "persistence", platformShortcut: true },
  { id: "process", label: "Processes", platforms: ["memory"], view: "execution" },
  { id: "vads", label: "VADs", aliases: ["vad"], platforms: ["memory"], view: "auto" },
  { id: "dlls", label: "DLLs", aliases: ["dll"], platforms: ["memory"], view: "auto" },
  { id: "handles", label: "Handles", platforms: ["memory"], view: "auto" },
];

const ARTIFACT_LOOKUP = new Map<string, UiArtifactDefinition>();
for (const definition of ARTIFACT_REGISTRY) {
  ARTIFACT_LOOKUP.set(definition.id, definition);
  for (const alias of definition.aliases ?? []) ARTIFACT_LOOKUP.set(alias, definition);
}

export function getArtifactDefinition(value: string | null | undefined): UiArtifactDefinition | null {
  const normalized = String(value || "").trim().toLowerCase();
  if (!normalized) return null;
  return ARTIFACT_LOOKUP.get(normalized) ?? null;
}

export function artifactLabel(value: string | null | undefined): string {
  const normalized = String(value || "").trim().toLowerCase();
  if (normalized === "ntfs") return "NTFS";
  const definition = getArtifactDefinition(value);
  if (definition) return definition.label;
  const raw = String(value || "").trim();
  if (!raw) return "-";
  return raw.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function canonicalArtifactView(value: string | null | undefined): string {
  return getArtifactDefinition(value)?.id ?? String(value || "");
}

export function artifactEventView(value: string | null | undefined): EventView | "auto" {
  const definition = getArtifactDefinition(value);
  if (!definition) return "auto";
  if (definition.view === "execution") return "execution";
  if (definition.view === "persistence") return "persistence";
  return definition.view;
}

export function artifactOptions(values: string[], extras: string[] = []): string[] {
  const options = new Set(values.filter(Boolean));
  extras.forEach((value) => options.add(value));
  return Array.from(options).sort((left, right) => artifactLabel(left).localeCompare(artifactLabel(right)));
}

export function artifactOptionsForPlatforms(platforms: string[], options?: { shortcutOnly?: boolean }): string[] {
  const selected = new Set(platforms.map((item) => item.toLowerCase()));
  return ARTIFACT_REGISTRY.filter((entry) => entry.platforms.some((platform) => selected.has(platform)) && (!options?.shortcutOnly || entry.platformShortcut)).map((entry) => entry.id);
}

/**
 * The indexed artifact.type values behind a view id: the id and its aliases ("evtx" is indexed as
 * "windows_event"). Startup & Persistence is the registry_persistence documents.
 */
export function artifactTypeSearchValues(value: string | null | undefined): string[] {
  const definition = getArtifactDefinition(value);
  if (!definition) return value ? [String(value)] : [];
  if (definition.id === "startup_persistence") return ["registry_persistence"];
  return [definition.id, ...(definition.aliases ?? [])];
}
