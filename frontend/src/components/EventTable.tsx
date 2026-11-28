import { Fragment, useEffect, useMemo, useState } from "react";
import EventSummary from "./EventSummary";
import PivotValue from "./PivotValue";
import TagPill from "./TagPill";
import { useTimezonePreference } from "../context/TimezoneContext";
import ColumnResizeHandle from "./table/ColumnResizeHandle";
import { useResizableColumns } from "./table/useResizableColumns";
import { copyToClipboard, formatTimestamp } from "../lib/time";
import { compareValues, getNestedValue, nextSortDirection } from "../lib/sorting";
import { isPresent, presentationProfileForItems, renderPresentationValue, type PresentationProfile } from "../lib/eventPresentationProfiles";
import { artifactLabel } from "../lib/artifactRegistry";

// Maps a column's resolved sort field to the simple filter-dimension name
// the parent's onFilterField/onExcludeField callbacks expect. Only fields
// with a reliable, universally-defined column (see the shared `host`/`user`
// Column objects in getColumns) are included -- deliberately conservative
// so a cell only offers "Filter by this"/"Exclude this" when clicking it
// unambiguously means one thing.
const PIVOT_FIELD_BY_SORT_FIELD: Record<string, string> = {
  "host.name": "host",
  "user.name": "user",
};

// Same idea as PIVOT_FIELD_BY_SORT_FIELD, but keyed by column.key instead --
// for columns that carry an unambiguous field meaning across every view that
// defines them (see the repeated "file_name"/"path"/"domain"/"program"
// Column objects in getColumns) but aren't in SortField/sortFieldForColumn
// today. "path" intentionally maps to "file_path": it mixes file.path,
// process.path, shellbag.path etc. depending on the view, which is exactly
// the same cross-source ambiguity the backend's file_path filter already
// resolves by matching several path fields at once (see PATH_FIELDS).
const PIVOT_FIELD_BY_COLUMN_KEY: Record<string, string> = {
  file_name: "file_name",
  path: "file_path",
  domain: "domain",
  program: "process_name",
  // Linux log profiles (see lib/eventPresentationProfiles.ts). Each of these columns renders the
  // raw field value, so the cell text is exactly what the filter should match. "ip" is a
  // structured filter; the rest are search-syntax shortcuts the parent turns into a query term.
  source_ip: "ip",
  destination_ip: "ip",
  process: "process",
  xff: "xff",
  verdict: "verdict",
  jail: "jail",
  protocol: "proto",
  web_server: "webserver",
  exe: "exe",
  audit_type: "audit",
  verb: "verb",
  resource: "resource",
  namespace: "namespace",
  decision: "decision",
  container: "container",
  image: "image",
  pod: "pod",
  stream: "stream",
  sender: "sender",
  recipient: "recipient",
  queue_id: "queue",
  mail_status: "mailstatus",
  mail_service: "mailservice",
  relay: "relay",
  db_engine: "dbengine",
  db_name: "database",
  db_command: "dbcommand",
  vpn_software: "vpn",
  vpn_ip: "vpnip",
  vpn_connection: "vpnconn",
};

export type SortField =
  | "timestamp"
  | "@timestamp"
  | "severity"
  | "event.severity"
  | "host"
  | "host.name"
  | "user"
  | "user.name"
  | "category"
  | "event.category"
  | "event.type"
  | "artifact"
  | "artifact.type"
  | "artifact.name"
  | "windows.event_id"
  | "file.created"
  | "file.modified"
  | "file.accessed"
  | "file.changed"
  | "file.size"
  | "mft.entry_number"
  | "mft.si_created"
  | "mft.si_modified"
  | "mft.si_accessed"
  | "mft.si_changed"
  | "mft.fn_created"
  | "mft.fn_modified"
  | "mft.fn_accessed"
  | "mft.fn_changed"
  | "process.name"
  | "network.source_ip"
  | "network.source_port"
  | "network.destination_ip"
  | "network.destination_port"
  | "destination.ip"
  | "destination.port"
  | "http.request.method"
  | "http.response.status_code"
  | "event.action"
  | "event.outcome"
  | "linux.sender"
  | "linux.recipient"
  | "linux.queue_id"
  | "linux.smtp_status"
  | "linux.line_number"
  | "risk_score";
export type SortOrder = "asc" | "desc";
// A cached resource has no title or file path; what matters is the page that
// loaded it and the server it came from.
function browserCache(item: Record<string, unknown>): Record<string, unknown> | null {
  const cache = ((item.browser as Record<string, unknown>) ?? {}).cache;
  return cache && typeof cache === "object" ? (cache as Record<string, unknown>) : null;
}

function browserCacheLoadedBy(item: Record<string, unknown>): string | null {
  const cache = browserCache(item);
  if (!cache) return null;
  const site = cache.top_frame_domain ?? cache.top_frame_site;
  return site ? `Loaded by ${String(site)}${cache.third_party ? " (third party)" : ""}` : "-";
}

function browserCacheServer(item: Record<string, unknown>): string | null {
  const cache = browserCache(item);
  if (!cache) return null;
  const ip = ((item.network as Record<string, unknown>) ?? {}).destination_ip;
  const parts = [ip ? String(ip) : null, cache.content_type ? String(cache.content_type) : null].filter(Boolean);
  return parts.length ? parts.join(" · ") : "-";
}

export type EventView = "auto" | "generic" | "evtx" | "filesystem" | "mft" | "execution" | "execution_artifacts" | "browser" | "network" | "srum" | "persistence" | "registry" | "defender" | "powershell" | "recycle_bin" | "shellbags" | "jumplist" | "usb" | "bits" | "wmi" | "autoruns" | "cloud_sync";

type Props = {
  items: Record<string, unknown>[];
  view?: EventView;
  sortBy?: SortField;
  sortOrder?: SortOrder;
  onSortChange?: (field: SortField) => void;
  selectedIds?: string[];
  onToggleSelect?: (eventId: string) => void;
  onViewProcessTree?: (item: Record<string, unknown>) => void;
  onCreateFinding?: (item: Record<string, unknown>) => void;
  onAroundEvent?: (item: Record<string, unknown>, windowMs: number) => void;
  onViewFileHistory?: (item: Record<string, unknown>) => void;
  /** Opens the page's own detail panel (Search: markings, related activity). */
  onOpenDetails?: (item: Record<string, unknown>) => void;
  onFilterField?: (field: string, value: string) => void;
  onExcludeField?: (field: string, value: string) => void;
};

type Column = { key: string; label: string; render: (item: Record<string, unknown>) => string; defaultVisible?: boolean; sortField?: SortField };

function sortFieldForColumn(key: string): SortField | null {
  if (key === "timestamp") return "@timestamp";
  if (key === "created") return "file.created";
  if (key === "modified") return "file.modified";
  if (key === "accessed") return "file.accessed";
  if (key === "changed") return "file.changed";
  if (key === "severity") return "event.severity";
  if (key === "host") return "host.name";
  if (key === "user") return "user.name";
  if (key === "category") return "event.category";
  if (key === "type") return "event.type";
  if (key === "artifact") return "artifact.type";
  if (key === "event_id") return "windows.event_id";
  if (key === "size") return "file.size";
  if (key === "mft_entry") return "mft.entry_number";
  if (key === "si_created") return "mft.si_created";
  if (key === "si_modified") return "mft.si_modified";
  if (key === "si_accessed") return "mft.si_accessed";
  if (key === "si_changed") return "mft.si_changed";
  if (key === "fn_created") return "mft.fn_created";
  if (key === "fn_modified") return "mft.fn_modified";
  if (key === "fn_accessed") return "mft.fn_accessed";
  if (key === "fn_changed") return "mft.fn_changed";
  if (key === "program" || key === "process") return "process.name";
  if (key === "registry_type") return "event.type";
  if (key === "registry_hive") return "artifact.type";
  if (key === "source") return "network.source_ip";
  if (key === "source_ip") return "network.source_ip";
  if (key === "source_port") return "network.source_port";
  if (key === "destination") return "network.destination_ip";
  if (key === "destination_ip") return "network.destination_ip";
  if (key === "destination_port") return "network.destination_port";
  if (key === "http_method") return "http.request.method";
  if (key === "http_status") return "http.response.status_code";
  if (key === "action") return "event.action";
  if (key === "outcome" || key === "smtp_outcome") return "event.outcome";
  if (key === "sender") return "linux.sender";
  if (key === "recipient") return "linux.recipient";
  if (key === "queue_id") return "linux.queue_id";
  if (key === "line_number") return "linux.line_number";
  return null;
}

function columnsFromProfile(profile: PresentationProfile): Column[] {
  return profile.columns.map((column) => ({
    key: column.key,
    label: column.label,
    defaultVisible: column.defaultVisible,
    sortField: sortFieldForColumn(column.key) ?? undefined,
    render: (item) => renderPresentationValue(item, column),
  }));
}

function semanticDetailSections(profile: PresentationProfile, item: Record<string, unknown>, timezone: string) {
  return profile.details.map((section) => ({
    ...section,
    rows: section.fields
      .map((field) => ({
        label: field.label,
        value: field.paths.includes("@timestamp") && isPresent(item["@timestamp"])
          ? formatTimestamp(item["@timestamp"], timezone)
          : renderPresentationValue(item, field),
      }))
      .filter((row) => row.value !== "-"),
  })).filter((section) => section.rows.length > 0);
}

function registryUserDisplay(item: Record<string, unknown>): string {
  const user = (item.user as Record<string, unknown>) ?? {};
  const name = String(user.name ?? "").trim();
  const sid = String(user.sid ?? "").trim();
  if (name && sid) return `${name} (${sid})`;
  return name || sid || "-";
}

function registryProcessServiceFile(item: Record<string, unknown>): string {
  const process = (item.process as Record<string, unknown>) ?? {};
  const service = (item.service as Record<string, unknown>) ?? {};
  const file = (item.file as Record<string, unknown>) ?? {};
  const destination = (item.destination as Record<string, unknown>) ?? {};
  const usb = (item.usb as Record<string, unknown>) ?? {};
  return String(
    process.path
      ?? process.command_line
      ?? service.image_path
      ?? service.name
      ?? file.path
      ?? destination.hostname
      ?? usb.serial
      ?? "-",
  );
}

function filesystemPath(item: Record<string, unknown>): string {
  const file = (item.file as Record<string, unknown>) ?? {};
  const mft = (item.mft as Record<string, unknown>) ?? {};
  return String(file.path ?? mft.full_path ?? mft.file_name ?? "-");
}

function jumplistPathType(item: Record<string, unknown>): string {
  const tags = new Set(((item.tags as string[]) ?? []).map((tag) => String(tag)));
  const file = (item.file as Record<string, unknown>) ?? {};
  if (tags.has("network_path")) return "Network";
  if (tags.has("usb_path") || tags.has("removable_media")) return "USB";
  if (tags.has("cloud_sync")) return "Cloud";
  if (file.is_directory === true || file.is_directory === "true") return "Folder";
  if (tags.has("document")) return "Document";
  if (tags.has("script")) return "Script";
  if (tags.has("executable")) return "Executable";
  return "File";
}

function executionArtifactTypeLabel(item: Record<string, unknown>): string {
  const eventType = String(((item.event as Record<string, unknown>) ?? {}).type ?? "");
  if (eventType === "execution_candidate") return "Execution candidate";
  if (eventType === "installed_program_observed") return "Installed program";
  if (eventType === "program_observed") return "Program observed";
  if (eventType === "file_observed") return "File observed";
  return eventType || "-";
}

function executionArtifactProgramFile(item: Record<string, unknown>): string {
  const amcache = (item.amcache as Record<string, unknown>) ?? {};
  const file = (item.file as Record<string, unknown>) ?? {};
  const process = (item.process as Record<string, unknown>) ?? {};
  const appcompat = (item.appcompat as Record<string, unknown>) ?? {};
  return String(amcache.file_name ?? amcache.program_name ?? file.name ?? process.name ?? appcompat.name ?? "-");
}

function executionArtifactSource(item: Record<string, unknown>): string {
  const execution = (item.execution as Record<string, unknown>) ?? {};
  const artifact = (item.artifact as Record<string, unknown>) ?? {};
  const source = String(execution.source ?? artifact.type ?? "").toLowerCase();
  if (source === "shimcache") return "Shimcache/AppCompatCache";
  if (source === "recentfilecache") return "RecentFileCache";
  if (source === "amcache") return "Amcache";
  return source || "-";
}

function executionArtifactInterpretation(item: Record<string, unknown>): string {
  const execution = (item.execution as Record<string, unknown>) ?? {};
  const appcompat = (item.appcompat as Record<string, unknown>) ?? {};
  return String(execution.interpretation ?? appcompat.interpretation ?? "-");
}

function powershellKeyEntity(item: Record<string, unknown>): string {
  const powershell = (item.powershell as Record<string, unknown>) ?? {};
  const normalized = (item.powershell_event_normalized as Record<string, unknown>) ?? {};
  const process = (item.process as Record<string, unknown>) ?? {};
  const event = (item.event as Record<string, unknown>) ?? {};
  return String(
    item.display_key_entity
      ?? normalized.key_entity
      ?? item.key_entity
      ?? powershell.script_path
      ?? powershell.command
      ?? powershell.host_application
      ?? process.command_line
      ?? event.type
      ?? "-",
  );
}

function powershellSnippet(item: Record<string, unknown>): string {
  const powershell = (item.powershell as Record<string, unknown>) ?? {};
  const normalized = (item.powershell_event_normalized as Record<string, unknown>) ?? {};
  const event = (item.event as Record<string, unknown>) ?? {};
  return String(item.display_snippet ?? normalized.snippet ?? powershell.command_preview ?? powershell.command ?? event.message ?? "-");
}

export function resolveView(view: EventView, items: Record<string, unknown>[]): EventView {
  if (view !== "auto") return view;
  const first = items[0];
  const artifactType = String(((first?.artifact as Record<string, unknown>) ?? {}).type ?? "");
  const category = String(((first?.event as Record<string, unknown>) ?? {}).category ?? "");
  if (artifactType === "mft") return "mft";
  if (artifactType === "usn" || category === "filesystem") return "filesystem";
  if (artifactType === "evtx" || category === "windows_event" || category === "logon") return "evtx";
  if (artifactType === "registry" || category === "registry") return "registry";
  if (artifactType === "amcache" || artifactType === "shimcache" || artifactType === "appcompat") return "execution_artifacts";
  if (artifactType === "srum") return "srum";
  if (artifactType === "defender" || category === "detection") return "defender";
  if (artifactType === "powershell" || category === "powershell") return "powershell";
  if (artifactType === "recycle_bin") return "recycle_bin";
  if (artifactType === "shellbags") return "shellbags";
  if (artifactType === "jumplist") return "jumplist";
  if (artifactType === "usb") return "usb";
  if (artifactType === "bits") return "bits";
  if (artifactType === "wmi") return "wmi";
  if (artifactType === "autoruns" || artifactType === "autorun") return "autoruns";
  if (artifactType === "cloud_sync") return "cloud_sync";
  if (((first?.usb as Record<string, unknown> | undefined)?.device_instance_id) || ((first?.usb as Record<string, unknown> | undefined)?.device_type)) return "usb";
  if (((first?.bits as Record<string, unknown> | undefined)?.job_id) || ((first?.bits as Record<string, unknown> | undefined)?.remote_url)) return "bits";
  if (((first?.wmi as Record<string, unknown> | undefined)?.namespace) || ((first?.wmi as Record<string, unknown> | undefined)?.consumer_name) || ((first?.wmi as Record<string, unknown> | undefined)?.filter_name)) return "wmi";
  if (((first?.autoruns as Record<string, unknown> | undefined)?.entry_location) || ((first?.persistence as Record<string, unknown> | undefined)?.mechanism)) return "autoruns";
  if (((first?.cloud as Record<string, unknown> | undefined)?.provider) || ((first?.cloud as Record<string, unknown> | undefined)?.sync_root)) return "cloud_sync";
  if (((first?.jumplist as Record<string, unknown> | undefined)?.source_file) || ((first?.jumplist as Record<string, unknown> | undefined)?.app_id)) return "jumplist";
  if (artifactType === "browser" || category === "web" || category === "file_transfer") return "browser";
  if (category === "execution") return "execution";
  if (category === "browser") return "browser";
  if (category === "network") return "network";
  if (artifactType === "scheduled_task" || category === "persistence" || category === "service" || category === "scheduled_task") return "persistence";
  return "generic";
}

function getColumns(view: EventView): Column[] {
  const timestamp = { key: "timestamp", label: "Timestamp", render: (item: Record<string, unknown>) => String(item["@timestamp"] ?? "No timestamp") };
  const severity = { key: "severity", label: "Severity", render: (item: Record<string, unknown>) => String(((item.event as Record<string, unknown>) ?? {}).severity ?? "info") };
  const host = { key: "host", label: "Host", render: (item: Record<string, unknown>) => String(((item.host as Record<string, unknown>) ?? {}).name ?? "-") };
  const user = { key: "user", label: "User", render: (item: Record<string, unknown>) => String(item.display_user ?? ((item.user as Record<string, unknown>) ?? {}).name ?? "-") };
  const tags = { key: "tags", label: "Tags", render: (item: Record<string, unknown>) => String(((item.tags as string[]) ?? []).join(", ")) };
  const summary = { key: "summary", label: "Summary", render: (item: Record<string, unknown>) => String(((item.event as Record<string, unknown>) ?? {}).message ?? "") };

  switch (view) {
    case "evtx":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "event_id", label: "Event ID", render: (item) => String(((item.windows as Record<string, unknown>) ?? {}).event_id ?? "-") },
        { key: "channel", label: "Channel", render: (item) => String(((item.windows as Record<string, unknown>) ?? {}).channel ?? "-") },
        { key: "provider", label: "Provider", render: (item) => String(((item.windows as Record<string, unknown>) ?? {}).provider ?? "-") },
        { key: "type", label: "Type", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        summary,
        tags,
      ];
    case "filesystem":
      return [
        timestamp,
        severity,
        host,
        { key: "file_name", label: "File Name", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).name ?? ((item.mft as Record<string, unknown>) ?? {}).file_name ?? "-") },
        { key: "extension", label: "Extension", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).extension ?? ((item.mft as Record<string, unknown>) ?? {}).extension ?? "-") },
        { key: "path", label: "Path", render: (item) => filesystemPath(item) },
        { key: "summary_score", label: "Summary Score", render: (item) => String(((item.mft as Record<string, unknown>) ?? {}).summary_score ?? "-") },
        {
          key: "summary_reasons",
          label: "Summary Reasons",
          render: (item) => {
            const reasons = ((item.mft as Record<string, unknown>) ?? {}).summary_reasons;
            return Array.isArray(reasons) ? reasons.join(", ") : String(reasons ?? "-");
          },
        },
        { key: "type", label: "Activity / Event Type", render: (item) => String((((item.event as Record<string, unknown>) ?? {}).type) ?? (((item.filesystem as Record<string, unknown>) ?? {}).activity) ?? "-") },
        { key: "size", label: "Size", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).size ?? "-") },
        {
          key: "deleted",
          label: "In Use / Deleted",
          render: (item) => {
            const file = (item.file as Record<string, unknown>) ?? {};
            const inUse = file.in_use;
            const deleted = file.deleted;
            if (deleted === true || deleted === "true") return "Deleted";
            if (inUse === false || inUse === "false") return "Not in use";
            if (inUse === true || inUse === "true") return "In use";
            return "-";
          },
        },
        { key: "artifact", label: "Source Artifact", render: (item) => String(((item.artifact as Record<string, unknown>) ?? {}).name ?? ((item.artifact as Record<string, unknown>) ?? {}).type ?? "-") },
        tags,
      ];
    case "mft": {
      // NTFS keeps four timestamps on each of $STANDARD_INFORMATION (SI) and
      // $FILE_NAME (FN) -- Created/Modified/Accessed/Changed ("MACB"; Changed
      // is the MFT-entry-modified time, updated whenever any metadata about
      // the file changes, and is the hardest of the four to forge since it
      // isn't settable via SetFileTime the way the other three are). All 8
      // are independently sortable (see sortFieldForColumn above) rather than
      // collapsed into the single derived "timestamp" every other view uses,
      // so an analyst isn't stuck with whichever one normalize_mft_row
      // happened to pick as the primary @timestamp.
      const mftDate = (field: "si_created" | "si_modified" | "si_accessed" | "si_changed" | "fn_created" | "fn_modified" | "fn_accessed" | "fn_changed") => (item: Record<string, unknown>) => String(((item.mft as Record<string, unknown>) ?? {})[field] ?? "-");
      return [
        timestamp,
        { key: "si_created", label: "SI Created", render: mftDate("si_created") },
        { key: "si_modified", label: "SI Modified", render: mftDate("si_modified") },
        { key: "si_accessed", label: "SI Accessed", render: mftDate("si_accessed") },
        { key: "si_changed", label: "SI Changed", render: mftDate("si_changed") },
        { key: "fn_created", label: "FN Created", render: mftDate("fn_created") },
        { key: "fn_modified", label: "FN Modified", render: mftDate("fn_modified") },
        { key: "fn_accessed", label: "FN Accessed", render: mftDate("fn_accessed") },
        { key: "fn_changed", label: "FN Changed", render: mftDate("fn_changed") },
        severity,
        host,
        { key: "file_name", label: "File Name", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).name ?? ((item.mft as Record<string, unknown>) ?? {}).file_name ?? "-") },
        { key: "extension", label: "Extension", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).extension ?? ((item.mft as Record<string, unknown>) ?? {}).extension ?? "-") },
        { key: "path", label: "Path", render: (item) => filesystemPath(item) },
        { key: "type", label: "Activity / Event Type", render: (item) => String((((item.event as Record<string, unknown>) ?? {}).type) ?? (((item.filesystem as Record<string, unknown>) ?? {}).activity) ?? "-") },
        { key: "size", label: "Size", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).size ?? "-") },
        {
          key: "deleted",
          label: "In Use / Deleted",
          render: (item) => {
            const file = (item.file as Record<string, unknown>) ?? {};
            const inUse = file.in_use;
            const deleted = file.deleted;
            if (deleted === true || deleted === "true") return "Deleted";
            if (inUse === false || inUse === "false") return "Not in use";
            if (inUse === true || inUse === "true") return "In use";
            return "-";
          },
        },
        { key: "artifact", label: "Source Artifact", render: (item) => String(((item.artifact as Record<string, unknown>) ?? {}).name ?? ((item.artifact as Record<string, unknown>) ?? {}).type ?? "-") },
        tags,
      ];
    }
    case "execution":
      return [
        timestamp,
        severity,
        host,
        user,
        // Linux shell-history rows (bash_history/zsh_history/the BSD
        // "<user> on <tty> shell_command=..." audit-log shape) have no
        // Windows-style execution/prefetch/process block at all -- without
        // these linux.* fallbacks every column here rendered "-" despite
        // the command itself being fully indexed and searchable.
        { key: "program", label: "Program/Process", render: (item) => String(((item.execution as Record<string, unknown>) ?? {}).program_name ?? ((item.process as Record<string, unknown>) ?? {}).name ?? ((item.linux as Record<string, unknown>) ?? {}).command ?? "-") },
        { key: "run_count", label: "Run count", render: (item) => String(((item.execution as Record<string, unknown>) ?? {}).run_count ?? ((item.prefetch as Record<string, unknown>) ?? {}).run_count ?? "-") },
        { key: "last_run", label: "Last run", render: (item) => String(((item.execution as Record<string, unknown>) ?? {}).last_run ?? ((item.prefetch as Record<string, unknown>) ?? {}).last_run ?? "-") },
        { key: "path", label: "Path", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).path ?? ((item.process as Record<string, unknown>) ?? {}).path ?? ((item.linux as Record<string, unknown>) ?? {}).terminal ?? "-") },
        { key: "source_pf", label: "Source PF", render: (item) => String(((item.prefetch as Record<string, unknown>) ?? {}).source_file ?? ((item.linux as Record<string, unknown>) ?? {}).source_file ?? "-") },
        { key: "artifact", label: "Source artifact", render: (item) => String(((item.artifact as Record<string, unknown>) ?? {}).name ?? "-") },
        tags,
      ];
    case "execution_artifacts":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "program_file", label: "Program / File", render: (item) => executionArtifactProgramFile(item) },
        { key: "path", label: "Path", render: (item) => String(((item.file as Record<string, unknown>) ?? {}).path ?? ((item.process as Record<string, unknown>) ?? {}).path ?? ((item.shimcache as Record<string, unknown>) ?? {}).path ?? ((item.appcompat as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "source", label: "Source", render: (item) => executionArtifactSource(item) },
        { key: "confidence", label: "Confidence", render: (item) => String(((item.execution as Record<string, unknown>) ?? {}).confidence ?? "-") },
        { key: "interpretation", label: "Interpretation", render: (item) => executionArtifactInterpretation(item) },
        { key: "type", label: "Type", render: (item) => executionArtifactTypeLabel(item) },
        tags,
      ];
    case "browser":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "browser", label: "Browser", render: (item) => String(((item.browser as Record<string, unknown>) ?? {}).name ?? ((item.browser as Record<string, unknown>) ?? {}).browser ?? "-") },
        { key: "profile", label: "Profile", render: (item) => String(((item.browser as Record<string, unknown>) ?? {}).profile ?? "-") },
        { key: "type", label: "Type", render: (item) => String(((item.browser as Record<string, unknown>) ?? {}).artifact_type ?? ((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        { key: "domain", label: "Domain", render: (item) => String(((item.url as Record<string, unknown>) ?? {}).domain ?? ((item.browser as Record<string, unknown>) ?? {}).domain ?? "-") },
        { key: "url_or_file", label: "URL / File", render: (item) => String(((item.url as Record<string, unknown>) ?? {}).full ?? ((item.browser as Record<string, unknown>) ?? {}).url ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "title", label: "Title / Filename", render: (item) => browserCacheLoadedBy(item) ?? String(((item.browser as Record<string, unknown>) ?? {}).title ?? ((item.file as Record<string, unknown>) ?? {}).name ?? ((item.download as Record<string, unknown>) ?? {}).file_name ?? ((item.browser as Record<string, unknown>) ?? {}).search_terms ?? "-") },
        { key: "path", label: "Path", render: (item) => browserCacheServer(item) ?? String(((item.file as Record<string, unknown>) ?? {}).path ?? ((item.download as Record<string, unknown>) ?? {}).target_path ?? "-") },
        tags,
      ];
    case "powershell":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "source", label: "Source", render: (item) => String(((item.powershell as Record<string, unknown>) ?? {}).artifact_type ?? ((item.artifact as Record<string, unknown>) ?? {}).parser ?? "-") },
        { key: "type", label: "Type", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        { key: "key_entity", label: "Key Entity", render: (item) => powershellKeyEntity(item) },
        { key: "command_preview", label: "Snippet", render: (item) => powershellSnippet(item) },
        { key: "urls_domains", label: "URLs / Domains", render: (item) => String((((item.powershell as Record<string, unknown>) ?? {}).urls as string[] | undefined)?.[0] ?? (((item.powershell as Record<string, unknown>) ?? {}).domains as string[] | undefined)?.[0] ?? "-") },
        { key: "indicators", label: "Indicators", render: (item) => String((((item.powershell as Record<string, unknown>) ?? {}).indicators as string[] | undefined)?.join(", ") ?? "-") },
        tags,
      ];
    case "recycle_bin":
      return [
        timestamp,
        severity,
        host,
        {
          key: "user_sid",
          label: "User / SID",
          render: (item) => {
            const eventUser = (item.user as Record<string, unknown>) ?? {};
            const recycle = (item.recycle as Record<string, unknown>) ?? {};
            return String(eventUser.name ?? eventUser.sid ?? recycle.sid ?? "-");
          },
        },
        { key: "original_file", label: "Original File", render: (item) => String(((item.recycle as Record<string, unknown>) ?? {}).original_file_name ?? ((item.file as Record<string, unknown>) ?? {}).name ?? "-") },
        { key: "original_path", label: "Original Path", render: (item) => String(((item.recycle as Record<string, unknown>) ?? {}).original_path ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "size", label: "Size", render: (item) => String(((item.recycle as Record<string, unknown>) ?? {}).original_size ?? ((item.file as Record<string, unknown>) ?? {}).size ?? "-") },
        { key: "has_content", label: "Has Content", render: (item) => String(((item.recycle as Record<string, unknown>) ?? {}).has_r_file ?? "-") },
        { key: "source", label: "Source", render: (item) => String(((item.artifact as Record<string, unknown>) ?? {}).parser ?? "-") },
        tags,
      ];
    case "shellbags":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "path", label: "Path", render: (item) => String(((item.shellbag as Record<string, unknown>) ?? {}).path ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "type", label: "Type", render: (item) => String(((item.shellbag as Record<string, unknown>) ?? {}).artifact_type ?? "-") },
        { key: "source_hive", label: "Source Hive / File", render: (item) => String(((item.shellbag as Record<string, unknown>) ?? {}).source_file ?? ((item.shellbag as Record<string, unknown>) ?? {}).hive_path ?? "-") },
        { key: "mru", label: "MRU", render: (item) => String(((item.shellbag as Record<string, unknown>) ?? {}).mru_position ?? ((item.shellbag as Record<string, unknown>) ?? {}).mru ?? "-") },
        tags,
      ];
    case "jumplist":
      return [
        timestamp,
        { key: "timestamp_precision", label: "Timestamp Precision", render: (item) => String(item.timestamp_precision ?? "-") },
        severity,
        user,
        { key: "application", label: "Application / AppID", render: (item) => String(((item.jumplist as Record<string, unknown>) ?? {}).app_name ?? ((item.jumplist as Record<string, unknown>) ?? {}).app_id ?? "-") },
        { key: "destination_type", label: "Destination Type", render: (item) => String(((item.jumplist as Record<string, unknown>) ?? {}).destination_type ?? "-") },
        { key: "entry", label: "Entry", render: (item) => String(((item.jumplist as Record<string, unknown>) ?? {}).entry_number ?? ((item.jumplist as Record<string, unknown>) ?? {}).stream_name ?? "-") },
        { key: "path", label: "Path", render: (item) => String(((item.jumplist as Record<string, unknown>) ?? {}).effective_path ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "path_type", label: "Path Type", render: (item) => jumplistPathType(item) },
        { key: "source_jumplist", label: "Source JumpList", render: (item) => String(((item.jumplist as Record<string, unknown>) ?? {}).source_file ?? "-") },
        tags,
      ];
    case "usb":
      return [
        timestamp,
        { key: "timestamp_precision", label: "Timestamp Precision", render: (item) => String(item.timestamp_precision ?? "-") },
        severity,
        { key: "device_type", label: "Device Type", render: (item) => String(((item.usb as Record<string, unknown>) ?? {}).device_type ?? "-") },
        { key: "vendor_product", label: "Vendor / Product", render: (item) => {
          const usb = (item.usb as Record<string, unknown>) ?? {};
          const vendor = String(usb.vendor ?? "").trim();
          const product = String(usb.product ?? "").trim();
          if (vendor && product) return `${vendor} / ${product}`;
          return vendor || product || "-";
        } },
        { key: "serial", label: "Serial", render: (item) => String(((item.usb as Record<string, unknown>) ?? {}).serial ?? "-") },
        { key: "vid_pid", label: "VID / PID", render: (item) => {
          const usb = (item.usb as Record<string, unknown>) ?? {};
          const vid = String(usb.vid ?? "").trim();
          const pid = String(usb.pid ?? "").trim();
          if (vid && pid) return `${vid} / ${pid}`;
          return vid || pid || "-";
        } },
        { key: "device_instance_id", label: "Device Instance ID", render: (item) => String(((item.usb as Record<string, unknown>) ?? {}).device_instance_id ?? "-") },
        { key: "action", label: "Action", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        { key: "source_usb", label: "Source", render: (item) => String(((item.usb as Record<string, unknown>) ?? {}).source_file ?? item.source_file ?? "-") },
        tags,
      ];
    case "bits":
      return [
        timestamp,
        severity,
        user,
        { key: "job", label: "Job", render: (item) => String(((item.bits as Record<string, unknown>) ?? {}).display_name ?? ((item.bits as Record<string, unknown>) ?? {}).job_id ?? ((item.bits as Record<string, unknown>) ?? {}).job_guid ?? "-") },
        { key: "state", label: "State", render: (item) => String(((item.bits as Record<string, unknown>) ?? {}).state ?? "-") },
        { key: "type", label: "Type", render: (item) => String(((item.bits as Record<string, unknown>) ?? {}).type ?? ((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        { key: "remote_url", label: "Remote URL", render: (item) => String(((item.bits as Record<string, unknown>) ?? {}).remote_url ?? ((item.url as Record<string, unknown>) ?? {}).full ?? "-") },
        { key: "local_path", label: "Local Path", render: (item) => String(((item.bits as Record<string, unknown>) ?? {}).local_path ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "bytes", label: "Bytes", render: (item) => {
          const bits = (item.bits as Record<string, unknown>) ?? {};
          const transferred = String(bits.bytes_transferred ?? "").trim();
          const total = String(bits.bytes_total ?? "").trim();
          return transferred || total ? `${transferred || "0"} / ${total || "?"}` : "-";
        } },
        { key: "source_bits", label: "Source", render: (item) => String(((item.bits as Record<string, unknown>) ?? {}).source_file ?? item.source_file ?? "-") },
        tags,
      ];
    case "wmi":
      return [
        timestamp,
        severity,
        host,
        { key: "user_sid", label: "User / SID", render: (item) => {
          const eventUser = (item.user as Record<string, unknown>) ?? {};
          const wmi = (item.wmi as Record<string, unknown>) ?? {};
          return String(eventUser.name ?? eventUser.sid ?? wmi.creator_sid ?? "-");
        } },
        { key: "namespace", label: "Namespace", render: (item) => String(((item.wmi as Record<string, unknown>) ?? {}).namespace ?? "-") },
        { key: "type", label: "Type", render: (item) => String(((item.wmi as Record<string, unknown>) ?? {}).artifact_type ?? ((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        { key: "name", label: "Name", render: (item) => {
          const wmi = (item.wmi as Record<string, unknown>) ?? {};
          return String(wmi.name ?? wmi.filter_name ?? wmi.consumer_name ?? "-");
        } },
        { key: "query_command", label: "Query / Command", render: (item) => {
          const wmi = (item.wmi as Record<string, unknown>) ?? {};
          return String(wmi.query ?? wmi.command_line_template ?? wmi.script_preview ?? "-");
        } },
        { key: "binding", label: "Binding", render: (item) => {
          const wmi = (item.wmi as Record<string, unknown>) ?? {};
          const filter = String(wmi.binding_filter ?? wmi.filter_name ?? "").trim();
          const consumer = String(wmi.binding_consumer ?? wmi.consumer_name ?? "").trim();
          return filter || consumer ? `${filter || "?"} -> ${consumer || "?"}` : "-";
        } },
        { key: "source_wmi", label: "Source", render: (item) => String(((item.wmi as Record<string, unknown>) ?? {}).source_file ?? item.source_file ?? "-") },
        tags,
      ];
    case "autoruns":
      return [
        timestamp,
        severity,
        host,
        {
          key: "user_profile",
          label: "User / Profile",
          render: (item) => {
            const autoruns = (item.autoruns as Record<string, unknown>) ?? {};
            const eventUser = (item.user as Record<string, unknown>) ?? {};
            return String(autoruns.user ?? autoruns.profile ?? eventUser.name ?? eventUser.sid ?? "-");
          },
        },
        { key: "mechanism", label: "Mechanism", render: (item) => String(((item.persistence as Record<string, unknown>) ?? {}).mechanism ?? ((item.autoruns as Record<string, unknown>) ?? {}).artifact_type ?? "-") },
        { key: "entry", label: "Entry", render: (item) => String(((item.autoruns as Record<string, unknown>) ?? {}).entry ?? ((item.persistence as Record<string, unknown>) ?? {}).name ?? "-") },
        { key: "enabled", label: "Enabled", render: (item) => String(((item.autoruns as Record<string, unknown>) ?? {}).enabled ?? ((item.persistence as Record<string, unknown>) ?? {}).enabled ?? "-") },
        { key: "image_path", label: "Image Path", render: (item) => String(((item.autoruns as Record<string, unknown>) ?? {}).image_path ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        {
          key: "publisher_signer",
          label: "Publisher / Signer",
          render: (item) => {
            const autoruns = (item.autoruns as Record<string, unknown>) ?? {};
            return String(autoruns.publisher ?? "-") + (autoruns.signer ? ` / ${String(autoruns.signer)}` : "");
          },
        },
        { key: "source_autoruns", label: "Source", render: (item) => String(((item.autoruns as Record<string, unknown>) ?? {}).source_file ?? item.source_file ?? "-") },
        tags,
      ];
    case "cloud_sync":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "provider", label: "Provider", render: (item) => String(((item.cloud as Record<string, unknown>) ?? {}).provider ?? "-") },
        { key: "activity", label: "Activity", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        {
          key: "path",
          label: "Path / Source",
          render: (item) => {
            const cloud = (item.cloud as Record<string, unknown>) ?? {};
            const velociraptor = (item.velociraptor as Record<string, unknown>) ?? {};
            const event = (item.event as Record<string, unknown>) ?? {};
            const source = String(cloud.source_file ?? item.source_file ?? "-");
            if (event.type === "cloud_client_config" || event.type === "cloud_client_log") {
              return String(velociraptor.normalized_windows_path ?? source);
            }
            return String(cloud.local_path ?? ((item.file as Record<string, unknown>) ?? {}).path ?? cloud.sync_root ?? source);
          },
        },
        { key: "account", label: "Account", render: (item) => String(((item.cloud as Record<string, unknown>) ?? {}).account_email ?? ((item.cloud as Record<string, unknown>) ?? {}).account ?? "-") },
        { key: "status", label: "Status", render: (item) => {
          const cloud = (item.cloud as Record<string, unknown>) ?? {};
          return String(cloud.sync_status ?? cloud.status ?? cloud.direction ?? "-");
        } },
        { key: "parser_status", label: "Parser Status", render: (item) => String(((item.cloud as Record<string, unknown>) ?? {}).parser_status ?? "-") },
        { key: "source_cloud", label: "Source", render: (item) => String(((item.cloud as Record<string, unknown>) ?? {}).source_file ?? item.source_file ?? "-") },
        tags,
      ];
    case "network":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "type", label: "Type", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? ((item.network as Record<string, unknown>) ?? {}).artifact_type ?? "-") },
        {
          key: "interface_ssid",
          label: "Method / Interface",
          render: (item) => {
            const http = (item.http as Record<string, unknown>) ?? {};
            const request = (http.request as Record<string, unknown>) ?? {};
            const network = (item.network as Record<string, unknown>) ?? {};
            const wlan = (item.wlan as Record<string, unknown>) ?? {};
            return String(request.method ?? wlan.ssid ?? wlan.profile_name ?? network.interface_name ?? network.interface_description ?? "-");
          },
        },
        {
          key: "domain_ip",
          label: "URL / Domain / IP",
          render: (item) => {
            const url = (item.url as Record<string, unknown>) ?? {};
            const network = (item.network as Record<string, unknown>) ?? {};
            const dns = (item.dns as Record<string, unknown>) ?? {};
            return String(url.path ?? url.full ?? dns.name ?? dns.domain ?? dns.ip ?? network.domain ?? network.destination_ip ?? network.source_ip ?? "-");
          },
        },
        {
          key: "path_source",
          label: "Path / Source",
          render: (item) => String(((item.velociraptor as Record<string, unknown>) ?? {}).normalized_windows_path ?? item.source_file ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-"),
        },
        {
          key: "status",
          label: "Status / HTTP",
          render: (item) => {
            const http = (item.http as Record<string, unknown>) ?? {};
            const response = (http.response as Record<string, unknown>) ?? {};
            const network = (item.network as Record<string, unknown>) ?? {};
            const dns = (item.dns as Record<string, unknown>) ?? {};
            return String(response.status_code ?? network.state ?? dns.status ?? "-");
          },
        },
        { key: "user_agent", label: "User Agent", render: (item) => String(((item.user_agent as Record<string, unknown>) ?? {}).original ?? "-") },
        tags,
      ];
    case "srum":
      return [
        timestamp,
        severity,
        host,
        {
          key: "user_sid",
          label: "User / SID",
          render: (item) => {
            const user = (item.user as Record<string, unknown>) ?? {};
            return String(user.name ?? user.sid ?? ((item.srum as Record<string, unknown>) ?? {}).user_sid ?? "-");
          },
        },
        {
          key: "application",
          label: "Application",
          render: (item) => String(((item.srum as Record<string, unknown>) ?? {}).app_name ?? ((item.network as Record<string, unknown>) ?? {}).application ?? ((item.process as Record<string, unknown>) ?? {}).name ?? "-"),
        },
        { key: "path", label: "Process Path", render: (item) => String(((item.process as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "bytes_sent", label: "Bytes Sent", render: (item) => String(((item.network as Record<string, unknown>) ?? {}).bytes_sent ?? ((item.srum as Record<string, unknown>) ?? {}).bytes_sent ?? "-") },
        { key: "bytes_received", label: "Bytes Received", render: (item) => String(((item.network as Record<string, unknown>) ?? {}).bytes_received ?? ((item.srum as Record<string, unknown>) ?? {}).bytes_received ?? "-") },
        { key: "bytes_total", label: "Total Bytes", render: (item) => String(((item.network as Record<string, unknown>) ?? {}).bytes_total ?? ((item.srum as Record<string, unknown>) ?? {}).bytes_total ?? "-") },
        {
          key: "interface_profile",
          label: "Interface / Profile",
          render: (item) => String(((item.srum as Record<string, unknown>) ?? {}).interface_profile ?? ((item.srum as Record<string, unknown>) ?? {}).network_profile ?? ((item.network as Record<string, unknown>) ?? {}).profile ?? "-"),
        },
        { key: "srum_type", label: "SRUM Type", render: (item) => String(((item.srum as Record<string, unknown>) ?? {}).artifact_type ?? ((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        tags,
      ];
    case "persistence":
      return [
        timestamp,
        severity,
        host,
        user,
        { key: "type", label: "Type", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? ((item.task as Record<string, unknown>) ?? {}).artifact_type ?? "-") },
        { key: "task_name", label: "Task / Service", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).name ?? ((item.service as Record<string, unknown>) ?? {}).name ?? ((item.windows as Record<string, unknown>) ?? {}).task_name ?? ((item.windows as Record<string, unknown>) ?? {}).service_name ?? "-") },
        { key: "task_path", label: "Task Path", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "enabled", label: "Enabled", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).enabled ?? "-") },
        { key: "hidden", label: "Hidden", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).hidden ?? "-") },
        { key: "run_as", label: "Run As", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).run_as ?? ((item.task as Record<string, unknown>) ?? {}).user_id ?? "-") },
        { key: "path_cmd", label: "Command", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).command ?? ((item.process as Record<string, unknown>) ?? {}).command_line ?? ((item.file as Record<string, unknown>) ?? {}).path ?? "-") },
        { key: "arguments", label: "Arguments", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).arguments ?? "-") },
        { key: "trigger_summary", label: "Trigger Summary", render: (item) => String(((item.task as Record<string, unknown>) ?? {}).trigger_summary ?? "-") },
        tags,
      ];
    case "defender":
      return [
        timestamp,
        severity,
        host,
        {
          key: "user_sid",
          label: "User / SID",
          render: (item) => {
            const itemUser = (item.user as Record<string, unknown>) ?? {};
            const detection = (item.detection as Record<string, unknown>) ?? {};
            return String(itemUser.name ?? itemUser.sid ?? detection.user ?? detection.user_sid ?? "-");
          },
        },
        { key: "threat", label: "Threat", render: (item) => String(((item.detection as Record<string, unknown>) ?? {}).threat_name ?? "-") },
        { key: "category", label: "Category", render: (item) => String(((item.detection as Record<string, unknown>) ?? {}).category ?? "-") },
        { key: "action", label: "Action", render: (item) => String(((item.detection as Record<string, unknown>) ?? {}).action ?? ((item.event as Record<string, unknown>) ?? {}).action ?? "-") },
        { key: "status", label: "Status", render: (item) => String(((item.detection as Record<string, unknown>) ?? {}).status ?? "-") },
        {
          key: "file_resource",
          label: "File / Resource",
          render: (item) => String(((item.file as Record<string, unknown>) ?? {}).path ?? ((item.detection as Record<string, unknown>) ?? {}).path ?? ((item.detection as Record<string, unknown>) ?? {}).resource ?? "-"),
        },
        {
          key: "source",
          label: "Source",
          render: (item) => String(((item.artifact as Record<string, unknown>) ?? {}).parser ?? (item.source_tool as string | undefined) ?? "-"),
        },
        tags,
      ];
    case "registry":
      return [
        timestamp,
        severity,
        host,
        { key: "registry_user", label: "User / SID", render: (item) => registryUserDisplay(item) },
        { key: "registry_type", label: "Registry Type", render: (item) => String((((item.registry as Record<string, unknown>) ?? {}).artifact_type) ?? (((item.event as Record<string, unknown>) ?? {}).type) ?? "-") },
        { key: "registry_hive", label: "Hive", render: (item) => String((((item.registry as Record<string, unknown>) ?? {}).hive) ?? (((item.registry as Record<string, unknown>) ?? {}).hive_path) ?? "-") },
        { key: "registry_key_path", label: "Key Path", render: (item) => String((((item.registry as Record<string, unknown>) ?? {}).key_path) ?? "-") },
        { key: "registry_value_name", label: "Value Name", render: (item) => String((((item.registry as Record<string, unknown>) ?? {}).value_name) ?? "-") },
        { key: "registry_value_data", label: "Value Data", render: (item) => String((((item.registry as Record<string, unknown>) ?? {}).value_data) ?? "-") },
        { key: "registry_target", label: "Process / Service / File", render: (item) => registryProcessServiceFile(item) },
        summary,
        tags,
      ];
    default:
      return [
        timestamp,
        severity,
        host,
        user,
        // The artifact by its readable name; event.category repeated the artifact type for most
        // families (linux_auth / linux_auth), so it is no longer a column of its own.
        { key: "artifact", label: "Artifact", render: (item) => artifactLabel(String(((item.artifact as Record<string, unknown>) ?? {}).type ?? ((item.artifact as Record<string, unknown>) ?? {}).name ?? "")) },
        { key: "type", label: "Type", render: (item) => String(((item.event as Record<string, unknown>) ?? {}).type ?? "-") },
        { key: "summary", label: "Message", render: (item) => String(item.message ?? ((item.event as Record<string, unknown>) ?? {}).message ?? "") },
        tags,
      ];
  }
}

function hasProcessTreeContext(item: Record<string, unknown>): boolean {
  const process = (item.process as Record<string, unknown>) ?? {};
  const relatedProcessNodeIds = Array.isArray(item.related_process_node_ids) ? item.related_process_node_ids : [];
  return Boolean(relatedProcessNodeIds.length || process.pid || process.name || process.entity_id || process.command_line);
}

/** Starting widths, in pixels. Anything unlisted falls back to the default. */
const DEFAULT_EVENT_COLUMN_WIDTHS: Record<string, number> = {
  timestamp: 190,
  host: 150,
  user: 140,
  event_type: 170,
  artifact_type: 150,
  severity: 110,
  risk_score: 110,
  key_entity: 320,
  command_preview: 420,
  summary: 380,
  title: 300,
  file_name: 260,
  file_path: 380,
  process_name: 180,
};

export default function EventTable({ items, view = "generic", sortBy, sortOrder, onSortChange, selectedIds = [], onToggleSelect, onViewProcessTree, onCreateFinding, onAroundEvent, onViewFileHistory, onOpenDetails, onFilterField, onExcludeField }: Props) {
  const { effectiveTimezone } = useTimezonePreference();
  const [openId, setOpenId] = useState<string | null>(null);
  const [showColumnChooser, setShowColumnChooser] = useState(false);
  const [hiddenColumns, setHiddenColumns] = useState<string[]>([]);
  const [internalSortBy, setInternalSortBy] = useState<SortField | null>(sortBy ?? null);
  const [internalSortOrder, setInternalSortOrder] = useState<SortOrder>(sortOrder ?? "asc");
  const resolved = useMemo(() => resolveView(view, items), [items, view]);
  // Profiles are keyed by artifact type and null for any that has none, so they apply whatever
  // table view the artifact is filed under (the systemd journal, for one, sits under "evtx").
  const presentationProfile = useMemo(() => presentationProfileForItems(items), [items]);
  const allColumns = useMemo(() => presentationProfile ? columnsFromProfile(presentationProfile) : getColumns(resolved), [presentationProfile, resolved]);
  const profileKey = presentationProfile?.id ?? resolved;
  useEffect(() => {
    setHiddenColumns(allColumns.filter((column) => column.defaultVisible === false).map((column) => column.key));
  }, [allColumns, profileKey]);
  const mostlyEmptyColumns = useMemo(() => {
    const output = new Set<string>();
    for (const column of allColumns) {
      if (!items.length) continue;
      const emptyCount = items.filter((item) => {
        const value = column.render(item).trim();
        return value === "" || value === "-" || value === "null" || value === "undefined";
      }).length;
      if (emptyCount / items.length >= 0.95) output.add(column.key);
    }
    return output;
  }, [allColumns, items]);
  // A column empty on every row of the page says nothing: it is hidden until the analyst asks for
  // it in the column chooser. The message stays, so the log's own text is always on screen.
  const emptyColumns = useMemo(() => {
    const output = new Set<string>();
    if (!items.length) return output;
    for (const column of allColumns) {
      if (column.key === "message" || column.key === "summary") continue;
      const allEmpty = items.every((item) => {
        const value = column.render(item).trim();
        return value === "" || value === "-" || value === "null" || value === "undefined" || value === "No timestamp";
      });
      if (allEmpty) output.add(column.key);
    }
    return output;
  }, [allColumns, items]);
  const [shownEmptyColumns, setShownEmptyColumns] = useState<string[]>([]);
  useEffect(() => {
    setShownEmptyColumns([]);
  }, [profileKey]);
  const isColumnVisible = (key: string) => !hiddenColumns.includes(key) && (!emptyColumns.has(key) || shownEmptyColumns.includes(key));
  const columns = useMemo(
    () => allColumns.filter((column) => !hiddenColumns.includes(column.key) && (!emptyColumns.has(column.key) || shownEmptyColumns.includes(column.key))),
    [allColumns, hiddenColumns, emptyColumns, shownEmptyColumns],
  );

  // Widths are remembered per view, because the column that deserves the room
  // in a PowerShell view is not the one that deserves it in a file view.
  const resizableColumns = useMemo(
    () => columns.map((column) => ({ key: column.key, defaultWidth: DEFAULT_EVENT_COLUMN_WIDTHS[column.key] })),
    [columns],
  );
  const {
    widths: columnWidths,
    startResize,
    nudge: nudgeColumn,
    reset: resetColumnWidths,
    resizingKey: resizingColumn,
    isCustomised: columnsResized,
  } = useResizableColumns(`events.${view}`, resizableColumns);

  const effectiveSortBy = sortBy ?? internalSortBy;
  const effectiveSortOrder = sortOrder ?? internalSortOrder;

  const rows = useMemo(() => {
    if (!effectiveSortBy) return items;
    return [...items].sort((left, right) => compareValues(getNestedValue(left, effectiveSortBy), getNestedValue(right, effectiveSortBy), effectiveSortOrder));
  }, [effectiveSortBy, effectiveSortOrder, items]);

  function handleHeaderSort(field: SortField) {
    if (onSortChange) {
      onSortChange(field);
      return;
    }
    setInternalSortOrder((currentDirection) => nextSortDirection(internalSortBy, currentDirection, field));
    setInternalSortBy(field);
  }

  return (
    <div className="overflow-hidden rounded-3xl border border-line bg-panel/70 shadow-panel">
      <div className="flex items-center justify-between border-b border-line px-4 py-3">
        <p className="font-mono text-[11px] uppercase tracking-[0.18em] text-muted">{resolved} view</p>
        <div className="relative">
          <button type="button" onClick={() => setShowColumnChooser((current) => !current)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">
            Columns
          </button>
          {showColumnChooser ? (
            <div className="absolute right-0 z-10 mt-2 min-w-[220px] rounded-2xl border border-line bg-panel p-3 shadow-panel">
              <div className="space-y-2">
                {allColumns.map((column) => (
                  <label key={column.key} className="flex items-center justify-between gap-3 text-xs text-muted">
                    <span>{column.label}</span>
                    <span className="flex items-center gap-2">
                      {emptyColumns.has(column.key) ? (
                        <span className="rounded-full border border-line px-2 py-0.5 text-[10px] uppercase tracking-[0.12em]">Empty on this page</span>
                      ) : mostlyEmptyColumns.has(column.key) ? (
                        <span className="rounded-full border border-line px-2 py-0.5 text-[10px] uppercase tracking-[0.12em]">Mostly empty</span>
                      ) : null}
                      <input
                        type="checkbox"
                        aria-label={`Show column ${column.label}`}
                        checked={isColumnVisible(column.key)}
                        onChange={() => {
                          if (isColumnVisible(column.key)) {
                            setHiddenColumns((current) => [...current, column.key]);
                            setShownEmptyColumns((current) => current.filter((item) => item !== column.key));
                          } else {
                            setHiddenColumns((current) => current.filter((item) => item !== column.key));
                            if (emptyColumns.has(column.key)) setShownEmptyColumns((current) => [...current, column.key]);
                          }
                        }}
                      />
                    </span>
                  </label>
                ))}
              </div>
              {columnsResized ? (
                <button
                  type="button"
                  onClick={resetColumnWidths}
                  className="mt-3 w-full rounded-xl border border-line px-3 py-1.5 text-xs text-muted transition hover:border-accent/50 hover:text-ink"
                >
                  Reset column widths
                </button>
              ) : null}
            </div>
          ) : null}
        </div>
      </div>
      <div className="overflow-x-auto">
        {/* Fixed layout is what actually holds a value inside its column: with
            automatic layout the browser sizes columns from content, so one long
            command line widens its column and pushes the next one's text over. */}
        <table className="w-full table-fixed text-sm">
          <colgroup>
            {onToggleSelect ? <col style={{ width: 64 }} /> : null}
            {columns.map((column) => (
              <col key={column.key} style={{ width: columnWidths[column.key] }} />
            ))}
          </colgroup>
          <thead className="border-b border-line">
            <tr className="font-mono text-[11px] uppercase tracking-[0.18em] text-muted">
              {onToggleSelect ? <th className="px-4 py-3 text-left">Select</th> : null}
              {columns.map((column) => (
                <th key={column.key} className="relative px-4 py-3 text-left">
                  {(column.sortField ?? sortFieldForColumn(column.key)) && onSortChange ? (
                    <button type="button" onClick={() => handleHeaderSort((column.sortField ?? sortFieldForColumn(column.key)) as SortField)} className="inline-flex items-center gap-2">
                      <span>{column.label}</span>
                      {effectiveSortBy === (column.sortField ?? sortFieldForColumn(column.key)) ? <span>{effectiveSortOrder === "asc" ? "↑" : "↓"}</span> : null}
                    </button>
                  ) : (
                    (column.sortField ?? sortFieldForColumn(column.key)) ? (
                      <button type="button" onClick={() => handleHeaderSort((column.sortField ?? sortFieldForColumn(column.key)) as SortField)} className="inline-flex items-center gap-2">
                        <span>{column.label}</span>
                        {effectiveSortBy === (column.sortField ?? sortFieldForColumn(column.key)) ? <span>{effectiveSortOrder === "asc" ? "↑" : "↓"}</span> : null}
                      </button>
                    ) : (
                      column.label
                    )
                  )}
                  <ColumnResizeHandle
                    columnKey={column.key}
                    label={column.label}
                    width={columnWidths[column.key]}
                    onStart={startResize}
                    onNudge={nudgeColumn}
                    active={resizingColumn === column.key}
                  />
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {rows.map((item) => {
              const id = String(item.id ?? item.event_id);
              const file = (item.file as Record<string, unknown>) ?? {};
              const process = (item.process as Record<string, unknown>) ?? {};
              const powershell = (item.powershell as Record<string, unknown>) ?? {};
              const normalized = (item.powershell_event_normalized as Record<string, unknown>) ?? {};
              const keyEntity = powershellKeyEntity(item);
              const fullCommand = String(item.display_command ?? normalized.command ?? powershell.command ?? process.command_line ?? "");
              return (
                <Fragment key={id}>
                  <tr key={id} className="hover:bg-white/5">
                    {onToggleSelect ? (
                      <td className="px-4 py-3">
                        <input type="checkbox" checked={selectedIds.includes(id)} onChange={() => onToggleSelect(id)} />
                      </td>
                    ) : null}
                    {columns.map((column) => {
                      const resolvedSortField = column.sortField ?? sortFieldForColumn(column.key);
                      const pivotField = (resolvedSortField ? PIVOT_FIELD_BY_SORT_FIELD[resolvedSortField] : undefined) ?? PIVOT_FIELD_BY_COLUMN_KEY[column.key];
                      const cellClassName = `block whitespace-pre-wrap break-words text-ink ${column.key === "key_entity" || column.key === "command_preview" ? "max-h-12 overflow-hidden font-mono text-xs leading-4" : ""}`;
                      const renderedValue = column.key === "timestamp" ? formatTimestamp(item["@timestamp"], effectiveTimezone) : column.render(item);
                      return (
                        <td key={`${id}-${column.key}`} className="overflow-hidden px-4 py-3 align-top">
                          <div role="button" tabIndex={0} onClick={() => setOpenId(openId === id ? null : id)} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") setOpenId(openId === id ? null : id); }} className="w-full text-left">
                            {pivotField && (onFilterField || onExcludeField) ? (
                              <PivotValue
                                label={column.label}
                                value={column.render(item)}
                                display={renderedValue}
                                className={cellClassName}
                                onFilter={onFilterField ? (value) => onFilterField(pivotField, value) : undefined}
                                onExclude={onExcludeField ? (value) => onExcludeField(pivotField, value) : undefined}
                              />
                            ) : (
                              <span className={cellClassName} title={column.key === "timestamp" ? String(item["@timestamp"] ?? "") : column.render(item)}>
                                {renderedValue}
                              </span>
                            )}
                          </div>
                        </td>
                      );
                    })}
                  </tr>
                  {openId === id ? (
                    <tr>
                      <td colSpan={(onToggleSelect ? 1 : 0) + columns.length} className="px-4 py-4">
                        <div className="space-y-3 rounded-2xl border border-line bg-abyss/70 p-4">
                          <div className="flex flex-wrap gap-2">
                            {file.path ? <button type="button" onClick={() => void copyToClipboard(String(file.path))} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy path</button> : null}
                            {process.command_line ? <button type="button" onClick={() => void copyToClipboard(String(process.command_line))} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy command line</button> : null}
                            {fullCommand && fullCommand !== process.command_line ? <button type="button" onClick={() => void copyToClipboard(fullCommand)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy PowerShell command</button> : null}
                            {keyEntity && keyEntity !== "-" ? <button type="button" onClick={() => void copyToClipboard(keyEntity)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy key entity</button> : null}
                            {file.sha256 ? <button type="button" onClick={() => void copyToClipboard(String(file.sha256))} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy hash</button> : null}
                            {item.event_id ? <button type="button" onClick={() => void copyToClipboard(String(item.event_id))} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy event id</button> : null}
                            {onOpenDetails ? <button type="button" onClick={() => onOpenDetails(item)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Open details</button> : null}
                            {onCreateFinding ? <button type="button" onClick={() => onCreateFinding(item)} className="rounded-xl border border-accent/40 bg-accent/10 px-3 py-2 text-xs text-accent">Create finding from this</button> : null}
                            {onViewProcessTree && hasProcessTreeContext(item) ? <button type="button" onClick={() => onViewProcessTree(item)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">View process tree</button> : null}
                            {onViewFileHistory && view === "mft" && file.path ? <button type="button" onClick={() => onViewFileHistory(item)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">View file history</button> : null}
                            {onAroundEvent && item["@timestamp"] ? (
                              <>
                                <button type="button" onClick={() => onAroundEvent(item, 30 * 1000)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Around this event · ±30s</button>
                                <button type="button" onClick={() => onAroundEvent(item, 5 * 60 * 1000)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Around this event · ±5m</button>
                                <button type="button" onClick={() => onAroundEvent(item, 30 * 60 * 1000)} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Around this event · ±30m</button>
                              </>
                            ) : null}
                            <button type="button" onClick={() => void copyToClipboard(JSON.stringify(item, null, 2))} className="rounded-xl border border-line px-3 py-2 text-xs text-muted">Copy raw JSON</button>
                          </div>
                          {presentationProfile ? (
                            <div className="grid gap-3 lg:grid-cols-2">
                              {semanticDetailSections(presentationProfile, item, effectiveTimezone).map((section) => (
                                <section key={`${id}-${section.title}`} className="rounded-2xl border border-line bg-panel/40 p-3">
                                  <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted">{section.title}</p>
                                  <dl className="mt-3 space-y-2 text-sm">
                                    {section.rows.map((row) => (
                                      <div key={`${section.title}-${row.label}`} className="grid gap-1 sm:grid-cols-[10rem_1fr]">
                                        <dt className="text-muted">{row.label}</dt>
                                        <dd className="break-words text-ink">{row.value}</dd>
                                      </div>
                                    ))}
                                  </dl>
                                </section>
                              ))}
                            </div>
                          ) : (
                            <EventSummary event={item} />
                          )}
                          <div className="flex flex-wrap gap-2">{((item.tags as string[]) ?? []).map((tag) => <TagPill key={`${id}-${tag}`} tag={tag} />)}</div>
                          <details className="rounded-2xl border border-line bg-panel/40 p-3">
                            <summary className="cursor-pointer font-mono text-[11px] uppercase tracking-[0.16em] text-muted">Raw JSON</summary>
                            <pre className="mt-3 max-h-[28rem] overflow-auto whitespace-pre-wrap break-all text-xs leading-6 text-muted">
                              {JSON.stringify(item, null, 2)}
                            </pre>
                          </details>
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
