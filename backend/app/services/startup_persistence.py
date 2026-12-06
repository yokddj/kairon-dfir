from __future__ import annotations

from collections import Counter
import hashlib
import re
from typing import Any
from urllib.parse import quote_plus

from sqlalchemy.orm import Session

from app.services.command_history import get_command_history
from app.services.host_identity import normalize_host_alias
from app.services.indicator_resolution import extract_indicators
from app.services.search_service import search_events_v2


SCRIPT_EXT_RE = re.compile(r"\.(?:ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|pif)(?:\s|$|\"|')", re.IGNORECASE)
USER_WRITABLE_RE = re.compile(r"\\(?:users\\[^\\]+\\(?:downloads|desktop|appdata)|users\\public|programdata|temp|windows\\temp)\\", re.IGNORECASE)
STARTUP_FOLDER_RE = re.compile(r"\\start menu\\programs\\startup\\", re.IGNORECASE)
POWERSHELL_FLAG_RE = re.compile(r"(?:-|/)(?:enc|encodedcommand|ep|executionpolicy|nop|noprofile|w|windowstyle)\b|bypass|hidden", re.IGNORECASE)
LOLBIN_RE = re.compile(r"\b(?:rundll32|regsvr32|mshta|wmic|schtasks|powershell|pwsh|cmd|bitsadmin|certutil)\.exe\b", re.IGNORECASE)
# Words of an actual Defender settings change. "defender" alone is not one: Defender's own
# maintenance tasks and services name it without changing anything.
DEFENDER_CONFIG_RE = re.compile(r"exclusion|disablerealtimemonitoring|disableantispyware|spynetreporting|tamper|realtime", re.IGNORECASE)
CREATE_PERSISTENCE_RE = re.compile(r"\b(?:schtasks\s+/create|sc(?:\.exe)?\s+create|new-service|set-itemproperty|reg(?:\.exe)?\s+add|wmic\s+.*(?:consumer|filter|binding))\b", re.IGNORECASE)
_SCHTASKS_TASK_NAME_RE = re.compile(r"\bschtasks(?:\.exe)?\b.*?/tn\s+(?:\"([^\"]+)\"|(\S+))", re.IGNORECASE)
BENIGN_SYSTEM_RE = re.compile(r"\\(?:windows\\system32|windows\\syswow64|program files(?: \(x86\))?)\\", re.IGNORECASE)
# Task and service commands often name system folders through environment variables; expanded
# before scoring so "%windir%\system32\rundll32.exe" counts as the system binary it is.
_SYSTEM_FOLDER_VARIABLES = (
    # Defender platform updates install its binaries under ProgramData, in a folder only
    # privileged accounts can write: a system location, not a user-writable one.
    (re.compile(r"[a-z]:\\programdata\\microsoft\\windows defender\\platform\\[0-9][0-9.\-]*\\", re.IGNORECASE), "C:\\Program Files\\Windows Defender\\"),
    (re.compile(r"%(?:windir|systemroot)%", re.IGNORECASE), r"C:\Windows"),
    (re.compile(r"%programfiles\(x86\)%", re.IGNORECASE), r"C:\Program Files (x86)"),
    (re.compile(r"%programfiles%", re.IGNORECASE), r"C:\Program Files"),
)

UNIX_PERSISTENCE_ARTIFACT_TYPES = ("macos_launchd", "linux_cron", "linux_systemd", "linux_persistence")
# Shell init files yield one entry per active line (aliases, PATH, prompts): only flagged ones are
# persistence leads worth listing.
_UNIX_LISTED_ONLY_WHEN_FLAGGED = frozenset({"shell_init"})

SOURCE_QUERIES: list[dict[str, Any]] = [
    {"source": "scheduled_tasks", "artifact_types": ["scheduled_task", "scheduled_tasks", "windows_event"], "queries": ["schtasks", "scheduled task", "TaskCache"], "limit": 40},
    {"source": "services", "artifact_types": ["service", "services", "windows_event", "process"], "queries": ["PSEXESVC", "service control manager", "sc create", "New-Service"], "limit": 40},
    {"source": "autoruns", "artifact_types": ["autoruns", "autorun"], "queries": ["Run", "RunOnce", "Startup"], "limit": 40},
    {"source": "registry_autoruns", "artifact_types": ["registry", "registry_persistence", "windows_event"], "queries": ["RunOnce", "CurrentVersion Run", "Winlogon", "Userinit", "AppInit_DLLs", "IFEO Debugger", "Defender Exclusion"], "limit": 35},
    {"source": "startup_folders", "artifact_types": ["mft", "lnk", "jumplist"], "queries": ["Startup", "Start Menu Programs Startup"], "limit": 35},
    {"source": "wmi", "artifact_types": ["wmi", "windows_event"], "queries": ["EventConsumer", "EventFilter", "CommandLineEventConsumer", "__EventFilter"], "limit": 35},
    {"source": "defender_config", "artifact_types": ["defender", "windows_event"], "queries": ["DisableRealtimeMonitoring", "Exclusion", "SpyNetReporting", "Tamper Defender"], "limit": 35},
    # PyrsistenceSniper findings (app.ingest.raw_parsers.persistence_sniper): every one of them is a
    # persistence entry, so the source lists them all rather than matching words.
    {"source": "persistence_checks", "artifact_types": ["persistence_sniper"], "queries": [""], "limit": 200},
    # macOS and Linux keep persistence in files, each parsed into one event per entry: launchd jobs,
    # cron lines, systemd units, and the boot/login hooks of app.ingest.linux.persistence (shell
    # init files, ld.so.preload, rc.local, PAM, at jobs). Listed whole, like the checks above.
    {"source": "unix_persistence", "artifact_types": list(UNIX_PERSISTENCE_ARTIFACT_TYPES), "queries": [""], "limit": 400},
]
PERSISTENCE_CHECK_ARTIFACT_TYPE = "persistence_sniper"
PERSISTENCE_CHECK_SOURCE = "pyrsistencesniper"
# Kairon's item types for the PyrsistenceSniper checks that match one; any other check keeps its id.
_CHECK_TYPE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("run_keys", "run_key"),
    ("run_services", "run_key"),
    ("scheduled_task_files", "scheduled_task"),
    ("ghost_task", "scheduled_task"),
    ("hidden_scheduled_task", "scheduled_task"),
    ("windows_service_", "service"),
    ("service_failure_command", "service"),
    ("startup_folder", "startup_folder"),
    ("shell_folders_startup", "startup_folder"),
    ("wmi_event_subscription", "wmi"),
    ("winlogon_", "winlogon"),
    ("ifeo_", "ifeo"),
    ("appinit_dlls", "appinit"),
    ("active_setup", "active_setup"),
    ("powershell_profiles", "powershell_profile"),
    ("cron_", "scheduled_task"),
    ("anacron_job", "scheduled_task"),
    ("at_job", "scheduled_task"),
    ("systemd_system_timer", "scheduled_task"),
    ("systemd_user_timer", "scheduled_task"),
    ("systemd_system_service", "service"),
    ("systemd_user_service", "service"),
)
_CHECK_DETAIL_FIELDS = (
    "check_id", "technique", "mitre_id", "severity", "access_gained", "signer", "sha256", "exists", "lolbin", "launcher",
    "builtin", "os_directory", "last_change", "change_source", "change_evidence", "triage_notes", "description", "references",
    "collection_root", "tool_version",
)
# "memory": scheduled tasks and services MemProcFS's forensic scan inventoried in a memory image.
DEFAULT_SOURCE_NAMES = {"scheduled_tasks", "services", "registry_autoruns", "startup_folders", "memory", "persistence_checks", "unix_persistence"}
TYPE_SOURCE_HINTS = {
    "scheduled_task": {"scheduled_tasks", "memory"},
    "service": {"services", "memory"},
    "run_key": {"registry_autoruns", "autoruns"},
    "runonce": {"registry_autoruns", "autoruns"},
    "startup_folder": {"startup_folders"},
    "wmi": {"wmi"},
    "defender_config": {"defender_config"},
    "winlogon": {"registry_autoruns"},
    "ifeo": {"registry_autoruns"},
    "appinit": {"registry_autoruns"},
    "task_cache": {"registry_autoruns", "scheduled_tasks"},
    "rdp": {"registry_autoruns"},
    "active_setup": {"registry_autoruns"},
    **{
        item_type: {"unix_persistence"}
        for item_type in ("launch_daemon", "launch_agent", "cron", "systemd_unit", "shell_init", "ld_so_preload", "ld_so_conf", "rc_local", "pam_config", "at_job")
    },
}


def list_startup_persistence_items(db: Session, case_id: str, params: dict[str, Any]) -> dict[str, Any]:
    page = max(1, int(params.get("page") or 1))
    page_size = max(1, min(int(params.get("page_size") or 50), 200))
    host_filter = _as_list(params.get("host"))
    type_filter = {str(item).strip().lower() for item in _as_list(params.get("type")) if str(item).strip()}
    source_filter = {str(item).strip().lower() for item in _as_list(params.get("source")) if str(item).strip()}
    q = str(params.get("q") or "").strip()
    suspicious_only = bool(params.get("suspicious_only"))
    parser_filter = sorted({str(item).strip() for item in _as_list(params.get("parser")) if str(item).strip()})
    evidence_filter = {str(item).strip() for item in _as_list(params.get("evidence_id")) if str(item).strip()}
    risk_min_int = _int_or_none(params.get("risk_min"))
    risk_max_int = _int_or_none(params.get("risk_max"))
    enabled = params.get("enabled")
    if isinstance(enabled, str):
        enabled_filter: bool | None = enabled.lower() in {"true", "1", "yes"} if enabled.lower() not in {"", "all", "none"} else None
    else:
        enabled_filter = enabled if isinstance(enabled, bool) else None

    fetched: list[dict[str, Any]] = []
    source_errors: list[str] = []
    active_sources = _active_source_names(q, source_filter, type_filter)
    for source in SOURCE_QUERIES:
        source_name = str(source["source"]).lower()
        if source_filter and str(source["source"]).lower() not in source_filter:
            continue
        if source_name not in active_sources:
            continue
        queries = [q] if q else list(source.get("queries") or [])
        per_query_limit = max(10, int(source["limit"]) // max(1, len(queries)))
        for query in queries:
            try:
                total, rows, _warnings, _facets = search_events_v2(
                    case_id,
                    {
                        "q": query,
                        "artifact_type": source["artifact_types"],
                        # search_events_v2's "host" filter (EVENT_EXACT_FILTERS)
                        # takes a single string, not a list -- passing the list
                        # directly made str(['ws01']) == "['ws01']", which never
                        # matches host.name, so any host-scoped call silently
                        # returned zero results regardless of source or host.
                        "host": host_filter[0] if len(host_filter) == 1 else None,
                        "evidence_id": next(iter(evidence_filter)) if len(evidence_filter) == 1 else None,
                        "parser": parser_filter or None,
                        "page_size": per_query_limit,
                        "sort": "risk_desc",
                        "include_facets": False,
                        "include_highlights": False,
                    },
                    db=db,
                )
            except Exception as exc:  # noqa: BLE001
                source_errors.append(f"{source['source']}:{query}: {exc}")
                rows = []
                total = 0
            fetched.extend(item for item in (_normalize_event_row(case_id, row, str(source["source"])) for row in rows) if item is not None)
            if total > len(rows):
                source_errors.append(f"{source['source']}:{query}: showing first {len(rows)} of {total} source matches")

    # Command history and memory inventories are not parser output: a parser filter excludes them.
    if "command_history" in active_sources and not parser_filter:
        fetched.extend(_command_history_candidates(case_id, host_filter))
    if "memory" in active_sources and not parser_filter:
        try:
            fetched.extend(_memory_inventory_items(db, case_id, host_filter, q))
        except Exception as exc:  # noqa: BLE001
            source_errors.append(f"memory: {exc}")

    if evidence_filter:
        # Command history and memory inventories are gathered case-wide; keep only the evidence asked for.
        fetched = [item for item in fetched if str(item.get("evidence_id") or "") in evidence_filter]
    deduped = _merge_persistence_checks(_dedupe_items(fetched))
    # Structural filters (what kind of entry, whether it is enabled) scope the
    # population being described. Risk filters then select from within it. The
    # summary is computed over the population, because computing it after the
    # risk filter made "suspicious" tautological: a report asking only for
    # suspicious entries got back "38 items, 38 suspicious", which says nothing
    # about the host and reads as though everything on it were flagged.
    population: list[dict[str, Any]] = []
    filtered: list[dict[str, Any]] = []
    for item in deduped:
        if type_filter and str(item.get("type") or "").lower() not in type_filter:
            continue
        if enabled_filter is not None and item.get("enabled") is not enabled_filter:
            continue
        population.append(item)
        if suspicious_only and int(item.get("risk_score") or 0) < 40:
            continue
        if risk_min_int is not None and int(item.get("risk_score") or 0) < risk_min_int:
            continue
        if risk_max_int is not None and int(item.get("risk_score") or 0) > risk_max_int:
            continue
        filtered.append(item)

    filtered.sort(key=lambda item: (-(int(item.get("risk_score") or 0)), str(item.get("host") or ""), str(item.get("last_modified") or item.get("first_seen") or "")))
    start = (page - 1) * page_size
    page_items = filtered[start : start + page_size]
    summary = _summary(population)
    summary["matched"] = len(filtered)
    return {
        "case_id": case_id,
        "total": len(filtered),
        "page": page,
        "page_size": page_size,
        "total_pages": (len(filtered) + page_size - 1) // page_size if filtered else 0,
        "items": page_items,
        "summary": summary,
        "warnings": source_errors,
        "wmi_status": "parsed" if summary["by_type"].get("wmi") else "not_present",
    }


def build_startup_persistence_report_context(db: Session, case_id: str, filters: dict[str, Any]) -> dict[str, Any]:
    result = list_startup_persistence_items(
        db,
        case_id,
        {
            "host": filters.get("host"),
            "evidence_id": filters.get("evidence_id"),
            "page_size": int(filters.get("max_persistence_items") or 25),
            "suspicious_only": True,
        },
    )
    return {"items": result["items"], "counts": result["summary"], "warnings": result.get("warnings") or []}


def render_startup_persistence_markdown(items: list[dict[str, Any]]) -> str:
    if not items:
        return "No suspicious startup or persistence items matched the report filters."
    rows = [["Host", "Type", "Name", "Risk", "Command / Target", "Evidence"]]
    for item in items[:50]:
        rows.append(
            [
                str(item.get("host") or "-"),
                str(item.get("type") or "-"),
                str(item.get("name") or "-"),
                str(item.get("risk_score") or 0),
                _clip(str(item.get("command_or_target") or item.get("path") or "-"), 120),
                str(item.get("source_artifact") or "-"),
            ]
        )
    return _markdown_table(rows)


def _normalize_event_row(case_id: str, row: dict[str, Any], source: str) -> dict[str, Any] | None:
    # search_events_v2's row is a display-summary shape (id/title/summary/
    # raw/...) -- the actual normalized document, with task/service/
    # registry/persistence/etc., lives one level down at row["raw"], not at
    # the top level. Reading row.get(x) directly always returned an empty
    # dict here, which is why almost every Persistence item showed "-" for
    # name/command/path regardless of source.
    raw = _obj(row.get("raw"))
    source_doc = _obj(raw.get("raw"))

    def _pick(key: str) -> dict[str, Any]:
        return _obj(raw.get(key) or row.get(key) or source_doc.get(key))

    artifact = _pick("artifact")
    event = _pick("event")
    task = _pick("task")
    service = _pick("service")
    persistence = _pick("persistence")
    autoruns = _pick("autoruns")
    wmi = _pick("wmi")
    defender = _obj(raw.get("defender") or raw.get("detection") or row.get("defender") or row.get("detection"))
    file = _pick("file")
    process = _pick("process")
    user = _pick("user")
    windows = _pick("windows")
    registry = _pick("registry")
    artifact_type = str(artifact.get("type") or raw.get("artifact_type") or row.get("artifact_type") or "").lower()
    # Free-text-matched Windows Event Log entries (e.g. Service Control
    # Manager 7040 "start type changed", Winlogon notification events) have
    # no structured task/service/persistence/registry object at all -- their
    # only real content is provider-specific windows.event_data. Every EVTX
    # provider names its payload fields differently, but the parser already
    # normalizes one human-readable sentence into event_data.payload_columns
    # .PayloadData1 (falling back to the raw payload) regardless of provider,
    # so it's a safe generic fallback rather than a per-event-ID special case.
    event_data = _obj(windows.get("event_data"))
    event_data_summary = _first(
        _obj(event_data.get("payload_columns")).get("PayloadData1"),
        _obj(windows.get("payload")).get("PayloadData1"),
    )
    text = " ".join(
        str(value or "")
        for value in (
            task.get("command"),
            task.get("arguments"),
            service.get("image_path"),
            service.get("path"),
            registry.get("value_data"),
            registry.get("value_data_summary"),
            registry.get("key_path"),
            persistence.get("command"),
            persistence.get("path"),
            autoruns.get("image_path"),
            autoruns.get("command_line"),
            wmi.get("command_line_template"),
            wmi.get("script_preview"),
            defender.get("path"),
            process.get("command_line"),
            file.get("path"),
            event.get("message"),
            event_data_summary,
            row.get("summary"),
        )
    )
    if artifact_type in UNIX_PERSISTENCE_ARTIFACT_TYPES:
        return _unix_persistence_item(case_id, row, raw, source_doc, artifact_type, persistence, event, file, process, user)
    is_check = artifact_type == PERSISTENCE_CHECK_ARTIFACT_TYPE
    item_type = _check_item_type(str(persistence.get("check_id") or "")) if is_check else _classify_type(source, artifact_type, row, text)
    name = _first(
        persistence.get("name"),
        registry.get("value_name"),
        registry.get("persistence_mechanism"),
        autoruns.get("entry"),
        task.get("name"),
        task.get("path"),
        service.get("name"),
        service.get("display_name"),
        wmi.get("consumer_name"),
        wmi.get("filter_name"),
        defender.get("threat_name"),
        windows.get("service_name"),
        file.get("name"),
        event.get("action"),
    )
    command = _first(
        persistence.get("command"),
        registry.get("value_data"),
        autoruns.get("command_line"),
        autoruns.get("launch_string"),
        task.get("command"),
        task.get("action"),
        service.get("image_path"),
        service.get("path"),
        wmi.get("command_line_template"),
        wmi.get("script_preview"),
        defender.get("path"),
        process.get("command_line"),
        file.get("path"),
        event_data_summary,
    )
    task_name = _SCHTASKS_TASK_NAME_RE.search(str(command or ""))
    if task_name and (not name or name == event.get("action")):
        # A process-creation event names no task itself; the /tn argument does.
        name = task_name.group(1) or task_name.group(2)
    path = _first(persistence.get("path"), registry.get("value_data"), autoruns.get("image_path"), task.get("path"), service.get("image_path"), service.get("path"), file.get("path"))
    enabled = _bool_or_none(_first(task.get("enabled"), autoruns.get("enabled"), persistence.get("enabled")))
    risk_score, risk_reasons = _score_item(item_type, text, path, name, source)
    check_detail = {key: persistence.get(key) for key in _CHECK_DETAIL_FIELDS if persistence.get(key) not in (None, "", [])} if is_check else {}
    if is_check and str(persistence.get("severity") or "").upper() == "HIGH":
        # A block rule of the tool's detection profile matched this entry.
        risk_score = max(risk_score, 80)
        risk_reasons = ["pyrsistencesniper_block_rule", *risk_reasons]
    if is_check and persistence.get("lolbin") is True and "lolbin_or_script_launcher" not in risk_reasons:
        risk_reasons = [*risk_reasons, "lolbin_or_script_launcher"]
    host = normalize_host_alias(str(_obj(row.get("host")).get("name") or row.get("host") or ""))
    indicators = extract_indicators({"source": {"name": name, "command_or_target": command, "path": path}}).get("indicators") or []
    source_event_id = str(row.get("id") or raw.get("stable_event_id") or "")
    return {
        "id": _stable_id(case_id, source, source_event_id or name or command or path),
        "case_id": case_id,
        "evidence_id": raw.get("evidence_id") or row.get("evidence_id") or source_doc.get("evidence_id"),
        "host": host,
        "type": item_type,
        "name": name or "-",
        "command_or_target": command or "-",
        "path": path or "",
        "user": _first(user.get("name"), user.get("sid"), task.get("run_as"), task.get("user_id"), autoruns.get("user"), persistence.get("user")) or "",
        "enabled": enabled,
        "start_type": _first(service.get("start_type"), service.get("start_mode"), persistence.get("start_type")) or "",
        "trigger": _first(task.get("trigger_summary"), task.get("trigger"), persistence.get("trigger")) or "",
        "source_artifact": "registry_hive" if artifact_type == "registry_persistence" else PERSISTENCE_CHECK_SOURCE if is_check else source,
        "source_event_id": source_event_id,
        "first_seen": _first(file.get("created"), registry.get("first_write"), task.get("created"), persistence.get("first_seen"), row.get("@timestamp"), row.get("timestamp")),
        "last_modified": _first(registry.get("last_write"), file.get("modified"), task.get("modified"), persistence.get("last_modified"), row.get("@timestamp")),
        "risk_score": risk_score,
        "risk_reasons": risk_reasons,
        "indicator_resolution": indicators[:10],
        "related_events": [source_event_id] if source_event_id else [],
        "confidence": "high" if source_event_id else "medium",
        "search_url": _search_url(case_id, host, command or path or name),
        "timeline_url": _timeline_url(case_id, host, row.get("@timestamp") or row.get("timestamp"), command or path or name),
        "persistence_check": check_detail or None,
        "corroborated_by": [],
        "raw": row,
    }


def _check_item_type(check_id: str) -> str:
    lowered = check_id.lower()
    for prefix, item_type in _CHECK_TYPE_PREFIXES:
        if lowered.startswith(prefix):
            return item_type
    return lowered or "unknown"


_QUOTES_RE = re.compile(r"[\"']")
_SPACE_RE = re.compile(r"\s+")


def _command_key(item: dict[str, Any]) -> str:
    command = str(item.get("command_or_target") or "")
    return _SPACE_RE.sub(" ", _QUOTES_RE.sub("", command)).strip().lower() if command and command != "-" else ""


def _merge_persistence_checks(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A PyrsistenceSniper finding for an entry another source already lists (same host, same
    command) is folded into that item: it corroborates it and adds the signer, hash and change
    time, instead of showing the same entry twice."""
    others: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        if item.get("source_artifact") == PERSISTENCE_CHECK_SOURCE:
            continue
        key = (str(item.get("host") or "").lower(), _command_key(item))
        if key[1]:
            others.setdefault(key, item)
    output: list[dict[str, Any]] = []
    for item in items:
        if item.get("source_artifact") != PERSISTENCE_CHECK_SOURCE:
            output.append(item)
            continue
        match = others.get((str(item.get("host") or "").lower(), _command_key(item)))
        if match is None:
            output.append(item)
            continue
        match["corroborated_by"] = sorted({*match.get("corroborated_by", []), PERSISTENCE_CHECK_SOURCE})
        match["persistence_check"] = match.get("persistence_check") or item.get("persistence_check")
        if int(item.get("risk_score") or 0) > int(match.get("risk_score") or 0):
            match["risk_score"] = item["risk_score"]
            match["risk_reasons"] = list(dict.fromkeys([*item.get("risk_reasons", []), *match.get("risk_reasons", [])]))
        if not match.get("last_modified") and item.get("last_modified"):
            match["last_modified"] = item["last_modified"]
    return output


def _memory_inventory_items(db: Session, case_id: str, host_filter: list[str], q: str) -> list[dict[str, Any]]:
    """Scheduled tasks and services from the MemProcFS inventories of each memory evidence's active
    Find Evil run (app.services.memory.memprocfs_tables)."""
    from app.services.investigation_memory import _evidence_host_name, memory_evidences
    from app.services.memory.memprocfs_tables import TABLES_BY_KEY, active_find_evil_run, table_rows

    wanted_hosts = {normalize_host_alias(host).lower() for host in host_filter if host}
    query = q.lower()
    items: list[dict[str, Any]] = []
    for evidence in memory_evidences(db, case_id):
        host = normalize_host_alias(_evidence_host_name(db, evidence) or "")
        if wanted_hosts and host.lower() not in wanted_hosts:
            continue
        run, directory = active_find_evil_run(db, case_id, str(evidence.id))
        if directory is None:
            continue
        for table, item_type in (("tasks", "scheduled_task"), ("services", "service")):
            rows, _hidden = table_rows(directory, TABLES_BY_KEY[table])
            for row in rows:
                if item_type == "scheduled_task":
                    name, command, path = row.get("TaskName", ""), " ".join(part for part in (row.get("CommandLine"), row.get("Parameters")) if part and part != "---"), row.get("CommandLine", "")
                    user, first_seen, last_modified, start_type = row.get("User", ""), row.get("TimeCreate") or row.get("TimeReg"), row.get("TimeMostRecent") or row.get("TimeLastRun"), ""
                else:
                    name, command, path = row.get("ServiceName", ""), row.get("DriverpathOrCmdline") or row.get("ImagePath", ""), row.get("ImagePath", "")
                    user, first_seen, last_modified, start_type = row.get("User", ""), None, None, row.get("StartType", "")
                if not name:
                    continue
                if query and query not in " ".join((name, command, path, user)).lower():
                    continue
                risk_score, risk_reasons = _score_item(item_type, command, path, name, "memory")
                items.append({
                    "id": _stable_id(case_id, f"memory_{table}", f"{evidence.id}:{row.get('GUID') or row.get('TaskPath') or name}"),
                    "case_id": case_id,
                    "evidence_id": str(evidence.id),
                    "host": host,
                    "type": item_type,
                    "name": name,
                    "command_or_target": command or "-",
                    "path": path or "",
                    "user": user or "",
                    "enabled": None,
                    "start_type": start_type or "",
                    "trigger": "",
                    "source_artifact": "memory_memprocfs",
                    "source_event_id": "",
                    "first_seen": _memory_time(first_seen),
                    "last_modified": _memory_time(last_modified),
                    "risk_score": risk_score,
                    "risk_reasons": risk_reasons,
                    "indicator_resolution": (extract_indicators({"source": {"name": name, "command_or_target": command, "path": path}}).get("indicators") or [])[:10],
                    "related_events": [],
                    "confidence": "high",
                    "search_url": _search_url(case_id, host, command or path or name),
                    "timeline_url": _timeline_url(case_id, host, _memory_time(last_modified), command or path or name),
                    "raw": {"memprocfs_table": table, "memory_run_id": (run or {}).get("id"), **row},
                })
    return items


def _memory_time(value: str | None) -> str | None:
    """MemProcFS writes "YYYY-MM-DD HH:MM:SS" in UTC."""
    text = str(value or "").strip()
    return f"{text.replace(' ', 'T')}Z" if len(text) == 19 and text[4] == "-" else None


def _command_history_candidates(case_id: str, host_filter: list[str]) -> list[dict[str, Any]]:
    terms = ["schtasks /create", "sc create", "New-Service", "Set-ItemProperty", "reg add", "wmic eventconsumer", "DisableRealtimeMonitoring"]
    output: list[dict[str, Any]] = []
    for term in terms:
        try:
            result = get_command_history(case_id, {"q": term, "host": host_filter[0] if len(host_filter) == 1 else None, "page_size": 20, "sort": "risk_desc"})
        except Exception:
            continue
        for command in result.get("items") or []:
            output.append(_normalize_command(case_id, command, term))
    return output


def _normalize_command(case_id: str, command: dict[str, Any], term: str) -> dict[str, Any]:
    command_text = str(command.get("command") or command.get("command_line") or "")
    host = normalize_host_alias(str(command.get("host") or ""))
    risk_score, risk_reasons = _score_item("unknown", command_text, "", term, "command_history")
    source_event = _first(*[event.get("id") for event in command.get("supporting_events") or [] if isinstance(event, dict)])
    return {
        "id": _stable_id(case_id, "command_history", command.get("id") or command_text),
        "case_id": case_id,
        "evidence_id": command.get("evidence_id"),
        "host": host,
        "type": _classify_command_type(command_text),
        "name": term,
        "command_or_target": command_text,
        "path": "",
        "user": str(command.get("user") or ""),
        "enabled": None,
        "start_type": "",
        "trigger": "",
        "source_artifact": "command_history",
        "source_event_id": source_event or "",
        "first_seen": command.get("timestamp"),
        "last_modified": command.get("timestamp"),
        "risk_score": risk_score,
        "risk_reasons": ["creation_command", *[reason for reason in risk_reasons if reason != "creation_command"]],
        "indicator_resolution": (extract_indicators({"source": {"command": command_text}}).get("indicators") or [])[:10],
        "related_events": [source_event] if source_event else [],
        "confidence": "medium",
        "search_url": _search_url(case_id, host, command_text),
        "timeline_url": _timeline_url(case_id, host, command.get("timestamp"), command_text),
        "raw": command,
    }


def _classify_type(source: str, artifact_type: str, row: dict[str, Any], text: str) -> str:
    lowered = f"{source} {artifact_type} {text}".lower()
    if artifact_type == "registry_persistence":
        category = str(_obj(row.get("registry")).get("category") or "").lower()
        if category in {"autorun", "service", "winlogon", "ifeo", "appinit", "defender_exclusion", "rdp", "task_cache", "active_setup"}:
            return "run_key" if category == "autorun" else "defender_config" if category == "defender_exclusion" else category
    if "defender" in lowered and DEFENDER_CONFIG_RE.search(lowered):
        return "defender_config"
    if "wmi" in lowered or "eventconsumer" in lowered or "__eventfilter" in lowered:
        return "wmi"
    if "winlogon" in lowered:
        return "winlogon"
    if "image file execution options" in lowered or "ifeo" in lowered or "\\debugger" in lowered:
        return "ifeo"
    if STARTUP_FOLDER_RE.search(text):
        return "startup_folder"
    if "runonce" in lowered or "\\run" in lowered or "currentversion\\\\run" in lowered:
        return "run_key"
    if artifact_type in {"scheduled_task", "scheduled_tasks"} or "scheduled" in lowered:
        return "scheduled_task"
    if artifact_type in {"service", "services"} or "service" in lowered:
        return "service"
    return "unknown"


def _classify_command_type(command: str) -> str:
    lowered = command.lower()
    if "schtasks" in lowered:
        return "scheduled_task"
    if "sc create" in lowered or "new-service" in lowered:
        return "service"
    if "wmic" in lowered and any(token in lowered for token in ("eventconsumer", "eventfilter", "binding")):
        return "wmi"
    if "reg add" in lowered or "set-itemproperty" in lowered:
        return "run_key"
    return "unknown"


def _score_item(item_type: str, text: str, path: str | None, name: str | None, source: str) -> tuple[int, list[str]]:
    haystack = " ".join(str(part or "") for part in (text, path, name, source))
    for pattern, folder in _SYSTEM_FOLDER_VARIABLES:
        haystack = pattern.sub(lambda _match, folder=folder: folder, haystack)
    reasons: list[str] = []
    score = 10
    if item_type in {"scheduled_task", "service", "run_key", "startup_folder", "wmi", "winlogon", "ifeo", "powershell_profile"}:
        score += 15
        reasons.append(f"{item_type}_mechanism")
    if USER_WRITABLE_RE.search(haystack):
        score += 30
        reasons.append("user_writable_path")
    if STARTUP_FOLDER_RE.search(haystack):
        score += 25
        reasons.append("startup_folder")
    if SCRIPT_EXT_RE.search(haystack):
        score += 25
        reasons.append("script_or_suspicious_extension")
    if POWERSHELL_FLAG_RE.search(haystack):
        score += 30
        reasons.append("suspicious_powershell_flags")
    if LOLBIN_RE.search(haystack):
        score += 20
        reasons.append("lolbin_or_script_launcher")
    if DEFENDER_CONFIG_RE.search(haystack) and item_type == "defender_config":
        score += 35
        reasons.append("defender_configuration_change")
    if CREATE_PERSISTENCE_RE.search(haystack):
        score += 30
        reasons.append("creation_command")
    if BENIGN_SYSTEM_RE.search(haystack) and not any(reason in reasons for reason in {"suspicious_powershell_flags", "user_writable_path", "defender_configuration_change", "creation_command"}):
        score = min(score, 20)
        reasons.append("common_system_location")
    if not reasons:
        reasons.append("persistence_candidate")
    return min(score, 100), reasons


def _dedupe_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    output: list[dict[str, Any]] = []
    for item in items:
        key = "|".join(str(item.get(part) or "").lower() for part in ("host", "type", "name", "command_or_target", "source_event_id"))
        if key in seen:
            continue
        seen.add(key)
        output.append(item)
    return output


def _summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "total": len(items),
        "suspicious": sum(1 for item in items if int(item.get("risk_score") or 0) >= 40),
        "by_host": dict(Counter(str(item.get("host") or "unknown") for item in items)),
        "by_type": dict(Counter(str(item.get("type") or "unknown") for item in items)),
        "by_source": dict(Counter(str(item.get("source_artifact") or "unknown") for item in items)),
        "high_risk": sum(1 for item in items if int(item.get("risk_score") or 0) >= 70),
    }


def _active_source_names(q: str, source_filter: set[str], type_filter: set[str]) -> set[str]:
    if source_filter:
        return set(source_filter)
    if q:
        return {str(source["source"]).lower() for source in SOURCE_QUERIES} | {"command_history"}
    if type_filter:
        names: set[str] = set()
        for item_type in type_filter:
            names.update(TYPE_SOURCE_HINTS.get(item_type, set()))
        # PyrsistenceSniper findings cover every type, its own check ids included.
        names.add("persistence_checks")
        return names or set(DEFAULT_SOURCE_NAMES)
    return set(DEFAULT_SOURCE_NAMES)


def _int_or_none(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    return [str(value)]


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first(*values: Any) -> str:
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def _bool_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None or value == "":
        return None
    lowered = str(value).strip().lower()
    if lowered in {"true", "1", "yes", "enabled"}:
        return True
    if lowered in {"false", "0", "no", "disabled"}:
        return False
    return None


def _stable_id(case_id: str, source: str, value: Any) -> str:
    material = f"{case_id}|{source}|{value}"
    return "persist-" + hashlib.sha1(material.encode("utf-8", errors="ignore")).hexdigest()[:24]


def _search_url(case_id: str, host: str, query: str) -> str:
    params = []
    if host:
        params.append(f"host={quote_plus(host)}")
    if query:
        params.append(f"q={quote_plus(_clip(query, 180))}")
    return f"/cases/{case_id}/search" + (f"?{'&'.join(params)}" if params else "")


def _timeline_url(case_id: str, host: str, timestamp: Any, query: str) -> str:
    params = ["view=timeline"]
    if host:
        params.append(f"host={quote_plus(host)}")
    if query:
        params.append(f"q={quote_plus(_clip(str(query), 180))}")
    if timestamp:
        params.append(f"timestamp={quote_plus(str(timestamp))}")
    return f"/cases/{case_id}/search?{'&'.join(params)}"


def _clip(value: str, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _markdown_table(rows: list[list[str]]) -> str:
    if not rows:
        return ""
    header = rows[0]
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    for row in rows[1:]:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|").replace("\n", " ") for cell in row) + " |")
    return "\n".join(lines)


def _unix_item_type(artifact_type: str, persistence: dict[str, Any], linux: dict[str, Any]) -> str:
    if artifact_type == "macos_launchd":
        mechanism = str(persistence.get("mechanism") or "").lower()
        return mechanism if mechanism in {"launch_daemon", "launch_agent"} else "launchd_job"
    if artifact_type == "linux_cron":
        return "cron"
    if artifact_type == "linux_systemd":
        return "systemd_unit"
    return str(linux.get("artifact_type") or "unix_persistence").lower()


def _unix_persistence_item(
    case_id: str,
    row: dict[str, Any],
    raw: dict[str, Any],
    source_doc: dict[str, Any],
    artifact_type: str,
    persistence: dict[str, Any],
    event: dict[str, Any],
    file: dict[str, Any],
    process: dict[str, Any],
    user: dict[str, Any],
) -> dict[str, Any] | None:
    """A launchd job, cron line, systemd unit or boot/login hook, scored by its own flags.

    The parsers already judge these entries (app.ingest.macos.launchd, app.ingest.linux.persistence,
    the command-line classifier): the document's risk score and reasons are the item's, instead of
    the Windows path heuristics of _score_item.
    """
    linux = _obj(raw.get("linux") or row.get("linux") or source_doc.get("linux"))
    item_type = _unix_item_type(artifact_type, persistence, linux)
    reasons = [str(item) for item in (raw.get("suspicious_reasons") or row.get("suspicious_reasons") or source_doc.get("suspicious_reasons") or []) if item]
    try:
        risk_score = int(raw.get("risk_score") or row.get("risk_score") or source_doc.get("risk_score") or 0)
    except (TypeError, ValueError):
        risk_score = 0
    if item_type in _UNIX_LISTED_ONLY_WHEN_FLAGGED and not reasons:
        return None
    if not reasons:
        risk_score = min(risk_score, 20)
    source_file = str(linux.get("source_file") or raw.get("source_file") or row.get("source_file") or "")
    name = _first(persistence.get("name"), source_file.rsplit("/", 1)[-1] if source_file else None, event.get("action"))
    command = _first(persistence.get("command"), process.get("command_line"), linux.get("command"), linux.get("message"), event.get("message"))
    path = _first(persistence.get("location"), file.get("path"), source_file)
    host = normalize_host_alias(str(_obj(row.get("host")).get("name") or row.get("host") or ""))
    source_event_id = str(row.get("id") or raw.get("stable_event_id") or "")
    return {
        "id": _stable_id(case_id, "unix_persistence", source_event_id or f"{path}|{command}"),
        "case_id": case_id,
        "evidence_id": raw.get("evidence_id") or row.get("evidence_id") or source_doc.get("evidence_id"),
        "host": host,
        "type": item_type,
        "name": name or "-",
        "command_or_target": command or "-",
        "path": path or "",
        "user": _first(persistence.get("user"), user.get("name"), linux.get("username")) or "",
        "enabled": _bool_or_none(persistence.get("enabled")),
        "start_type": _first(persistence.get("scope")) or "",
        "trigger": _first(linux.get("schedule")) or "",
        "source_artifact": artifact_type,
        "source_event_id": source_event_id,
        "first_seen": _first(file.get("created"), row.get("@timestamp"), row.get("timestamp")),
        "last_modified": _first(file.get("modified"), row.get("@timestamp")),
        "risk_score": risk_score,
        "risk_reasons": reasons,
        "indicator_resolution": [],
        "related_events": [source_event_id] if source_event_id else [],
        "confidence": "high" if source_event_id else "medium",
        "search_url": _search_url(case_id, host, command or path or name),
        "timeline_url": _timeline_url(case_id, host, row.get("@timestamp") or row.get("timestamp"), command or path or name),
        "persistence_check": None,
        "corroborated_by": [],
        "raw": row,
    }
