"""Predefined searches: one catalogue for every operating system and source.

Each preset says which OS it is written for, whether it reads disk artifacts or memory, and what
it needs to find anything (artifact types, event types or memory families, any one of them). The
case decides what is available: a preset whose data was never collected is returned with the
reason, so the list says "not collected in this case" instead of showing an empty result.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.opensearch import get_events_index, get_memory_index, get_opensearch_client, index_exists
from app.models.evidence import Evidence
from app.services.memory.search import FAMILY_SPECS
from app.services.search_service import (
    DOWNLOAD_EVENT_TYPES,
    FAILED_LOGIN_EVENT_TYPES,
    LINUX_LOGIN_EVENT_TYPES,
    POWERSHELL_ACTIVITY_QUERY,
    PRIVILEGED_LOGON_EVENT_TYPES,
    PROCESS_EXECUTION_EVENT_TYPES,
    WINDOWS_LOGIN_EVENT_TYPES,
)

ALL_OS = ["windows", "linux", "macos"]


def _preset(
    preset_id: str,
    label: str,
    group: str,
    os: list[str],
    params: dict[str, Any],
    *,
    description: str,
    source: str = "disk",
    needs_artifact: list[str] | None = None,
    needs_event: list[str] | None = None,
    needs_memory: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": preset_id,
        "label": label,
        "group": group,
        "os": os,
        "source": source,
        "description": description,
        # Memory rows live in their own index: only the cross-source search reaches them.
        "params": {"scope": "all", "source_category": "Memory", **params} if source == "memory" else {"scope": "events", **params},
        "needs": {
            "artifact_type": needs_artifact or [],
            "event_type": needs_event or [],
            "memory_family": needs_memory or [],
        },
    }


WINDOWS_EXECUTION_TYPES = ["prefetch", "amcache", "shimcache", "userassist"]

PRESETS: list[dict[str, Any]] = [
    # Any OS
    _preset("high_risk", "High-risk events", "Triage", ALL_OS, {"risk_min": 70}, description="Everything Kairon scored 70 or more, newest first."),
    _preset("critical_findings", "Critical findings", "Triage", ALL_OS, {"scope": "findings", "severity": ["critical"]}, description="Findings marked critical by rules or analysts."),
    _preset("browser_history", "Browser history", "Browsers & downloads", ALL_OS, {"artifact_type": ["browser"]}, description="Visits and searches from every browser profile.", needs_artifact=["browser"]),
    _preset("downloads", "Downloads", "Browsers & downloads", ALL_OS, {"event_type": DOWNLOAD_EVENT_TYPES}, description="Browser downloads, BITS transfers and files carrying a Zone.Identifier.", needs_event=DOWNLOAD_EVENT_TYPES),
    _preset("shell_history", "Shell history", "Execution", ["linux", "macos"], {"artifact_type": ["linux_shell_history"]}, description="Commands typed in bash and zsh, per user.", needs_artifact=["linux_shell_history"]),
    # Windows
    _preset("programs_run", "Programs that ran", "Execution", ["windows"], {"artifact_type": WINDOWS_EXECUTION_TYPES}, description="Prefetch, Amcache, Shimcache and UserAssist together.", needs_artifact=WINDOWS_EXECUTION_TYPES),
    _preset("process_creation", "Process creation (4688 / Sysmon 1)", "Execution", ["windows"], {"event_type": PROCESS_EXECUTION_EVENT_TYPES}, description="Each process start the event logs or Prefetch recorded.", needs_event=PROCESS_EXECUTION_EVENT_TYPES),
    _preset("powershell_activity", "PowerShell activity", "Execution", ["windows"], {"q": POWERSHELL_ACTIVITY_QUERY}, description="PowerShell's own logs, PSReadLine history and any powershell.exe or pwsh.exe event.", needs_artifact=["powershell"]),
    _preset("encoded_powershell", "Encoded or downloaded PowerShell", "Execution", ["windows"], {"q": "encodedcommand OR frombase64string OR downloadstring OR invoke-expression OR iex"}, description="Base64 commands, in-memory downloads and Invoke-Expression.", needs_artifact=["powershell", "windows_event"]),
    _preset("services", "Services", "Persistence", ["windows"], {"artifact_type": ["service"]}, description="Installed services with their binary and account.", needs_artifact=["service"]),
    _preset("scheduled_tasks", "Scheduled tasks", "Persistence", ["windows"], {"artifact_type": ["scheduled_task"]}, description="Task definitions with their action and trigger.", needs_artifact=["scheduled_task"]),
    _preset("autostart", "Run keys and other autostarts", "Persistence", ["windows"], {"artifact_type": ["registry_persistence"]}, description="Run, RunOnce, Winlogon, IFEO and the other registry autostarts.", needs_artifact=["registry_persistence"]),
    _preset("logons", "Logons", "Logons & accounts", ["windows"], {"event_type": WINDOWS_LOGIN_EVENT_TYPES}, description="Successful and failed logons, explicit credentials and RDP.", needs_event=WINDOWS_LOGIN_EVENT_TYPES),
    _preset("failed_logons", "Failed logons", "Logons & accounts", ["windows", "linux"], {"event_type": FAILED_LOGIN_EVENT_TYPES}, description="Wrong passwords and unknown users: brute force and spraying.", needs_event=FAILED_LOGIN_EVENT_TYPES),
    _preset("privileged_logons", "Privileged logons", "Logons & accounts", ["windows", "linux"], {"event_type": PRIVILEGED_LOGON_EVENT_TYPES}, description="Logons granted admin privileges, and sudo or su on Linux.", needs_event=PRIVILEGED_LOGON_EVENT_TYPES),
    _preset("log_cleared", "Logs cleared", "System logs", ["windows"], {"q": "windows.event_id:1102 OR windows.event_id:104"}, description="Security (1102) or System (104) log cleared.", needs_artifact=["windows_event"]),
    _preset("defender", "Defender detections", "System logs", ["windows"], {"artifact_type": ["defender", "detection"]}, description="Detections, remediations and Defender configuration changes.", needs_artifact=["defender", "detection"]),
    _preset("motw", "Files downloaded from the Internet (MOTW)", "Browsers & downloads", ["windows"], {"event_type": ["file_zone_identifier_observed"]}, description="Files with a Zone.Identifier and the URL they came from.", needs_event=["file_zone_identifier_observed"]),
    _preset("usb", "USB devices", "Devices & cloud", ["windows"], {"artifact_type": ["usb"]}, description="Devices plugged in, with serial and first and last time seen.", needs_artifact=["usb"]),
    _preset("cloud_sync", "Cloud sync", "Devices & cloud", ["windows"], {"artifact_type": ["cloud", "cloud_sync"]}, description="OneDrive, Dropbox and Google Drive items and sync roots.", needs_artifact=["cloud", "cloud_sync"]),
    _preset("files_opened", "Files and folders opened", "Files", ["windows"], {"artifact_type": ["lnk", "jumplist", "recentdocs", "opensavemru", "shellbags"]}, description="LNK, Jump Lists, RecentDocs, OpenSaveMRU and Shellbags.", needs_artifact=["lnk", "jumplist", "recentdocs", "opensavemru", "shellbags"]),
    _preset("deleted_files", "Deleted files", "Files", ["windows"], {"event_type": ["file_deleted"]}, description="Recycle Bin entries and deletions the journals recorded.", needs_event=["file_deleted"]),
    _preset("network_usage", "Network use per application (SRUM)", "Devices & cloud", ["windows"], {"artifact_type": ["srum"], "event_type": ["network_usage"]}, description="Bytes sent and received by each application.", needs_event=["network_usage"]),
    # Linux
    _preset("linux_logins", "Logins and sessions", "Logons & accounts", ["linux"], {"event_type": LINUX_LOGIN_EVENT_TYPES + ["session_open", "user_login", "wtmp"]}, description="SSH and console logins, sessions and wtmp/lastlog.", needs_artifact=["linux_auth", "linux_lastlog"]),
    _preset("linux_sudo", "sudo and su", "Logons & accounts", ["linux"], {"artifact_type": ["linux_auth"], "q": "sudo OR su"}, description="Commands run as another user.", needs_artifact=["linux_auth"]),
    _preset("linux_accounts", "Users, groups and SSH keys", "Logons & accounts", ["linux", "macos"], {"artifact_type": ["linux_identity", "linux_ssh"]}, description="passwd, shadow, group, authorized_keys and SSH configuration.", needs_artifact=["linux_identity", "linux_ssh"]),
    _preset("linux_persistence", "Cron, systemd and startup scripts", "Persistence", ["linux", "macos"], {"artifact_type": ["linux_cron", "linux_systemd", "linux_persistence", "linux_sudoers"]}, description="Crontabs, units, shell init files, rc.local, PAM and sudoers.", needs_artifact=["linux_cron", "linux_systemd", "linux_persistence", "linux_sudoers"]),
    _preset("linux_packages", "Packages installed or removed", "System logs", ["linux"], {"artifact_type": ["linux_packages"]}, description="dpkg, apt and rpm history.", needs_artifact=["linux_packages"]),
    _preset("linux_web", "Web server requests", "System logs", ["linux"], {"artifact_type": ["linux_apache"]}, description="Access and error logs from Apache and nginx.", needs_artifact=["linux_apache"]),
    _preset("linux_system_logs", "Journal, syslog and auditd", "System logs", ["linux"], {"artifact_type": ["linux_journal", "linux_syslog", "linux_audit"]}, description="The system's own logs.", needs_artifact=["linux_journal", "linux_syslog", "linux_audit"]),
    # macOS
    _preset("mac_app_usage", "Applications used", "Execution", ["macos"], {"artifact_type": ["macos_knowledgec", "macos_ul_app_execution"]}, description="KnowledgeC app usage plus Gatekeeper and XProtect decisions.", needs_artifact=["macos_knowledgec", "macos_ul_app_execution"]),
    _preset("mac_launchd", "LaunchAgents and LaunchDaemons", "Persistence", ["macos"], {"artifact_type": ["macos_launchd"]}, description="Everything set to start at login or boot.", needs_artifact=["macos_launchd"]),
    _preset("mac_quarantine", "Downloads (Quarantine)", "Browsers & downloads", ["macos"], {"artifact_type": ["macos_quarantine"]}, description="Each downloaded file with its URL and the app that fetched it.", needs_artifact=["macos_quarantine"]),
    _preset("mac_sessions", "Sessions, screen lock and remote access", "Logons & accounts", ["macos"], {"artifact_type": ["macos_ul_sessions", "macos_ul_remote_access"]}, description="Logins, unlocks, sudo, SSH and screen sharing.", needs_artifact=["macos_ul_sessions", "macos_ul_remote_access"]),
    _preset("mac_accounts", "Accounts and privacy permissions", "Logons & accounts", ["macos"], {"artifact_type": ["macos_accounts", "macos_ul_accounts", "macos_tcc"]}, description="Local accounts and the TCC grants (camera, disk, screen).", needs_artifact=["macos_accounts", "macos_ul_accounts", "macos_tcc"]),
    _preset("mac_installs", "Installations", "System logs", ["macos"], {"q": "artifact.type:macos_ul_installs OR event.type:install_log"}, description="Packages and apps installed, from the unified log and install.log.", needs_artifact=["macos_ul_installs", "macos_logs"]),
    _preset("mac_devices", "Disks and USB", "Devices & cloud", ["macos"], {"artifact_type": ["macos_ul_disks"]}, description="Volumes mounted and USB devices attached.", needs_artifact=["macos_ul_disks"]),
    # Memory
    _preset("mem_processes", "Processes", "Memory", ALL_OS, {"artifact_type": ["processes"]}, description="Every process found in the image, hidden ones included.", source="memory", needs_memory=["processes"]),
    _preset("mem_command_lines", "Command lines", "Memory", ALL_OS, {"artifact_type": ["command_lines"]}, description="The command line of each process.", source="memory", needs_memory=["command_lines", "processes"]),
    _preset("mem_network", "Network connections", "Memory", ALL_OS, {"artifact_type": ["network"]}, description="Sockets and connections open when the image was taken.", source="memory", needs_memory=["network"]),
    _preset("mem_injected", "Injected code", "Memory", ["windows", "linux"], {"artifact_type": ["suspicious"]}, description="Executable memory regions without a file behind them (malfind).", source="memory", needs_memory=["suspicious"]),
    _preset("mem_modules", "Loaded DLLs and modules", "Memory", ALL_OS, {"artifact_type": ["modules"]}, description="Modules each process loaded, with their path.", source="memory", needs_memory=["modules"]),
    _preset("mem_drivers", "Kernel modules and drivers", "Memory", ALL_OS, {"artifact_type": ["kernel", "drivers"]}, description="Rootkits hide here.", source="memory", needs_memory=["kernel", "drivers"]),
    _preset("mem_shell", "Console and shell history in memory", "Memory", ALL_OS, {"artifact_type": ["shell_history"]}, description="cmd consoles and bash history recovered from the image, deleted lines included.", source="memory", needs_memory=["shell_history"]),
    _preset("mem_registry", "Registry in memory", "Memory", ["windows"], {"artifact_type": ["registry"]}, description="Registry values read from the image's hives.", source="memory", needs_memory=["registry"]),
]


def _terms(client: Any, index: str, fields: list[str], size: int = 500, include: list[str] | None = None) -> dict[str, int]:
    """Values the case holds for the fields, with their count; an unmapped field adds nothing.

    With include, only those values are asked for: a type with one record still counts when the
    case has hundreds of more frequent ones (a Windows case has hundreds of event types).
    """
    values: dict[str, int] = {}
    for field in fields:
        terms: dict[str, Any] = {"field": field, "size": max(1, len(include)) if include else size}
        if include:
            terms["include"] = include
        # The index is the case's own, so every document in it belongs to the case. A field that is
        # text in an older index cannot be aggregated: it simply adds nothing.
        try:
            response = client.search(index=index, body={"size": 0, "aggs": {"values": {"terms": terms}}}, ignore_unavailable=True)
        except Exception:  # noqa: BLE001 - one unaggregatable field must not hide the catalogue
            continue
        buckets = ((response.get("aggregations") or {}).get("values") or {}).get("buckets") or []
        for bucket in buckets:
            if bucket.get("key") not in (None, ""):
                values[str(bucket["key"])] = values.get(str(bucket["key"]), 0) + int(bucket.get("doc_count") or 0)
    return values


def _memory_families(client: Any, case_id: str) -> dict[str, int]:
    """Memory families with rows in the case, and how many (families sharing a document share its count)."""
    index = get_memory_index(case_id)
    if not index_exists(client, index):
        return {}
    document_types = _terms(client, index, ["document_type", "document_type.keyword"], size=100)
    return {name: document_types[spec.document_type] for name, spec in FAMILY_SPECS.items() if spec.document_type in document_types}


def case_presets(db: Session, case_id: str) -> dict[str, Any]:
    client = get_opensearch_client()
    events_index = get_events_index(case_id)
    needed_artifacts = sorted({value for preset in PRESETS for value in preset["needs"]["artifact_type"]})
    needed_events = sorted({value for preset in PRESETS for value in preset["needs"]["event_type"]})
    artifact_types = _terms(client, events_index, ["artifact.type"], include=needed_artifacts)
    event_types = _terms(client, events_index, ["event.type"], include=needed_events)
    memory_families = _memory_families(client, case_id)
    evidences = db.query(Evidence).filter(Evidence.case_id == case_id).all()
    platforms = sorted({str(item.effective_platform or "").lower() for item in evidences} & set(ALL_OS))
    has_memory = bool(memory_families) or any(str(getattr(item.evidence_type, "value", item.evidence_type)) == "memory_dump" for item in evidences)
    # Any parsed record at all, not only the types the presets name.
    has_disk = bool(_terms(client, events_index, ["artifact.type"], size=1))

    items = []
    for preset in PRESETS:
        needs = preset["needs"]
        reason = None
        if preset["source"] == "memory":
            if not has_memory:
                reason = "Needs a memory image in this case"
            elif needs["memory_family"] and not set(needs["memory_family"]) & memory_families.keys():
                reason = "Not extracted from the memory image yet"
        elif not has_disk:
            reason = "Needs disk evidence"
        elif needs["artifact_type"] or needs["event_type"]:
            found = set(needs["artifact_type"]) & artifact_types.keys() or set(needs["event_type"]) & event_types.keys()
            if not found:
                reason = "Not collected in this case"
        items.append({key: value for key, value in preset.items() if key != "needs"} | {"available": reason is None, "reason": reason})
    # An evidence whose platform was never set still shows it through what was parsed from it.
    for item in items:
        if item["available"] and item["source"] == "disk" and len(item["os"]) == 1 and item["os"][0] not in platforms:
            platforms.append(item["os"][0])
    return {
        "case_id": case_id,
        "platforms": sorted(platforms),
        "sources": [name for name, present in (("disk", has_disk), ("memory", has_memory)) if present],
        "memory_families": memory_families,
        "items": items,
    }
