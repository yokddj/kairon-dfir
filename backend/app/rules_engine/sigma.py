from __future__ import annotations

import importlib.util
import re
from functools import lru_cache
from collections import Counter
from collections.abc import Iterable, Mapping

import yaml


SIGMA_FIELD_MAP = {
    "EventID": ["windows.event_id"],
    "EventId": ["windows.event_id"],
    "Channel": ["windows.channel"],
    "Provider_Name": ["windows.provider"],
    "Computer": ["host.name"],
    "User": ["user.name", "linux.username"],
    "TargetUserName": ["user.name"],
    "SubjectUserName": ["user.name"],
    "Image": ["process.executable", "process.path", "process.name", "linux.process"],
    "NewProcessName": ["process.executable", "process.path", "process.name"],
    "ProcessName": ["process.name", "process.executable", "process.path", "linux.process"],
    # linux.command is where the Linux parsers put a command line; without it
    # every Linux rule keying on CommandLine ran against a field only the
    # Windows pipeline fills, and matched nothing while looking healthy.
    "CommandLine": ["process.command_line", "linux.command"],
    "ParentImage": ["process.parent.executable", "process.parent.path", "process.parent_path", "process.parent_name", "parent.process.executable", "parent.process.path", "parent.process.name"],
    "ParentProcessName": ["process.parent.name", "process.parent.path", "process.parent_name", "process.parent_path", "parent.process.name", "parent.process.path"],
    "ParentCommandLine": ["process.parent.command_line", "process.parent_command_line", "parent.process.command_line"],
    "TargetFilename": ["file.path", "target.filename"],
    "ImageLoaded": ["image.loaded.path", "module.path", "file.path"],
    "DestinationIp": ["destination.ip", "network.destination_ip"],
    "DestinationPort": ["destination.port", "network.destination_port"],
    "SourceIp": ["source.ip", "network.source_ip"],
    "SourcePort": ["source.port", "network.source_port"],
    "DestinationHostname": ["destination.hostname", "url.domain", "dns.domain"],
    "QueryName": ["dns.question.name", "dns.query", "dns.domain", "dns.name"],
    "Hashes": ["process.hash.sha256", "process.hash.sha1", "process.hash.md5", "process.hashes.sha256", "process.hashes.sha1", "process.hashes.md5", "file.hash.sha256", "file.hash.sha1", "file.hash.md5", "file.sha256", "file.sha1", "file.md5"],
    "TargetObject": ["registry.path", "registry.key_path"],
    "Details": ["registry.data", "registry.value_data"],
    "EventType": ["registry.event_type", "event.action", "event.type"],
    "GrantedAccess": ["process.granted_access", "windows.event_data.GrantedAccess", "winlog.event_data.GrantedAccess"],
    "ScriptBlockText": ["powershell.script_block_text", "search_text"],
    "Url": ["url.full", "download.url"],
    # Linux auditd. Sigma's auditd rules use the raw record keys, lower-case
    # (type, exe, key, a0..a7 ...), so they cannot be reused as-is for another
    # product: each is mapped to the field the audit parser populates and the
    # index declares. Not mapped, because nothing here carries them: unit
    # (systemd), LogonId and Initiated (Windows).
    # Pseudo-field for keyword-only selections (a bare list of strings, searched in the
    # event text). The leading underscore keeps it from ever colliding with a real field.
    "_keywords": ["message", "search_text"],
    # Web servers (Apache, nginx): Sigma's `webserver` rules use W3C field names. cs-uri-stem and
    # cs-uri-query are the request target split at the first "?", as the Linux normalizer stores it;
    # the linux.* fields are declared in the index mapping, so they can be searched as well as read.
    "cs-method": ["http.request.method", "linux.http_method"],
    "sc-status": ["http.response.status_code", "linux.http_status"],
    "cs-uri-stem": ["linux.url_stem"],
    "cs-uri-query": ["linux.url_query"],
    "cs-uri": ["linux.url_path", "url.path"],
    "c-uri": ["linux.url_path", "url.path"],
    "cs-user-agent": ["user_agent.original", "linux.http_user_agent"],
    "c-useragent": ["user_agent.original", "linux.http_user_agent"],
    "cs-referer": ["linux.http_referrer"],
    "cs-referrer": ["linux.http_referrer"],
    "cs-host": ["linux.http_host"],
    "cs-username": ["user.name", "linux.username"],
    "c-ip": ["network.source_ip", "source.ip", "linux.source_ip"],
    "cs-version": ["linux.http_protocol"],
    "sc-bytes": ["linux.bytes_sent"],
    "type": ["linux.audit_type"],
    "exe": ["process.executable", "linux.exe"],
    "key": ["linux.audit_key"],
    "euid": ["linux.euid"],
    "SYSCALL": ["linux.syscall"],
    "name": ["linux.audit_name"],
    "cwd": ["process.working_directory", "linux.cwd"],
    "CurrentDirectory": ["process.working_directory", "linux.cwd"],
    "a0": ["linux.audit_a0"],
    "a1": ["linux.audit_a1"],
    "a2": ["linux.audit_a2"],
    "a3": ["linux.audit_a3"],
    "a4": ["linux.audit_a4"],
    "a5": ["linux.audit_a5"],
    "a6": ["linux.audit_a6"],
    "a7": ["linux.audit_a7"],
    # Added after measuring a real SigmaHQ import against a live index. Every
    # target below was checked to exist AND to be populated with the shape the
    # Sigma field means -- a mapping onto a field that is declared but empty, or
    # that holds a different representation, is a rule that quietly never fires.
    #
    # Deliberately NOT mapped, for that reason:
    #   PipeName        - file.name holds filenames, not named pipes.
    #   TargetImage, CallTrace, SourceImage - no field carries these;
    #                     SourceImage in particular only means anything paired
    #                     with TargetImage, so mapping it alone would match far
    #                     too broadly.
    #
    # OriginalFileName, IntegrityLevel, Description, Product and Company are
    # promoted out of windows.event_data by the ingest normalizer, which is why
    # they can be mapped at all -- see _PROMOTED_EVENT_DATA_FIELDS there.
    # IntegrityLevel deliberately points at integrity_level_name and not
    # process.integrity_level, which other sources fill with a SID.
    "ServiceName": ["service.name", "service.display_name"],
    "ServiceFileName": ["service.image_path"],
    "ImagePath": ["service.image_path", "process.executable"],
    "ObjectName": ["object.name", "registry.path"],
    "ObjectType": ["object.type"],
    "EventLog": ["windows.channel", "event.channel"],
    "OriginalFileName": ["process.original_file_name"],
    "IntegrityLevel": ["process.integrity_level_name"],
    "Description": ["process.description"],
    "Product": ["process.product"],
    "Company": ["process.company"],
}

# Windows event log records, whichever way they reached the case: parsed from EVTX files, or
# recovered from memory by MemProcFS. A record from memory carries the same event id, channel and
# provider as its EVTX copy, so the same rules apply to it.
WINDOWS_EVENT_LOG_ARTIFACT_TYPES = frozenset({"windows_event", "evtx_raw", "memprocfs_eventlog"})
# The ingest files some event log records under a more specific family: process creation (4688,
# Sysmon 1) as "process", script blocks (4104) as "powershell", Sysmon 12/13/14 as
# "registry_event", Defender detections as "detection". They are still event log records, with
# their channel, and Windows rules have to read them. Other records of these families (a process
# from a memory listing, a Defender MPLog line) carry no channel and stay out.
EVENT_LOG_DERIVED_ARTIFACT_TYPES = frozenset({"process", "powershell", "registry_event", "detection"})

# A Windows rule's field that Kairon does not map is read from the event's own EventData values,
# by name (see _event_data_field). These names are not EventData values in Kairon's records, so
# they stay unmapped and the rule is reported as not runnable rather than silently never firing:
# Data is the unnamed payload of classic PowerShell events (kept as Data1, Data2...), Message,
# Level and Keywords are not EventData at all, and GrandParentImage is in no Windows log.
EVENT_DATA_FIELD_PREFIX = "windows.event_data."
EVENT_DATA_NOT_EVENT_DATA_FIELDS = frozenset({"Data", "Message", "Level", "Keywords", "GrandParentImage"})
_EVENT_DATA_FIELD_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

MODIFIER_SUFFIXES = ("|contains", "|endswith", "|startswith", "|re", "|all")
SEARCH_TEXT_FALLBACK_FIELDS = {"ScriptBlockText", "Details", "CommandLine", "ParentCommandLine"}
CONDITION_TOKENS_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*]+", re.IGNORECASE)
UNSUPPORTED_CONDITION_RE = re.compile(r"\bnear\b|\bwithin\b|\bby\b|\b(?:\d+|all)\s+of\b|\bthem\b", re.IGNORECASE)
SIGMA_EVENT_ID_HINTS = {
    "process_creation": [1, 4688],
    "registry_set": [12, 13, 14],
    "file_event": [11, 15, 23, 26],
    "network_connection": [3],
    "image_load": [7],
    "pipe_created": [17, 18],
    "powershell": [400, 403, 4103, 4104, 600, 800],
    # Sysmon's own categories, one event id each (they read the Sysmon log only, see
    # _SYSMON_ONLY_CATEGORIES). Fields read from EventData are shared between Sysmon events --
    # TargetImage is in both 8 (CreateRemoteThread) and 10 (ProcessAccess) -- so without the id a
    # process_access rule would match a remote-thread record.
    "file_change": [2],
    "process_termination": [5],
    "driver_load": [6],
    "create_remote_thread": [8],
    "raw_access_thread": [9],
    "process_access": [10],
    "registry_add": [12],
    "registry_delete": [12],
    "registry_event": [12, 13, 14],
    "registry_rename": [14],
    "create_stream_hash": [15],
    "wmi_event": [19, 20, 21],
    "dns_query": [22],
    "file_delete": [23, 26],
    "clipboard_capture": [24],
    "process_tampering": [25],
    "file_block_executable": [27],
    "file_block_shredding": [28],
    "file_executable_detected": [29],
    "sysmon_status": [4, 16],
    "sysmon_error": [255],
}
SIGMA_CATEGORY_EVENT_TYPE_HINTS = {
    # The Linux entries are the records that are a command being run: a line of shell
    # history, an auditd EXECVE record, a sudo USER_CMD record. Without them every
    # Linux process_creation rule failed the logsource gate on every Linux document
    # and could never fire, whatever its fields said.
    "process_creation": ["process_creation", "process_created", "sysmon_process_created", "security_process_created", "linux_shell_history", "execve", "user_cmd"],
    # A web-server access log line (Apache and nginx). Error log lines are not requests.
    "webserver": ["apache_access", "web_access"],
    "registry_set": ["registry_set", "registry_value_set", "sysmon_registry_set"],
    "file_event": ["file_event", "file_create", "file_created", "sysmon_file_created"],
    "network_connection": ["network_connection", "network_connected", "sysmon_network_connection"],
    "image_load": ["image_load", "image_loaded", "sysmon_image_loaded"],
    "pipe_created": ["pipe_created", "named_pipe_created", "sysmon_pipe_created"],
    "powershell": ["powershell", "script_block", "powershell_script_block"],
}
# Linux logsource services -> the artifact types that can carry that service's records.
# Keyword rules search free text, so without this a `service: sshd` rule would be tested
# against every Linux event. Services not listed are left unrestricted. Generic text
# logs are allowed wherever the service is a plain-text log, since a rotated or renamed
# copy lands there.
LINUX_SERVICE_ARTIFACT_TYPES = {
    "auth": {"linux_auth", "linux_syslog", "linux_journal", "linux_generic_log"},
    "sshd": {"linux_auth", "linux_syslog", "linux_journal", "linux_generic_log"},
    "sudo": {"linux_auth", "linux_syslog", "linux_journal", "linux_generic_log"},
    "syslog": {"linux_syslog", "linux_journal", "linux_generic_log"},
    "cron": {"linux_cron", "linux_syslog", "linux_journal", "linux_generic_log"},
    "auditd": {"linux_audit"},
}
SIGMA_FIELD_CATEGORY_HINTS = {
    "process.command_line": "process_creation",
    "process.executable": "process_creation",
    "process.path": "process_creation",
    "process.name": "process_creation",
    "process.parent.executable": "process_creation",
    "process.parent.path": "process_creation",
    "process.parent.name": "process_creation",
    "process.parent.command_line": "process_creation",
    "process.parent_path": "process_creation",
    "process.parent_name": "process_creation",
    "process.parent_command_line": "process_creation",
    "registry.path": "registry_set",
    "registry.key_path": "registry_set",
    "registry.data": "registry_set",
    "registry.value_data": "registry_set",
    "registry.event_type": "registry_set",
    "file.path": "file_event",
    "target.filename": "file_event",
    "image.loaded.path": "image_load",
    "module.path": "image_load",
    "network.destination_ip": "network_connection",
    "network.destination_port": "network_connection",
    "network.source_ip": "network_connection",
    "network.source_port": "network_connection",
    "destination.ip": "network_connection",
    "destination.port": "network_connection",
    "source.ip": "network_connection",
    "source.port": "network_connection",
    "destination.hostname": "network_connection",
    "destination.domain": "network_connection",
    "dns.question.name": "network_connection",
    "dns.query": "network_connection",
    "dns.domain": "network_connection",
    "dns.name": "network_connection",
    "process.hash.sha256": "process_creation",
    "process.hash.sha1": "process_creation",
    "process.hash.md5": "process_creation",
    "file.hash.sha256": "file_event",
    "file.hash.sha1": "file_event",
    "file.hash.md5": "file_event",
    "url.domain": "network_connection",
    "url.full": "network_connection",
    "powershell.script_block_text": "powershell",
}
# The event log channels each Sigma Windows ``service`` reads, as the Sigma Windows pipeline maps
# them (lower case; a trailing * is a prefix). A rule for a service only runs on records of these
# channels: before, only five services were known, by substring, and the rest -- system, windefend,
# applocker, wmi, dns-server, capi2... -- ran on every channel holding the same event id (AppLocker's
# 8025 matched Windows Hello's, Defender's 1006 any provider's).
SIGMA_SERVICE_CHANNEL_HINTS = {
    "sysmon": ["microsoft-windows-sysmon/operational"],
    "security": ["security"],
    "system": ["system"],
    "application": ["application"],
    "powershell": ["microsoft-windows-powershell/operational", "powershellcore/operational", "windows powershell"],
    "powershell-classic": ["windows powershell"],
    "powershell-operational": ["microsoft-windows-powershell/operational", "powershellcore/operational"],
    "defender": ["microsoft-windows-windows defender/operational"],
    "windefend": ["microsoft-windows-windows defender/operational"],
    "taskscheduler": ["microsoft-windows-taskscheduler/operational"],
    "wmi": ["microsoft-windows-wmi-activity/operational"],
    "applocker": ["microsoft-windows-applocker/*"],
    "dns-server": ["dns server"],
    "dns-server-analytic": ["microsoft-windows-dns-server/analytical"],
    "dns-client": ["microsoft-windows-dns-client/operational", "microsoft-windows-dns client events/operational"],
    "driver-framework": ["microsoft-windows-driverframeworks-usermode/operational"],
    "ntlm": ["microsoft-windows-ntlm/operational"],
    "codeintegrity-operational": ["microsoft-windows-codeintegrity/operational"],
    "firewall-as": ["microsoft-windows-windows firewall with advanced security/firewall"],
    "bits-client": ["microsoft-windows-bits-client/operational"],
    "terminalservices-localsessionmanager": ["microsoft-windows-terminalservices-localsessionmanager/operational"],
    "smbclient-security": ["microsoft-windows-smbclient/security"],
    "smbclient-connectivity": ["microsoft-windows-smbclient/connectivity"],
    "printservice-admin": ["microsoft-windows-printservice/admin"],
    "printservice-operational": ["microsoft-windows-printservice/operational"],
    "shell-core": ["microsoft-windows-shell-core/operational"],
    "openssh": ["openssh/operational"],
    "lsa-server": ["microsoft-windows-lsa/operational"],
    "capi2": ["microsoft-windows-capi2/operational"],
    "appxpackaging-om": ["microsoft-windows-appxpackaging/operational"],
    "appxdeployment-server": ["microsoft-windows-appxdeploymentserver/operational"],
    "appmodel-runtime": ["microsoft-windows-appmodel-runtime/admin"],
    "security-mitigations": ["microsoft-windows-security-mitigations/*"],
    "diagnosis-scripted": ["microsoft-windows-diagnosis-scripted/operational"],
    "dhcp": ["microsoft-windows-dhcp-server/operational"],
    "msexchange-management": ["msexchange management"],
    "certificateservicesclient-lifecycle-system": ["microsoft-windows-certificateservicesclient-lifecycle-system/operational"],
    "kernel-shimengine": ["microsoft-windows-kernel-shimengine/*"],
    "ldap": ["microsoft-windows-ldap-client/debug"],
}
# Sysmon's own categories (and the Security log's process creation): a record with a channel only
# counts when it comes from one of these services, as with service-based rules.
_SYSMON_ONLY_CATEGORIES = (
    "registry_set", "registry_add", "registry_delete", "registry_event", "registry_rename", "file_event", "file_delete",
    "file_change", "file_access", "file_rename", "file_block_executable", "file_block_shredding", "file_executable_detected",
    "network_connection", "image_load", "pipe_created", "process_access", "create_remote_thread", "driver_load",
    "dns_query", "wmi_event", "raw_access_thread", "create_stream_hash", "process_tampering", "clipboard_capture",
    "process_termination", "sysmon_status", "sysmon_error",
)
SIGMA_CATEGORY_SERVICE_HINTS = {
    **{category: ["sysmon"] for category in _SYSMON_ONLY_CATEGORIES},
    "process_creation": ["sysmon", "security"],
    "powershell": ["powershell"],
    # Script block (4104) and module (4103) logging live in the Operational log only.
    "ps_script": ["powershell-operational"],
    "ps_module": ["powershell-operational"],
    "ps_classic_start": ["powershell-classic"],
    "ps_classic_provider_start": ["powershell-classic"],
    "ps_classic_script": ["powershell-classic"],
}


def channel_matches_service(channel: str, service: str) -> bool:
    """Whether an event log channel is one the Sigma ``service`` reads (an unknown service: yes)."""
    patterns = SIGMA_SERVICE_CHANNEL_HINTS.get(service)
    if not patterns:
        return True
    lowered = str(channel or "").strip().lower()
    return any(lowered.startswith(pattern[:-1]) if pattern.endswith("*") else lowered == pattern for pattern in patterns)


ENGINE_COMPATIBILITY_VERSION = "rules_v6"
SUPPORTED_MODIFIERS = {"contains", "endswith", "startswith", "re", "all", "windash"}
UNSUPPORTED_FEATURE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("unsupported_correlation", re.compile(r"\bnear\b|\bwithin\b|\bby\b", re.IGNORECASE)),
]
SIGMA_EXPANSION_PATTERN = re.compile(
    r"(?<![^\s(])(1|all)\s+of\s+(them|[A-Za-z0-9_][A-Za-z0-9_*]*)(?=$|\s|[)])",
    re.IGNORECASE,
)
MAX_EXPANDED_SELECTORS_PER_RULE = 100
MAX_TOTAL_LEAF_CONDITIONS = 200


def parse_sigma_rule(content: str) -> list[dict]:
    docs = [doc for doc in yaml.safe_load_all(content) if doc]
    rules: list[dict] = []
    for doc in docs:
        if isinstance(doc, list):
            rules.extend(item for item in doc if isinstance(item, dict))
        elif isinstance(doc, dict):
            rules.append(doc)
    return rules


def validate_sigma_rule_content(content: str) -> dict:
    rules = parse_sigma_rule(content)
    if not rules:
        raise ValueError("No Sigma rules found in YAML content.")
    normalized = []
    for index, rule in enumerate(rules, start=1):
        title = str(rule.get("title") or rule.get("id") or f"Sigma rule {index}").strip()
        detection = rule.get("detection")
        if not isinstance(detection, dict):
            raise ValueError(f"{title}: detection section must be a mapping.")
        condition = str(detection.get("condition") or "").strip()
        if not condition:
            raise ValueError(f"{title}: detection.condition is required.")
        normalized.append(extract_sigma_metadata(rule))
    return {"valid": True, "rules_count": len(normalized), "rules": normalized}


def extract_sigma_metadata(rule_data: dict) -> dict:
    tags = [str(item) for item in (rule_data.get("tags") or []) if str(item).strip()]
    return {
        "id": str(rule_data.get("id") or "").strip() or None,
        "name": str(rule_data.get("title") or rule_data.get("id") or "Unnamed Sigma rule").strip(),
        "title": str(rule_data.get("title") or rule_data.get("id") or "Unnamed Sigma rule").strip(),
        "description": str(rule_data.get("description") or "").strip() or None,
        "author": str(rule_data.get("author") or "").strip() or None,
        "rule_version": str(rule_data.get("modified") or rule_data.get("date") or "").strip() or None,
        "level": str(rule_data.get("level") or "").strip().lower() or None,
        "status": str(rule_data.get("status") or "valid").strip().lower() or "valid",
        "references": [str(item) for item in (rule_data.get("references") or []) if str(item).strip()],
        "false_positives": [str(item) for item in (rule_data.get("falsepositives") or rule_data.get("false_positives") or []) if str(item).strip()],
        "tags": tags,
        "mitre": [tag for tag in tags if tag.lower().startswith("attack.")],
        "logsource": dict(rule_data.get("logsource") or {}),
        "condition": str((rule_data.get("detection") or {}).get("condition") or "").strip(),
    }


def _iter_selection_blocks(selection: object) -> list[dict]:
    """Every field-bearing block in a selection.

    Sigma allows a selection to be a list of maps, which is how a rule ORs
    several alternatives together. Treating only the dict form as real made
    those fields invisible: a rule whose selective half was written as a list
    was judged on its remaining half alone. "Transferring Files with Credential
    Data via Network Shares" is EventID 5145 AND a RelativeTargetName naming a
    credential store; with the list ignored it became "any network share
    access" and produced a thousand detections on one case, burying the genuine
    hits underneath.
    """
    if isinstance(selection, dict):
        return [selection]
    if isinstance(selection, list):
        return [item for item in selection if isinstance(item, dict)]
    return []


KEYWORD_PSEUDO_FIELD = "_keywords"
MAX_KEYWORDS_PER_SELECTION = 200
MIN_KEYWORD_LITERAL_CHARS = 3
_MIN_KEYWORD_RUN_CHARS = 2
_KEYWORD_CANDIDATE_RUNS = 3


def _is_map_list_selection(selection: object) -> bool:
    """A selection written as a list of maps: it matches when any one of the maps does."""
    return isinstance(selection, list) and bool(selection) and all(isinstance(item, dict) and item for item in selection)


def _is_keyword_selection(selection: object) -> bool:
    """A Sigma keyword selection: a non-empty list of bare strings/numbers (no field names)."""
    return (
        isinstance(selection, list)
        and bool(selection)
        and all(isinstance(item, (str, int, float)) and not isinstance(item, bool) for item in selection)
    )


def _keywords_supported(rule_data: dict) -> bool:
    """Keyword selections run only for ``logsource: product: linux``.

    A keyword rule searches free text, so it is only meaningful against the product it was
    written for. Enabling it everywhere would arm rules for products Kairon has no
    parser for (network devices, JVM logs) against every case. Other products keep the
    earlier behaviour exactly.
    """
    return str((rule_data.get("logsource") or {}).get("product") or "").strip().lower() == "linux"


def _keyword_values(selection: object) -> list[str]:
    return [str(item) for item in selection] if _is_keyword_selection(selection) else []


def _keyword_tokens(value: str) -> list[tuple[str, str]]:
    """Split a keyword into ``("lit", char)`` / ``("*", "")`` / ``("?", "")`` tokens.

    Sigma wildcards are ``*`` and ``?``; a backslash makes the next wildcard literal.
    """
    tokens: list[tuple[str, str]] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value) and value[index + 1] in "*?\\":
            tokens.append(("lit", value[index + 1]))
            index += 2
            continue
        tokens.append((char, "") if char in "*?" else ("lit", char))
        index += 1
    return tokens


@lru_cache(maxsize=2048)
def _keyword_regex(value: str) -> re.Pattern[str]:
    """Case-insensitive substring match with Sigma ``*`` / ``?`` wildcards."""
    parts = []
    for kind, char in _keyword_tokens(value):
        parts.append(".*" if kind == "*" else "." if kind == "?" else re.escape(char))
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def _keyword_literal_segments(value: str) -> list[str]:
    segments: list[str] = []
    current: list[str] = []
    for kind, char in _keyword_tokens(value):
        if kind == "lit":
            current.append(char)
        else:
            if current:
                segments.append("".join(current))
            current = []
    if current:
        segments.append("".join(current))
    return segments


def _keyword_alnum_runs(value: str) -> list[str]:
    runs: list[str] = []
    for segment in _keyword_literal_segments(value):
        runs.extend(run for run in re.findall(r"[^\W_]+", segment) if len(run) >= _MIN_KEYWORD_RUN_CHARS)
    return runs


def keyword_selection_issue(values: list[str]) -> str | None:
    """Why a keyword list cannot be run safely, or None.

    A keyword with almost no literal text ("*", "a") matches nearly every event; a rule
    made of those would appear to fire on everything, which is the failure keyword-only
    detections were refused for in the first place.
    """
    if not values:
        return "empty_keyword"
    if len(values) > MAX_KEYWORDS_PER_SELECTION:
        return "too_many_keywords"
    for value in values:
        literal = sum(len(segment) for segment in _keyword_literal_segments(value))
        if literal < MIN_KEYWORD_LITERAL_CHARS or not _keyword_alnum_runs(value):
            return "keyword_too_broad"
    return None


def _keyword_candidate_clause(value: str) -> dict:
    """OpenSearch clause matching a superset of the events a keyword can match.

    ``search_text`` is an analysed text field, so a substring test cannot be pushed down
    directly. Every literal alphanumeric run of the keyword must appear inside some token
    of any event that contains the keyword, so requiring a wildcard on each of the longest
    runs never excludes a true match; the exact test happens afterwards, in memory.
    """
    runs = sorted(dict.fromkeys(run.lower() for run in _keyword_alnum_runs(value)), key=len, reverse=True)[:_KEYWORD_CANDIDATE_RUNS]
    return {"bool": {"must": [{"wildcard": {"search_text": {"value": f"*{run}*", "case_insensitive": True}}} for run in runs]}}


def extract_sigma_detection_fields(rule_data: dict) -> list[str]:
    detection = dict(rule_data.get("detection") or {})
    keywords_enabled = _keywords_supported(rule_data)
    fields: list[str] = []
    for selection_name, selection in detection.items():
        if selection_name == "condition":
            continue
        if keywords_enabled and _is_keyword_selection(selection):
            fields.append(KEYWORD_PSEUDO_FIELD)
            continue
        for block in _iter_selection_blocks(selection):
            for sigma_field in block.keys():
                base_field, _ = _split_field_and_modifier(str(sigma_field))
                fields.append(base_field)
    return sorted(dict.fromkeys(fields))


def _sigma_detection_block_names(rule_data: dict) -> list[str]:
    detection = dict(rule_data.get("detection") or {})
    keywords_enabled = _keywords_supported(rule_data)
    return [
        str(name)
        for name, selection in detection.items()
        if name != "condition" and ((isinstance(selection, dict) and selection) or _is_map_list_selection(selection) or (keywords_enabled and _is_keyword_selection(selection)))
    ]


def _selector_matches(selector: str, candidates: list[str]) -> list[str]:
    if selector == "them":
        return candidates
    if "*" not in selector:
        return [selector] if selector in candidates else []
    pattern = re.compile("^" + re.escape(selector).replace("\\*", ".*") + "$")
    return [name for name in candidates if pattern.match(name)]


def expand_sigma_condition_terms(
    rule_data: dict,
    *,
    max_expanded_selectors: int = MAX_EXPANDED_SELECTORS_PER_RULE,
    max_total_leaf_conditions: int = MAX_TOTAL_LEAF_CONDITIONS,
) -> dict:
    detection = dict(rule_data.get("detection") or {})
    original_condition = str(detection.get("condition") or "").strip()
    block_names = _sigma_detection_block_names(rule_data)
    non_filter_block_names = [name for name in block_names if not name.lower().startswith("filter")]
    filter_block_names = [name for name in block_names if name.lower().startswith("filter")]
    matched_selectors: dict[str, list[str]] = {}
    warnings: list[str] = []
    supported_features: list[str] = []
    leaf_conditions = 0

    if not original_condition:
        return {
            "supported": False,
            "expanded_condition": "",
            "unsupported_features": ["empty_condition"],
            "matched_selectors": {},
            "warnings": [],
            "reason": "empty_condition",
            "supported_features": [],
        }

    def replace_match(match: re.Match[str]) -> str:
        nonlocal leaf_conditions
        quantifier = str(match.group(1) or "").lower()
        selector = str(match.group(2) or "")
        selector_key = selector.lower()
        names = _selector_matches(
            selector,
            non_filter_block_names if selector_key == "them" else block_names,
        )
        if selector_key == "them" and filter_block_names:
            warnings.append("condition_them_excluded_filter_blocks")
        if not names:
            raise ValueError("unsupported_condition_empty_selector")
        if len(names) > max_expanded_selectors:
            raise ValueError("expanded_condition_too_large")
        leaf_conditions += len(names)
        if leaf_conditions > max_total_leaf_conditions:
            raise ValueError("expanded_condition_too_large")
        matched_selectors[selector] = names
        if selector_key == "them":
            supported_features.append(f"condition_{quantifier}_of_them")
        else:
            supported_features.append(f"condition_{quantifier}_of")
        operator = " or " if quantifier == "1" else " and "
        expanded = operator.join(names)
        return f"({expanded})" if len(names) > 1 else expanded

    expanded_condition = original_condition
    try:
        for _ in range(8):
            updated = SIGMA_EXPANSION_PATTERN.sub(replace_match, expanded_condition)
            if updated == expanded_condition:
                break
            expanded_condition = updated
    except ValueError as exc:
        reason = str(exc) or "unsupported_condition"
        return {
            "supported": False,
            "expanded_condition": expanded_condition,
            "unsupported_features": [reason],
            "matched_selectors": matched_selectors,
            "warnings": sorted(dict.fromkeys(warnings)),
            "reason": reason,
            "supported_features": sorted(dict.fromkeys(supported_features)),
        }
    unresolved = SIGMA_EXPANSION_PATTERN.search(expanded_condition)
    if unresolved:
        return {
            "supported": False,
            "expanded_condition": expanded_condition,
            "unsupported_features": ["unsupported_condition"],
            "matched_selectors": matched_selectors,
            "warnings": sorted(dict.fromkeys(warnings)),
            "reason": "unsupported_condition",
            "supported_features": sorted(dict.fromkeys(supported_features)),
        }
    return {
        "supported": True,
        "expanded_condition": expanded_condition,
        "unsupported_features": [],
        "matched_selectors": matched_selectors,
        "warnings": sorted(dict.fromkeys(warnings)),
        "reason": "expanded" if matched_selectors else "simple_condition",
        "supported_features": sorted(dict.fromkeys(supported_features)),
    }


def _detect_unsupported_modifiers(rule_data: dict) -> list[str]:
    detection = dict(rule_data.get("detection") or {})
    unsupported: list[str] = []
    for selection_name, selection in detection.items():
        if selection_name == "condition":
            continue
        for block in _iter_selection_blocks(selection):
            for sigma_field in block.keys():
                # Read every pipe segment, not just a recognised trailing one.
                # _split_field_and_modifier only strips suffixes it already
                # supports, so an unknown modifier such as |base64offset was
                # invisible here -- the rule compiled as though the modifier
                # were absent and matched on the raw value instead.
                for modifier in str(sigma_field).split("|")[1:]:
                    modifier = modifier.strip()
                    if modifier and modifier not in SUPPORTED_MODIFIERS:
                        unsupported.append(modifier)
    return sorted(dict.fromkeys(unsupported))


# Fields the index does not expose as their own searchable field. windows.event_data
# is mapped with "enabled": false to avoid a field explosion across the hundreds of
# keys Windows puts there, so a query against one of these can never match however
# correct the mapping looks.
_NON_QUERYABLE_FIELD_PREFIXES = ("windows.event_data.", "winlog.event_data.")


def _detect_unmapped_fields(rule_data: dict) -> list[str]:
    """Sigma fields this engine has no way to evaluate.

    An unmapped field used to fall through to the raw Sigma name and be queried
    as if it were a document key. Kairon's schema has no such key, so the rule
    matched nothing, reported no problem, and sat in the list looking armed --
    a detection rule that silently never fires is worse than one that refuses
    to load, because nobody goes looking for it.
    """
    unmapped: list[str] = []
    windows_rule = _rule_reads_windows_events(rule_data)
    for extracted in extract_sigma_detection_fields(rule_data):
        # A field can carry a chain of modifiers ("CommandLine|contains|all").
        # _split_field_and_modifier removes one suffix, which is right for
        # deciding whether the modifier is supported but leaves a name like
        # "CommandLine|contains" that no map will ever contain. Judging
        # mappability on that stump reported hundreds of ordinary rules as
        # unusable -- a far worse failure than the silence this check replaced.
        # The field's identity is everything before the first pipe.
        base_field = extracted.split("|", 1)[0].strip()
        if not base_field:
            continue
        if base_field in SEARCH_TEXT_FALLBACK_FIELDS:
            continue
        mapped = SIGMA_FIELD_MAP.get(base_field)
        if windows_rule and (not mapped or all(target.startswith(_NON_QUERYABLE_FIELD_PREFIXES) for target in mapped)):
            # Not queryable, but read from the event's EventData by the in-memory test.
            if _event_data_field(base_field):
                continue
        if not mapped:
            unmapped.append(base_field)
            continue
        if all(target.startswith(_NON_QUERYABLE_FIELD_PREFIXES) for target in mapped):
            unmapped.append(base_field)
    return sorted(dict.fromkeys(unmapped))


def analyze_sigma_engine_compatibility(rule_data: dict) -> dict:
    metadata = extract_sigma_metadata(rule_data)
    condition = metadata.get("condition") or ""
    required_fields = extract_sigma_detection_fields(rule_data)
    unsupported_features: list[str] = []
    supported_features: list[str] = []
    primary_status = "executable_by_current_engine"
    reason = "compiled"

    # A detection made only of bare keywords names no field at all, so it
    # compiles to a query with no clauses -- which matches every document in the
    # index. Four such rules each hit their 1000-detection cap on a case that
    # had nothing to do with Apache, Nginx or Exchange. Free-text matching is a
    # real Sigma feature and worth supporting one day; until then, refusing is
    # the only honest option, because the alternative is a rule that appears to
    # fire on everything.
    if not required_fields and (rule_data.get("detection") or {}):
        unsupported_features.append("keyword_only_detection")
        primary_status = "keyword_only_detection"
        reason = "detection names no field this engine can query"

    unmapped_fields = _detect_unmapped_fields(rule_data)
    if unmapped_fields:
        unsupported_features.extend([f"unmapped_field:{field}" for field in unmapped_fields])
        primary_status = "unmapped_field"
        reason = ",".join(unmapped_fields)

    for selection_name, selection in dict(rule_data.get("detection") or {}).items():
        if selection_name == "condition" or not _keywords_supported(rule_data) or not _is_keyword_selection(selection):
            continue
        keyword_issue = keyword_selection_issue(_keyword_values(selection))
        if keyword_issue:
            unsupported_features.append(keyword_issue)
            if primary_status == "executable_by_current_engine":
                primary_status = keyword_issue
                reason = keyword_issue

    # Outside Linux a keyword selection is not evaluated. Compiling the rest of the rule
    # anyway made the keyword part vanish -- the condition then read as if it were always
    # true -- so "selection and keywords" ran as just "selection" and
    # "keywords and not filter" as "not filter", firing far more broadly than the rule
    # was written to. Refuse instead of running a weaker rule than the author wrote.
    if not _keywords_supported(rule_data):
        ignored_keyword_selections = sorted(
            str(name)
            for name, selection in dict(rule_data.get("detection") or {}).items()
            if name != "condition" and _is_keyword_selection(selection)
        )
        if ignored_keyword_selections:
            unsupported_features.append("keyword_selection_unsupported")
            if primary_status == "executable_by_current_engine":
                primary_status = "keyword_selection_unsupported"
                reason = f"free-text keyword selection ({', '.join(ignored_keyword_selections)}) is only evaluated for logsource product linux"

    unsupported_modifiers = _detect_unsupported_modifiers(rule_data)
    if unsupported_modifiers:
        unsupported_features.extend([f"unsupported_modifier:{modifier}" for modifier in unsupported_modifiers])
        primary_status = "unsupported_modifier"
        reason = ",".join(unsupported_modifiers)

    for feature_name, pattern in UNSUPPORTED_FEATURE_PATTERNS:
        if pattern.search(condition):
            unsupported_features.append(feature_name)
            if primary_status == "executable_by_current_engine":
                primary_status = feature_name
                reason = feature_name

    expansion = expand_sigma_condition_terms(rule_data)
    if not expansion.get("supported"):
        reason = str(expansion.get("reason") or "unsupported_condition")
        primary_status = reason
        unsupported_features.extend(list(expansion.get("unsupported_features") or [reason]))
    supported, compile_reason = sigma_condition_supported(str(expansion.get("expanded_condition") or condition))
    if not supported:
        if compile_reason == "unsupported_condition" and primary_status == "executable_by_current_engine":
            primary_status = "unsupported_condition"
            reason = compile_reason
            unsupported_features.append("unsupported_condition")
        elif primary_status == "executable_by_current_engine":
            primary_status = "compile_error"
            reason = compile_reason or "compile_error"
            unsupported_features.append(reason)

    if not unsupported_features:
        supported_features.extend(["basic_condition", "mapped_fields", "compiled_internal_query"])
        supported_features.extend(list(expansion.get("supported_features") or []))
        if condition:
            supported_features.append("condition_rpn")
        modifiers = []
        detection = dict(rule_data.get("detection") or {})
        for selection_name, selection in detection.items():
            if selection_name == "condition" or not isinstance(selection, dict):
                continue
            for sigma_field in selection.keys():
                _, modifier = _split_field_and_modifier(str(sigma_field))
                if modifier:
                    modifiers.append(modifier)
        supported_features.extend([f"modifier:{modifier}" for modifier in sorted(dict.fromkeys(modifiers))])

    not_executable = primary_status != "executable_by_current_engine"
    return {
        "valid_yaml": True,
        "compile_source": "internal",
        "compile_version": ENGINE_COMPATIBILITY_VERSION,
        "executable_by_current_engine": not not_executable,
        "not_executable_by_current_engine": not_executable,
        "engine_status": primary_status,
        "engine_reason": reason,
        "supported_features": sorted(dict.fromkeys(supported_features)),
        "unsupported_features": sorted(dict.fromkeys(unsupported_features)),
        "required_fields": required_fields,
        "unmapped_fields": unmapped_fields,
        "logsource": metadata.get("logsource") or {},
        "condition": condition,
        "expanded_condition": str(expansion.get("expanded_condition") or condition),
        "matched_selectors": dict(expansion.get("matched_selectors") or {}),
        "expansion_warnings": list(expansion.get("warnings") or []),
    }


def pysigma_capabilities() -> dict:
    sigma_spec = importlib.util.find_spec("sigma")
    return {
        "available": sigma_spec is not None,
        "compile_source": "pysigma" if sigma_spec is not None else "internal_only",
        "reason": None if sigma_spec is not None else "pySigma is not installed in this deployment.",
    }


def compile_sigma_rule(rule_data: dict) -> dict:
    metadata = extract_sigma_metadata(rule_data)
    condition = metadata.get("condition") or ""
    fields = extract_sigma_detection_fields(rule_data)
    compatibility = analyze_sigma_engine_compatibility(rule_data)
    expanded_condition = str(compatibility.get("expanded_condition") or condition)
    supported, reason = sigma_condition_supported(expanded_condition)
    if compatibility.get("not_executable_by_current_engine"):
        supported = False
        reason = str(compatibility.get("engine_status") or compatibility.get("engine_reason") or "compile_error")
    condition_rpn = _to_rpn(_tokenize_condition(expanded_condition)) if supported else []
    windows_rule = _rule_reads_windows_events(rule_data)
    compiled = {
        "compile_status": "compiled" if supported else f"skipped_{reason or 'compile_error'}",
        "compile_error": None if supported else reason,
        "compile_warnings": list(compatibility.get("expansion_warnings") or []),
        "supported_engine_version": ENGINE_COMPATIBILITY_VERSION,
        "compile_source": "internal",
        "compile_version": ENGINE_COMPATIBILITY_VERSION,
        "engine_compatibility": compatibility,
        "sigma_logsource": metadata.get("logsource") or {},
        "sigma_required_fields": fields,
        "sigma_field_mappings": {field: _mapped_sigma_fields(field, windows_rule=windows_rule)[0] for field in fields},
        "supported_features": list(compatibility.get("supported_features") or []),
        "unsupported_features": list(compatibility.get("unsupported_features") or []),
        "condition": condition,
        "expanded_condition": expanded_condition,
        "expanded_condition_summary": {
            "original": condition,
            "expanded": expanded_condition,
            "matched_selectors": dict(compatibility.get("matched_selectors") or {}),
        },
        "compile_features": list(compatibility.get("supported_features") or []),
        "condition_rpn": condition_rpn,
        "compiled_query": {
            "selections": {},
            "condition": expanded_condition,
            "condition_rpn": condition_rpn,
            "expanded_condition": expanded_condition,
        },
    }
    if not supported:
        return compiled
    detection = dict(rule_data.get("detection") or {})
    selections: dict[str, list[dict[str, object]]] = {}
    for selection_name, selection in detection.items():
        if selection_name == "condition":
            continue
        if _keywords_supported(rule_data) and _is_keyword_selection(selection):
            mapped_fields, _ = _mapped_sigma_fields(KEYWORD_PSEUDO_FIELD)
            selections[str(selection_name)] = [
                {
                    "sigma_field": KEYWORD_PSEUDO_FIELD,
                    "base_field": KEYWORD_PSEUDO_FIELD,
                    "mapped_fields": mapped_fields,
                    "modifier": "keyword",
                    "expected": _keyword_values(selection),
                    "used_fallback": False,
                }
            ]
            continue
        if isinstance(selection, dict):
            blocks = [selection]
        elif _is_map_list_selection(selection):
            blocks = list(selection)
        else:
            continue
        compiled_selection: list[dict[str, object]] = []
        for alternative, block in enumerate(blocks):
            for sigma_field, expected in block.items():
                mapped_fields, used_fallback = _mapped_sigma_fields(str(sigma_field), windows_rule=windows_rule)
                base_field, modifier, transforms = parse_field_modifiers(str(sigma_field))
                expected_values = _flatten_values(expected)
                if transforms:
                    expected_values = apply_value_transforms([str(item) for item in expected_values], transforms)
                clause = {
                    "sigma_field": str(sigma_field),
                    "base_field": base_field,
                    "mapped_fields": mapped_fields,
                    "modifier": modifier,
                    "expected": expected_values,
                    "used_fallback": used_fallback,
                }
                if len(blocks) > 1:
                    # Clauses of one map are ANDed; the maps of a list are alternatives.
                    clause["alternative"] = alternative
                compiled_selection.append(clause)
        selections[str(selection_name)] = compiled_selection
    compiled["compiled_query"]["selections"] = selections
    return compiled


def sigma_condition_supported(condition: str) -> tuple[bool, str | None]:
    normalized = str(condition or "").strip()
    if not normalized:
        return False, "empty_condition"
    if UNSUPPORTED_CONDITION_RE.search(normalized):
        return False, "unsupported_condition"
    try:
        _to_rpn(_tokenize_condition(normalized))
    except ValueError:
        return False, "unsupported_condition"
    return True, None


# artifact.type fragment -> the Sigma logsource product it satisfies.
_ARTIFACT_PRODUCT_MARKERS = {
    "apache": "apache",
    "nginx": "nginx",
    "exim": "exim",
    "sshd": "sshd",
}


_LINUX_PROFILE_FIELDS = (
    "command", "process", "username", "exe", "cwd", "euid", "syscall",
    "url_stem", "url_query", "url_path", "http_method", "http_status", "http_user_agent", "http_referrer",
    "http_host", "http_protocol", "bytes_sent", "source_ip",
    "audit_type", "audit_key", "audit_name",
    *(f"audit_a{index}" for index in range(8)),
)


def build_sigma_case_profile(events: list[dict], *, total_events: int | None = None) -> dict:
    artifact_types: Counter[str] = Counter()
    parsers: Counter[str] = Counter()
    channels: Counter[str] = Counter()
    event_ids: Counter[str] = Counter()
    available_fields: Counter[str] = Counter()
    products: set[str] = set()

    def _mark_field(name: str, present: bool) -> None:
        if present:
            available_fields[name] += 1

    for event in events:
        artifact = dict(event.get("artifact") or {})
        windows = dict(event.get("windows") or {})
        linux = dict(event.get("linux") or {})
        process = dict(event.get("process") or {})
        registry = dict(event.get("registry") or {})
        file_obj = dict(event.get("file") or {})
        network = dict(event.get("network") or {})
        module = dict(event.get("module") or {})
        image = dict(event.get("image") or {})
        powershell = dict(event.get("powershell") or {})
        host = dict(event.get("host") or {})
        user = dict(event.get("user") or {})
        source = dict(event.get("source") or {})
        destination = dict(event.get("destination") or {})
        dns = dict(event.get("dns") or {})

        artifact_type = str(artifact.get("type") or "").strip()
        if artifact_type:
            artifact_types[artifact_type] += 1
        parser_name = str(artifact.get("parser") or "").strip()
        if parser_name:
            parsers[parser_name] += 1
        channel = str(windows.get("channel") or "").strip()
        if channel:
            channels[channel] += 1
            lowered = channel.lower()
            if "sysmon" in lowered:
                products.update({"windows", "sysmon"})
            if lowered == "security":
                products.update({"windows", "security"})
            if "powershell" in lowered:
                products.update({"windows", "powershell"})
            if "defender" in lowered:
                products.update({"windows", "defender"})
            if "taskscheduler" in lowered or "task scheduler" in lowered:
                products.update({"windows", "taskscheduler"})
        event_id = windows.get("event_id")
        if event_id is not None and str(event_id).strip():
            event_ids[str(event_id)] += 1
        # `windows` is a block every document carries, populated or not, so
        # testing it for truthiness marked every case -- including Linux-only
        # ones -- as a Windows case. Require something actually in it.
        if any(value not in (None, "", [], {}) for value in windows.values()) or parser_name == "evtx_raw" or artifact_type == "windows_event":
            products.add("windows")
        # Nothing ever added "linux", so a Sigma rule with logsource
        # product: linux was skipped as unsupported_platform on every case there
        # has ever been, including a Linux one: 195 rules refused to run against
        # 89788 Linux events, and the run reported success.
        if any(value not in (None, "", [], {}) for value in linux.values()) or str(artifact_type).startswith("linux_"):
            products.add("linux")
        if str(host.get("os") or "").strip().lower() == "linux":
            products.add("linux")
        if str(artifact_type).startswith("macos_") or str(host.get("os") or "").strip().lower() in {"macos", "darwin"}:
            products.add("macos")
        # Application products a case can genuinely hold. Without these an
        # apache rule would be skipped on a case that really does carry apache
        # logs, which is the opposite error.
        for marker, product_name in _ARTIFACT_PRODUCT_MARKERS.items():
            if marker in str(artifact_type):
                products.add(product_name)

        _mark_field("windows.event_id", windows.get("event_id") is not None)
        _mark_field("windows.channel", bool(windows.get("channel")))
        _mark_field("windows.provider", bool(windows.get("provider")))
        _mark_field("host.name", bool(host.get("name")))
        _mark_field("user.name", bool(user.get("name")))
        _mark_field("process.path", bool(process.get("path") or process.get("executable")))
        _mark_field("process.executable", bool(process.get("executable") or process.get("path")))
        _mark_field("process.name", bool(process.get("name")))
        _mark_field("process.command_line", bool(process.get("command_line")))
        _mark_field("process.parent_path", bool(process.get("parent_path") or process.get("parent", {}).get("executable")))
        _mark_field("process.parent_name", bool(process.get("parent_name") or process.get("parent", {}).get("name")))
        _mark_field("process.parent_command_line", bool(process.get("parent_command_line")))
        _mark_field("process.parent.executable", bool(process.get("parent", {}).get("executable") or process.get("parent_path")))
        _mark_field("process.parent.path", bool(process.get("parent", {}).get("path") or process.get("parent_path")))
        _mark_field("process.parent.name", bool(process.get("parent", {}).get("name") or process.get("parent_name")))
        _mark_field("process.parent.command_line", bool(process.get("parent", {}).get("command_line") or process.get("parent_command_line")))
        for hash_name in ("md5", "sha1", "sha256"):
            _mark_field(f"process.hash.{hash_name}", bool((process.get("hash") or {}).get(hash_name) or (process.get("hashes") or {}).get(hash_name)))
            _mark_field(f"process.hashes.{hash_name}", bool((process.get("hashes") or {}).get(hash_name)))
            _mark_field(f"file.hash.{hash_name}", bool((file_obj.get("hash") or {}).get(hash_name) or file_obj.get(hash_name)))
        _mark_field("file.path", bool(file_obj.get("path")))
        _mark_field("target.filename", bool((event.get("target") or {}).get("filename")))
        _mark_field("module.path", bool(module.get("path")))
        _mark_field("image.loaded.path", bool((image.get("loaded") or {}).get("path")))
        _mark_field("network.destination_ip", bool(network.get("destination_ip")))
        _mark_field("network.destination_port", bool(network.get("destination_port")))
        _mark_field("network.source_ip", bool(network.get("source_ip")))
        _mark_field("network.source_port", bool(network.get("source_port")))
        _mark_field("destination.ip", bool(network.get("destination_ip") or destination.get("ip")))
        _mark_field("destination.port", bool(network.get("destination_port") or destination.get("port")))
        _mark_field("destination.hostname", bool(destination.get("hostname")))
        _mark_field("destination.domain", bool(destination.get("domain")))
        _mark_field("source.ip", bool(network.get("source_ip") or source.get("ip")))
        _mark_field("source.port", bool(network.get("source_port") or source.get("port")))
        _mark_field("dns.question.name", bool((dns.get("question") or {}).get("name")))
        _mark_field("dns.query", bool(dns.get("query")))
        _mark_field("dns.domain", bool(dns.get("domain")))
        _mark_field("dns.name", bool(dns.get("name")))
        _mark_field("url.domain", bool(event.get("url", {}).get("domain")))
        _mark_field("url.full", bool(event.get("url", {}).get("full")))
        _mark_field("registry.path", bool(registry.get("path") or registry.get("key_path")))
        _mark_field("registry.key_path", bool(registry.get("key_path") or registry.get("path")))
        _mark_field("registry.data", bool(registry.get("data") or registry.get("value_data")))
        _mark_field("registry.value_data", bool(registry.get("value_data") or registry.get("data") or registry.get("value")))
        _mark_field("registry.event_type", bool(registry.get("event_type")))
        _mark_field("powershell.script_block_text", bool(powershell.get("script_block_text")))
        _mark_field("search_text", bool(event.get("search_text")))
        _mark_field("process.working_directory", bool(process.get("working_directory") or process.get("current_directory")))
        _http = dict(event.get("http") or {})
        _mark_field("http.request.method", bool((_http.get("request") or {}).get("method")))
        _mark_field("http.response.status_code", (_http.get("response") or {}).get("status_code") is not None)
        _mark_field("user_agent.original", bool((event.get("user_agent") or {}).get("original")))
        _mark_field("url.path", bool((event.get("url") or {}).get("path")))
        _mark_field("source.ip", bool(network.get("source_ip") or source.get("ip")))
        # Without these a Linux-only case never reported linux.command / linux.username
        # as available, so the preflight skipped even a plain CommandLine rule as
        # "missing fields" before it was ever evaluated.
        for linux_field in _LINUX_PROFILE_FIELDS:
            _mark_field(f"linux.{linux_field}", bool(linux.get(linux_field)))

    aliases = {
        sigma_field: mapped_fields
        for sigma_field, mapped_fields in SIGMA_FIELD_MAP.items()
        if any(field in available_fields for field in mapped_fields)
    }
    return {
        "total_events": int(total_events if total_events is not None else len(events)),
        "artifact_types_present": dict(artifact_types),
        "parsers_present": dict(parsers),
        "channels_present": dict(channels),
        "event_ids_present": dict(event_ids),
        "available_fields": sorted(available_fields.keys()),
        "field_coverage": dict(available_fields),
        "source_products": sorted(products),
        "field_aliases": aliases,
    }


def build_sigma_rule_prefilter(rule_data: dict, case_profile: dict) -> dict:
    metadata = extract_sigma_metadata(rule_data)
    logsource = metadata.get("logsource") or {}
    product = str(logsource.get("product") or "").strip().lower()
    service = str(logsource.get("service") or "").strip().lower()
    category = str(logsource.get("category") or "").strip().lower()
    channels_present = list((case_profile.get("channels_present") or {}).keys())
    artifact_types_present = set((case_profile.get("artifact_types_present") or {}).keys())
    event_ids_present = {int(str(key)) for key in (case_profile.get("event_ids_present") or {}).keys() if str(key).isdigit()}

    candidate_event_ids: set[int] = set()
    candidate_channels: set[str] = set()
    artifact_types: set[str] = set()
    field_exists: set[str] = set()

    if product == "windows":
        artifact_types.update((WINDOWS_EVENT_LOG_ARTIFACT_TYPES | EVENT_LOG_DERIVED_ARTIFACT_TYPES) & artifact_types_present or {"windows_event"})
    if service and service in SIGMA_SERVICE_CHANNEL_HINTS:
        candidate_channels.update(channel for channel in channels_present if channel_matches_service(channel, service))
    if category:
        candidate_event_ids.update(SIGMA_EVENT_ID_HINTS.get(category, []))
        for mapped_field, hinted_category in SIGMA_FIELD_CATEGORY_HINTS.items():
            if hinted_category == category:
                field_exists.add(mapped_field)
        if not candidate_channels:
            for hinted_service in SIGMA_CATEGORY_SERVICE_HINTS.get(category, []):
                candidate_channels.update(channel for channel in channels_present if channel_matches_service(channel, hinted_service))
    field_exists_is_superset = True
    for field in extract_sigma_detection_fields(rule_data):
        mapped_fields, _ = _mapped_sigma_fields(field, windows_rule=product == "windows")
        queryable = [mapped_field for mapped_field in mapped_fields if not mapped_field.startswith(_NON_QUERYABLE_FIELD_PREFIXES)]
        if not queryable:
            # An event matched through a field read from EventData may carry none of the rule's
            # indexed fields: asking for one of them to exist would drop it.
            field_exists_is_superset = False
        for mapped_field in mapped_fields:
            if mapped_field.startswith(_NON_QUERYABLE_FIELD_PREFIXES):
                continue
            field_exists.add(mapped_field)
            hinted_category = SIGMA_FIELD_CATEGORY_HINTS.get(mapped_field)
            # The event ids a field suggests only stand in for a log source the rule does not
            # name. With a category or service they would narrow it wrongly: a dns_query rule
            # reading Image would be limited to process creation (1, 4688) and miss every
            # Sysmon 22 record.
            if hinted_category and not category and not service:
                candidate_event_ids.update(SIGMA_EVENT_ID_HINTS.get(hinted_category, []))
    if event_ids_present and candidate_event_ids:
        candidate_event_ids.intersection_update(event_ids_present)
    if not field_exists_is_superset:
        field_exists.clear()

    return {
        "product": product or None,
        "service": service or None,
        "category": category or None,
        "artifact_types": sorted(artifact_types),
        "event_ids": sorted(candidate_event_ids),
        "channels": sorted(candidate_channels),
        "field_exists": sorted(field_exists),
    }


def build_sigma_rule_prefilter_from_compiled(compiled_rule: dict, case_profile: dict) -> dict:
    metadata = {
        "logsource": dict(compiled_rule.get("sigma_logsource") or {}),
        "condition": str(compiled_rule.get("condition") or ""),
    }
    pseudo_rule = {
        "logsource": metadata["logsource"],
        "detection": {"condition": metadata["condition"]},
    }
    selections = {}
    for selection_name, clauses in dict((compiled_rule.get("compiled_query") or {}).get("selections") or {}).items():
        selection: dict[str, object] = {}
        for clause in clauses or []:
            selection[str(clause.get("sigma_field") or clause.get("base_field") or "field")] = clause.get("expected")
        selections[str(selection_name)] = selection
    pseudo_rule["detection"].update(selections)
    return build_sigma_rule_prefilter(pseudo_rule, case_profile)


def _sigma_target_available(mapped_field: str, available_fields: set[str]) -> bool:
    """Whether the case can hold a value for ``mapped_field``.

    EventData values are not indexed one by one, so the index cannot say which exist; a case with
    Windows event records has the block, and the in-memory test finds out per event.
    """
    if mapped_field in available_fields:
        return True
    if mapped_field.startswith(EVENT_DATA_FIELD_PREFIX):
        return "windows.event_data" in available_fields or "windows.event_id" in available_fields
    return False


def preflight_sigma_rule(rule_data: dict, case_profile: dict, *, enabled: bool = True) -> dict:
    metadata = extract_sigma_metadata(rule_data)
    if not enabled:
        return {"status": "skipped_disabled", "reason": "disabled", "logsource": metadata.get("logsource") or {}, "fields": extract_sigma_detection_fields(rule_data), "prefilter": {}}

    expansion = expand_sigma_condition_terms(rule_data)
    condition_supported, condition_reason = sigma_condition_supported(str(expansion.get("expanded_condition") or metadata.get("condition") or ""))
    if not condition_supported:
        return {
            "status": "skipped_unsupported_condition",
            "reason": str(expansion.get("reason") or condition_reason),
            "logsource": metadata.get("logsource") or {},
            "fields": extract_sigma_detection_fields(rule_data),
            "prefilter": {},
        }

    logsource = metadata.get("logsource") or {}
    product = str(logsource.get("product") or "").strip().lower()
    service = str(logsource.get("service") or "").strip().lower()
    category = str(logsource.get("category") or "").strip().lower()
    available_fields = set(case_profile.get("available_fields") or [])
    products = set(case_profile.get("source_products") or [])
    channels_present = [str(item).lower() for item in (case_profile.get("channels_present") or {}).keys()]
    fields = extract_sigma_detection_fields(rule_data)

    if product and product in {"windows", "linux", "macos", "cloud"} and product not in products:
        return {
            "status": "skipped_unsupported_platform",
            "reason": product,
            "logsource": logsource,
            "fields": fields,
            "prefilter": {},
        }

    if service:
        if service in SIGMA_SERVICE_CHANNEL_HINTS and not any(channel_matches_service(channel, service) for channel in channels_present):
            return {
                "status": "skipped_unsupported_logsource",
                "reason": service,
                "logsource": logsource,
                "fields": fields,
                "prefilter": {},
            }

    missing_fields: list[str] = []
    partial_support = False
    for field in fields:
        mapped_fields, used_fallback = _mapped_sigma_fields(field, windows_rule=product == "windows")
        if not any(_sigma_target_available(mapped_field, available_fields) for mapped_field in mapped_fields):
            missing_fields.append(field)
        elif used_fallback:
            partial_support = True
    if missing_fields:
        return {
            "status": "skipped_missing_fields",
            "reason": "missing_fields",
            "missing_fields": missing_fields,
            "logsource": logsource,
            "fields": fields,
            "prefilter": {},
        }

    prefilter = build_sigma_rule_prefilter(rule_data, case_profile)
    status = "runnable_partial" if partial_support else "runnable"
    return {
        "status": status,
        "reason": "partial_support" if partial_support else "compatible",
        "missing_fields": [],
        "logsource": logsource,
        "fields": fields,
        "prefilter": prefilter,
    }


def preflight_compiled_sigma_rule(compiled_rule: dict, case_profile: dict, *, enabled: bool = True) -> dict:
    logsource = dict(compiled_rule.get("sigma_logsource") or {})
    fields = [str(item) for item in (compiled_rule.get("sigma_required_fields") or [])]
    compile_status = str(compiled_rule.get("compile_status") or "compiled")
    if not enabled:
        return {"status": "skipped_disabled", "reason": "disabled", "logsource": logsource, "fields": fields, "prefilter": {}}
    if compile_status != "compiled":
        return {
            "status": compile_status if compile_status.startswith("skipped_") else "skipped_compile_error",
            "reason": str(compiled_rule.get("compile_error") or compile_status),
            "logsource": logsource,
            "fields": fields,
            "prefilter": {},
        }
    product = str(logsource.get("product") or "").strip().lower()
    service = str(logsource.get("service") or "").strip().lower()
    available_fields = set(case_profile.get("available_fields") or [])
    products = set(case_profile.get("source_products") or [])
    channels_present = [str(item).lower() for item in (case_profile.get("channels_present") or {}).keys()]
    # Gate on any named product, not a hardcoded four. Rules for products this
    # case does not hold -- cisco, apache, azure, exchange -- used to slip past
    # a whitelist that only knew windows/linux/macos/cloud, then matched
    # everything through generic fallbacks: twelve such rules each hit their
    # 1000-detection cap on a Windows workstation case, 12000 findings about
    # Cisco switches and Azure subscriptions that case never contained.
    if product and product not in products:
        return {"status": "skipped_unsupported_platform", "reason": product, "logsource": logsource, "fields": fields, "prefilter": {}}
    if service:
        if service in SIGMA_SERVICE_CHANNEL_HINTS and not any(channel_matches_service(channel, service) for channel in channels_present):
            return {"status": "skipped_unsupported_logsource", "reason": service, "logsource": logsource, "fields": fields, "prefilter": {}}
    missing_fields: list[str] = []
    partial_support = False
    field_mappings = dict(compiled_rule.get("sigma_field_mappings") or {})
    selections = dict((compiled_rule.get("compiled_query") or {}).get("selections") or {})
    for field in fields:
        mapped_fields = [str(item) for item in (field_mappings.get(field) or [])]
        clause_list = []
        for items in selections.values():
            clause_list.extend(items or [])
        used_fallback = any(str(clause.get("base_field") or "") == field and bool(clause.get("used_fallback")) for clause in clause_list)
        if not any(_sigma_target_available(mapped_field, available_fields) for mapped_field in mapped_fields):
            missing_fields.append(field)
        elif used_fallback:
            partial_support = True
    if missing_fields:
        return {
            "status": "skipped_missing_fields",
            "reason": "missing_fields",
            "missing_fields": missing_fields,
            "logsource": logsource,
            "fields": fields,
            "prefilter": {},
        }
    prefilter = build_sigma_rule_prefilter_from_compiled(compiled_rule, case_profile)
    status = "runnable_partial" if partial_support else "runnable"
    return {
        "status": status,
        "reason": "partial_support" if partial_support else "compatible",
        "missing_fields": [],
        "logsource": logsource,
        "fields": fields,
        "prefilter": prefilter,
    }


def _split_field_and_modifier(field: str) -> tuple[str, str | None]:
    for suffix in MODIFIER_SUFFIXES:
        if field.endswith(suffix):
            return field[: -len(suffix)], suffix[1:]
    return field, None


def _event_data_field(base_field: str) -> str | None:
    """Where a Windows rule's field is read when Kairon has no field of its own for it.

    Sigma's Windows rules name fields after the event's EventData values (LogonType, PipeName,
    TargetImage, ShareName...), and every EVTX parser here keeps those values under
    windows.event_data with the same names. That block is not indexed (it is mapped with
    "enabled": false), so it cannot be queried, but it is in every record read back, and the
    in-memory test reads it there.
    """
    if base_field in EVENT_DATA_NOT_EVENT_DATA_FIELDS or not _EVENT_DATA_FIELD_NAME_RE.match(base_field):
        return None
    return f"{EVENT_DATA_FIELD_PREFIX}{base_field}"


def _rule_reads_windows_events(rule_data: Mapping | None) -> bool:
    logsource = (rule_data or {}).get("logsource") if isinstance(rule_data, Mapping) else None
    return str((logsource or {}).get("product") or "").strip().lower() == "windows"


def _mapped_sigma_fields(field: str, *, windows_rule: bool = False) -> tuple[list[str], bool]:
    # Everything before the first pipe is the field; the rest are modifiers.
    # _split_field_and_modifier removes one recognised suffix, so a chain like
    # "CommandLine|contains|all" came back as "CommandLine|contains" and was
    # then queried as a document key of that literal name. At run time the rule
    # was skipped for missing fields -- a rule the analyser had just declared
    # perfectly evaluable.
    base_field = str(field).split("|", 1)[0].strip()
    mapped = SIGMA_FIELD_MAP.get(base_field)
    if mapped:
        return mapped, False
    if base_field in SEARCH_TEXT_FALLBACK_FIELDS:
        return ["search_text"], True
    if windows_rule:
        event_data_field = _event_data_field(base_field)
        if event_data_field:
            return [event_data_field], False
    return [base_field], False


def _flatten_values(value: object) -> list[object]:
    if isinstance(value, list):
        return value
    return [value]


def _get_nested_value(document: dict, dotted: str) -> object:
    current: object = document
    for part in dotted.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _document_event_id(document: dict) -> int | None:
    for field in ("windows.event_id", "event.code", "event.id"):
        value = _get_nested_value(document, field)
        if isinstance(value, list):
            value = value[0] if value else None
        if value is None:
            continue
        text = str(value).strip()
        if text.isdigit():
            return int(text)
    return None


def _document_event_labels(document: dict) -> set[str]:
    labels: set[str] = set()
    for field in ("event.type", "event.action", "artifact.type", "artifact.parser", "linux.audit_type"):
        value = _get_nested_value(document, field)
        for item in _stringify_values(value):
            normalized = item.strip().lower().replace("-", "_").replace(" ", "_")
            if normalized:
                labels.add(normalized)
    return labels


def _is_windows_event_log_record(document: dict) -> bool:
    artifact_type = str(_get_nested_value(document, "artifact.type") or "").strip().lower()
    if artifact_type in WINDOWS_EVENT_LOG_ARTIFACT_TYPES:
        return True
    return artifact_type in EVENT_LOG_DERIVED_ARTIFACT_TYPES and bool(_document_channel(document))


def _is_windows_record(document: dict) -> bool:
    artifact_type = str(_get_nested_value(document, "artifact.type") or "").strip().lower()
    os_type = str(_get_nested_value(document, "os.type") or "").strip().lower()
    return artifact_type in WINDOWS_EVENT_LOG_ARTIFACT_TYPES or os_type == "windows" or _get_nested_value(document, "windows.event_id") not in (None, "")


def _document_channel(document: dict) -> str:
    return str(_get_nested_value(document, "windows.channel") or _get_nested_value(document, "event.channel") or "").lower()


def document_matches_sigma_logsource(logsource: dict, document: dict) -> tuple[bool, str | None]:
    product = str(logsource.get("product") or "").strip().lower()
    service = str(logsource.get("service") or "").strip().lower()
    category = str(logsource.get("category") or "").strip().lower()
    if product == "windows":
        artifact_type = str(_get_nested_value(document, "artifact.type") or "").strip().lower()
        if artifact_type and not _is_windows_event_log_record(document):
            return False, "logsource_mismatch"
    if product == "linux" and _is_windows_record(document):
        # A Linux rule (keyword rules search free text) has nothing to say about a Windows record.
        return False, "logsource_mismatch"
    if product == "linux" and service in LINUX_SERVICE_ARTIFACT_TYPES:
        artifact_type = str(_get_nested_value(document, "artifact.type") or "").strip().lower()
        if artifact_type.startswith("linux_") and artifact_type not in LINUX_SERVICE_ARTIFACT_TYPES[service]:
            return False, "logsource_mismatch"
    channel = _document_channel(document)
    if service and channel and not channel_matches_service(channel, service):
        return False, "logsource_mismatch"
    if product == "windows" and category in SIGMA_CATEGORY_SERVICE_HINTS and channel and not any(channel_matches_service(channel, hinted) for hinted in SIGMA_CATEGORY_SERVICE_HINTS[category]):
        return False, "logsource_mismatch"
    if category:
        event_id = _document_event_id(document)
        hinted_event_ids = set(SIGMA_EVENT_ID_HINTS.get(category, []))
        if event_id is not None and hinted_event_ids and event_id not in hinted_event_ids:
            return False, "logsource_mismatch"
        labels = _document_event_labels(document)
        hinted_labels = set(SIGMA_CATEGORY_EVENT_TYPE_HINTS.get(category, []))
        if event_id is None and hinted_labels and labels and not labels.intersection(hinted_labels):
            return False, "logsource_mismatch"
        if event_id is None and not labels.intersection(hinted_labels):
            return False, "missing_logsource_fields"
    return True, None


def _stringify_values(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        items: list[str] = []
        for item in value:
            items.extend(_stringify_values(item))
        return items
    if isinstance(value, dict):
        return [str(value)]
    return [str(value)]


# Sigma's windash modifier: Windows treats these interchangeably as the marker
# before a command-line switch, and attackers swap them precisely because
# detections tend to hardcode one. Expanding the expected value is the whole of
# the modifier -- there is no separate matching behaviour.
_WINDASH_VARIANTS = ("-", "/", "\u2013", "\u2014", "\u2015")


def parse_field_modifiers(field: str) -> tuple[str, str | None, set[str]]:
    """Split a Sigma field into its name, its match modifier and its transforms.

    A field can carry a chain ("CommandLine|contains|windash"), and the pieces
    do different jobs: one decides how to compare, the rest rewrite the value
    being compared. Reading only a trailing suffix conflated the two, so a rule
    using windash was reported as using an unsupported modifier and never ran.
    """
    parts = [part.strip() for part in str(field).split("|")]
    base = parts[0]
    match_modifier: str | None = None
    all_values = False
    transforms: set[str] = set()
    for modifier in parts[1:]:
        if not modifier:
            continue
        if modifier == "all":
            all_values = True
        elif modifier in {"contains", "startswith", "endswith", "re"}:
            match_modifier = modifier if match_modifier is None else match_modifier
        else:
            transforms.add(modifier)
    # "all" makes the list of values an AND. Kept apart from the comparison it was dropped when
    # both were given, and "contains|all" matched a field holding any one of the values.
    if all_values:
        match_modifier = f"{match_modifier}|all" if match_modifier else "all"
    return base, match_modifier, transforms


def expand_windash_values(values: list[str]) -> list[str]:
    """Every dash variant of each value, deduplicated and order-preserving."""
    expanded: list[str] = []
    for value in values:
        text = str(value)
        candidates = [text]
        for index, character in enumerate(text):
            if character in _WINDASH_VARIANTS:
                for variant in _WINDASH_VARIANTS:
                    candidates.append(text[:index] + variant + text[index + 1 :])
        for candidate in candidates:
            if candidate not in expanded:
                expanded.append(candidate)
    return expanded


def apply_value_transforms(values: list[str], transforms: set[str]) -> list[str]:
    if "windash" in transforms:
        return expand_windash_values(values)
    return values


# Sigma Linux process_creation rules identify a binary by path suffix
# (Image|endswith: '/wget'). Shell history records the command as it was typed --
# "wget http://..." -- with no path, so the suffix test can never match even though the
# rule is exactly about that binary. Inventing a path would be fabricating evidence;
# instead a bare-basename suffix is also allowed to equal the process name. A value
# with any other directory component is left strictly as written.
_BASENAME_ALTERNATE_FIELDS = {
    "Image": "process.name",
    "ProcessName": "process.name",
    "ParentImage": "process.parent_name",
}


def basename_alternates(base_field: str, modifier: str | None, expected: object) -> tuple[str | None, list[str]]:
    """The name field and bare basenames a ``'/name'`` endswith value may also match."""
    name_field = _BASENAME_ALTERNATE_FIELDS.get(str(base_field or ""))
    if not name_field or modifier != "endswith":
        return None, []
    names = []
    for value in _flatten_values(expected):
        text = str(value)
        if len(text) > 1 and text.startswith("/") and "/" not in text[1:]:
            names.append(text[1:])
    return (name_field, names) if names else (None, [])


def _match_basename_alternate(document: dict, base_field: str, modifier: str | None, expected: object) -> tuple[str, list[str]] | None:
    name_field, names = basename_alternates(base_field, modifier, expected)
    if not name_field:
        return None
    actual_values = _stringify_values(_get_nested_value(document, name_field))
    if _match_scalar(actual_values, names, None):
        return name_field, actual_values
    return None


def _match_scalar(actual_values: list[str], expected: object, modifier: str | None) -> bool:
    expected_values = [str(item) for item in _flatten_values(expected)]
    if modifier == "all":
        return all(_match_scalar(actual_values, item, None) for item in expected_values)
    if modifier and modifier.endswith("|all"):
        return all(_match_scalar(actual_values, item, modifier[: -len("|all")]) for item in expected_values)
    if modifier == "keyword":
        return any(_keyword_regex(exp).search(actual) for exp in expected_values for actual in actual_values)
    if modifier == "contains":
        return any(exp.lower() in actual.lower() for exp in expected_values for actual in actual_values)
    if modifier == "startswith":
        return any(actual.lower().startswith(exp.lower()) for exp in expected_values for actual in actual_values)
    if modifier == "endswith":
        return any(actual.lower().endswith(exp.lower()) for exp in expected_values for actual in actual_values)
    if modifier == "re":
        return any(re.search(exp, actual, re.IGNORECASE) for exp in expected_values for actual in actual_values)
    return any(actual.lower() == exp.lower() for exp in expected_values for actual in actual_values)


def _match_selection(selection_name: str, selection: object, document: dict, *, keywords_enabled: bool = False, windows_rule: bool = False) -> tuple[bool, dict[str, object], list[str]]:
    if keywords_enabled and _is_keyword_selection(selection):
        keywords = _keyword_values(selection)
        for mapped_field in _mapped_sigma_fields(KEYWORD_PSEUDO_FIELD)[0]:
            actual_values = _stringify_values(_get_nested_value(document, mapped_field))
            if _match_scalar(actual_values, keywords, "keyword"):
                return True, {selection_name: {"mapped_field": mapped_field, "expected": keywords[:5], "actual": actual_values[:1]}}, []
        return False, {}, []
    if _is_map_list_selection(selection):
        qualities: list[str] = []
        for block in selection:
            matched, fields, quality = _match_selection(selection_name, block, document, windows_rule=windows_rule)
            qualities.extend(quality)
            if matched:
                return True, fields, qualities
        return False, {}, qualities
    if not isinstance(selection, dict):
        return False, {}, [f"{selection_name} is not a valid mapping"]
    matched_fields: dict[str, object] = {}
    data_quality: list[str] = []
    for sigma_field, expected in selection.items():
        mapped_fields, used_fallback = _mapped_sigma_fields(str(sigma_field), windows_rule=windows_rule)
        _, modifier, transforms = parse_field_modifiers(str(sigma_field))
        if transforms:
            expected = apply_value_transforms([str(item) for item in _flatten_values(expected)], transforms)
        found = False
        for mapped_field in mapped_fields:
            actual_values = _stringify_values(_get_nested_value(document, mapped_field))
            if _match_scalar(actual_values, expected, modifier):
                matched_fields[str(sigma_field)] = {
                    "mapped_field": mapped_field,
                    "expected": expected,
                    "actual": actual_values[:5],
                }
                found = True
                if used_fallback:
                    data_quality.append("sigma_field_fallback_search_text")
                break
        if not found:
            base_field, _, _ = parse_field_modifiers(str(sigma_field))
            alternate = _match_basename_alternate(document, base_field, modifier, expected)
            if alternate:
                matched_fields[str(sigma_field)] = {"mapped_field": alternate[0], "expected": expected, "actual": alternate[1][:5]}
                data_quality.append("sigma_image_matched_by_process_name")
                found = True
        if not found:
            return False, {}, data_quality
    return True, matched_fields, data_quality


def _tokenize_condition(condition: str) -> list[str]:
    tokens = [token for token in CONDITION_TOKENS_RE.findall(condition or "") if token.strip()]
    if not tokens:
        raise ValueError("Unsupported empty Sigma condition.")
    return [token.lower() if token.lower() in {"and", "or", "not", "(", ")"} else token for token in tokens]


def _to_rpn(tokens: list[str]) -> list[str]:
    precedence = {"or": 1, "and": 2, "not": 3}
    output: list[str] = []
    stack: list[str] = []
    for token in tokens:
        if token == "(":
            stack.append(token)
        elif token == ")":
            while stack and stack[-1] != "(":
                output.append(stack.pop())
            if not stack:
                raise ValueError("Unbalanced parentheses in Sigma condition.")
            stack.pop()
        elif token in precedence:
            while stack and stack[-1] in precedence and precedence[stack[-1]] >= precedence[token]:
                output.append(stack.pop())
            stack.append(token)
        else:
            output.append(token)
    while stack:
        token = stack.pop()
        if token in {"(", ")"}:
            raise ValueError("Unbalanced parentheses in Sigma condition.")
        output.append(token)
    return output


def _expand_selection_tokens(detection: dict, token: str) -> list[str]:
    if "*" not in token:
        return [token]
    pattern = re.compile("^" + re.escape(token).replace("\\*", ".*") + "$")
    return [name for name in detection.keys() if name != "condition" and pattern.match(name)]


def evaluate_sigma_rule(rule_data: dict, document: dict) -> dict:
    logsource_match, logsource_reason = document_matches_sigma_logsource(dict(rule_data.get("logsource") or {}), document)
    if not logsource_match:
        return {
            "matched": False,
            "matched_fields": {},
            "condition_summary": str((rule_data.get("detection") or {}).get("condition") or "").strip(),
            "expanded_condition": str((rule_data.get("detection") or {}).get("condition") or "").strip(),
            "data_quality": [],
            "skip_reason": logsource_reason,
            "expected_logsource": dict(rule_data.get("logsource") or {}),
            "actual_event_source": event_source_summary(document),
        }
    detection = dict(rule_data.get("detection") or {})
    expansion = expand_sigma_condition_terms(rule_data)
    if not expansion.get("supported"):
        raise ValueError(str(expansion.get("reason") or "Unsupported Sigma condition expression."))
    tokens = _tokenize_condition(str(expansion.get("expanded_condition") or detection.get("condition") or ""))
    rpn = _to_rpn(tokens)
    selection_results: dict[str, tuple[bool, dict[str, object], list[str]]] = {}
    stack: list[tuple[bool, dict[str, object], list[str]]] = []
    for token in rpn:
        if token == "not":
            value, matched_fields, qualities = stack.pop()
            stack.append((not value, {} if value else matched_fields, qualities))
            continue
        if token in {"and", "or"}:
            right = stack.pop()
            left = stack.pop()
            if token == "and":
                stack.append((left[0] and right[0], {**left[1], **right[1]}, left[2] + right[2]))
            else:
                matched = right if right[0] else left
                stack.append((left[0] or right[0], matched[1], left[2] + right[2]))
            continue
        expanded = _expand_selection_tokens(detection, token)
        if not expanded:
            raise ValueError(f"Unsupported Sigma condition token: {token}")
        aggregate_match = False
        aggregate_fields: dict[str, object] = {}
        aggregate_quality: list[str] = []
        for selection_name in expanded:
            if selection_name not in selection_results:
                selection_results[selection_name] = _match_selection(selection_name, detection.get(selection_name), document, keywords_enabled=_keywords_supported(rule_data), windows_rule=_rule_reads_windows_events(rule_data))
            matched, fields, quality = selection_results[selection_name]
            if matched:
                aggregate_match = True
                aggregate_fields.update(fields)
            aggregate_quality.extend(quality)
        stack.append((aggregate_match, aggregate_fields, aggregate_quality))
    if len(stack) != 1:
        raise ValueError("Unsupported Sigma condition expression.")
    matched, fields, quality = stack[0]
    return {
        "matched": matched,
        "matched_fields": fields,
        "condition_summary": str(detection.get("condition") or "").strip(),
        "expanded_condition": str(expansion.get("expanded_condition") or detection.get("condition") or "").strip(),
        "data_quality": sorted(set(quality)),
        "expected_logsource": dict(rule_data.get("logsource") or {}),
        "actual_event_source": event_source_summary(document),
    }


def _match_compiled_clauses(clauses: list[dict], document: dict) -> tuple[bool, dict[str, object], list[str]]:
    """Whether every clause of one compiled map matches ``document``."""
    matched_fields: dict[str, object] = {}
    qualities: list[str] = []
    for clause in clauses:
        actual_hit = False
        modifier = str(clause.get("modifier") or "") or None
        expected = clause.get("expected")
        for mapped_field in clause.get("mapped_fields") or []:
            actual_values = _stringify_values(_get_nested_value(document, str(mapped_field)))
            if _match_scalar(actual_values, expected, modifier):
                matched_fields[str(clause.get("sigma_field") or clause.get("base_field"))] = {
                    "mapped_field": mapped_field,
                    "expected": expected,
                    "actual": actual_values[:5],
                }
                actual_hit = True
                if clause.get("used_fallback"):
                    qualities.append("sigma_field_fallback_search_text")
                break
        if not actual_hit:
            alternate = _match_basename_alternate(document, str(clause.get("base_field") or ""), modifier, expected)
            if alternate:
                matched_fields[str(clause.get("sigma_field") or clause.get("base_field"))] = {
                    "mapped_field": alternate[0],
                    "expected": expected,
                    "actual": alternate[1][:5],
                }
                qualities.append("sigma_image_matched_by_process_name")
                actual_hit = True
        if not actual_hit:
            return False, {}, qualities
    return True, matched_fields, qualities


def evaluate_compiled_sigma_rule(compiled_rule: dict, document: dict) -> dict:
    logsource = dict(compiled_rule.get("sigma_logsource") or {})
    logsource_match, logsource_reason = document_matches_sigma_logsource(logsource, document)
    if not logsource_match:
        return {
            "matched": False,
            "matched_fields": {},
            "condition_summary": str(compiled_rule.get("condition") or "").strip(),
            "expanded_condition": str(compiled_rule.get("expanded_condition") or compiled_rule.get("condition") or "").strip(),
            "data_quality": [],
            "skip_reason": logsource_reason,
            "expected_logsource": logsource,
            "actual_event_source": event_source_summary(document),
        }
    selections = dict((compiled_rule.get("compiled_query") or {}).get("selections") or {})
    rpn = list((compiled_rule.get("compiled_query") or {}).get("condition_rpn") or [])
    selection_results: dict[str, tuple[bool, dict[str, object], list[str]]] = {}
    stack: list[tuple[bool, dict[str, object], list[str]]] = []
    for token in rpn:
        if token == "not":
            value, matched_fields, qualities = stack.pop()
            stack.append((not value, {} if value else matched_fields, qualities))
            continue
        if token in {"and", "or"}:
            right = stack.pop()
            left = stack.pop()
            if token == "and":
                stack.append((left[0] and right[0], {**left[1], **right[1]}, left[2] + right[2]))
            else:
                matched = right if right[0] else left
                stack.append((left[0] or right[0], matched[1], left[2] + right[2]))
            continue
        expanded = _expand_selection_tokens({"condition": compiled_rule.get("condition"), **selections}, token)
        if not expanded:
            raise ValueError(f"Unsupported Sigma condition token: {token}")
        aggregate_match = False
        aggregate_fields: dict[str, object] = {}
        aggregate_quality: list[str] = []
        for selection_name in expanded:
            if selection_name not in selection_results:
                matched = False
                matched_fields = {}
                qualities = []
                groups: dict[object, list[dict]] = {}
                for clause in selections.get(selection_name) or []:
                    groups.setdefault(clause.get("alternative"), []).append(clause)
                for clauses in groups.values() or [[]]:
                    group_match, group_fields, group_qualities = _match_compiled_clauses(clauses, document)
                    qualities.extend(group_qualities)
                    if group_match:
                        matched, matched_fields = True, group_fields
                        break
                selection_results[selection_name] = (matched, matched_fields, qualities)
            matched, fields, quality = selection_results[selection_name]
            if matched:
                aggregate_match = True
                aggregate_fields.update(fields)
            aggregate_quality.extend(quality)
        stack.append((aggregate_match, aggregate_fields, aggregate_quality))
    if len(stack) != 1:
        raise ValueError("Unsupported Sigma condition expression.")
    matched, fields, quality = stack[0]
    return {
        "matched": matched,
        "matched_fields": fields,
        "condition_summary": str(compiled_rule.get("condition") or "").strip(),
        "expanded_condition": str(compiled_rule.get("expanded_condition") or compiled_rule.get("condition") or "").strip(),
        "data_quality": sorted(set(quality)),
        "expected_logsource": logsource,
        "actual_event_source": event_source_summary(document),
    }


def event_source_summary(document: dict) -> dict:
    return {
        "artifact_type": _get_nested_value(document, "artifact.type"),
        "artifact_parser": _get_nested_value(document, "artifact.parser"),
        "channel": _get_nested_value(document, "windows.channel") or _get_nested_value(document, "event.channel"),
        "provider": _get_nested_value(document, "windows.provider") or _get_nested_value(document, "event.provider"),
        "event_id": _document_event_id(document),
        "event_type": _get_nested_value(document, "event.type"),
        "event_action": _get_nested_value(document, "event.action"),
    }


def build_sigma_query(rule_data: dict) -> dict:
    detection = dict(rule_data.get("detection") or {})
    should: list[dict] = []
    for selection_name, selection in detection.items():
        if selection_name == "condition":
            continue
        # A list of maps is an OR of its maps: each one can bring the candidates.
        for sigma_field, expected in ((field, value) for block in _iter_selection_blocks(selection) for field, value in block.items()):
            mapped_fields, _ = _mapped_sigma_fields(str(sigma_field))
            _, modifier, _ = parse_field_modifiers(str(sigma_field))
            if modifier and modifier.endswith("|all"):
                modifier = modifier[: -len("|all")]
            values = [str(item) for item in _flatten_values(expected)]
            for mapped_field in mapped_fields:
                if modifier is None and len(values) == 1:
                    should.append({"term": {mapped_field: values[0]}})
                elif modifier is None and len(values) > 1:
                    should.append({"terms": {mapped_field: values}})
                elif modifier == "startswith" and values:
                    should.append({"prefix": {mapped_field: values[0]}})
                elif modifier == "endswith" and values:
                    should.append({"wildcard": {mapped_field: f"*{values[0]}"}})
                elif modifier == "contains" and values:
                    should.append({"wildcard": {mapped_field: f"*{values[0]}*"}})
                elif modifier == "re" and values:
                    should.append({"regexp": {mapped_field: values[0]}})
    bool_query: dict[str, object] = {"must": []}
    if should:
        bool_query["should"] = should[:50]
        bool_query["minimum_should_match"] = 1
    return {"query": {"bool": bool_query}}


MAX_LINUX_CANDIDATE_CLAUSES = 400
MAX_CANDIDATE_CLAUSES = 400
MAX_TOTAL_CANDIDATE_CLAUSES = 900
# A wildcard on a "wildcard" field is run as a set of n-gram clauses, about one per character, and
# they count towards OpenSearch's 1,024-clause limit: SigmaHQ's "Malicious PowerShell Commandlets"
# (194 values, 3,712 characters) failed outright. Rules past this budget use the log source filters.
SEARCH_TEXT_PATTERN_CHAR_BUDGET = 800
# Text fields are split into tokens, so a wildcard on them misses substrings. The ingest copies
# some of them whole into search_text (app.ingest.normalizer.build_search_text), whose
# wildcard_lc subfield matches any substring regardless of case: there a clause is a true
# superset. The ingest collapses whitespace and drops control characters, and cuts search_text at
# 32 KiB (marking the event "search_text_truncated"), so the value is normalised the same way and
# cut events are always candidates. Kept in step with app.core.opensearch by a test.
SEARCH_TEXT_COVERED_TEXT_FIELDS = frozenset({"process.command_line"})
SEARCH_TEXT_SUBSTRING_FIELD = "search_text.wildcard_lc"
SEARCH_TEXT_TRUNCATED_FLAG = "search_text_truncated"
# EventData values are not indexed field by field, but the ingest copies each one into search_text
# (app.ingest.normalization.event_data_search) unless it is a placeholder ("-", "0x0"...) or longer
# than 512 characters. So a search_text clause only stands in for fields whose values Windows keeps
# short: names, accounts, addresses, codes, flags and paths. Measured on 29,659 event log records from
# four parsers, every EventData value of 512 characters or less was in its record's search_text; the
# ones missing were all longer (CallTrace, TaskContent, ScriptBlockText...). Fields outside this list
# leave the rule to its log source filters.
EVENT_DATA_SHORT_FIELDS = frozenset({
    "AccessMask", "AccountName", "Action", "Address", "AppName", "Application", "ApplicationPath",
    "AuthenticationPackageName", "CallerProcessName", "ClientAddress", "ClientProcessId",
    "CreationUtcTime", "DestAddress", "DestPort", "Destination", "DestinationHostname",
    "ErrorCode", "ExceptionCode", "FileName", "FileVersion", "FilterName", "FilterOrigin", "GrantedAccess", "Hash",
    "HiveName", "ImageName", "Initiated", "IpAddress", "IpPort", "IsatapRouter", "KeyLength",
    "LayerRTID", "LocalName", "LogonId", "LogonProcessName", "LogonType", "ModifyingApplication",
    "ModuleName", "NewName", "NewTargetUserName", "NewUacValue", "ObjectClass", "ObjectServer",
    "ObjectValueName", "OldTargetUserName", "OldUacValue", "PackageFullName", "PackagePath",
    "ParentProcessId", "ParentUser", "Path", "PipeName", "PreAuthType", "ProcessId", "ProcessPath",
    "Protocol", "ProviderContextName", "RelativeTargetName", "RemoteAddress", "RemoteName",
    "SamAccountName", "ServerAddress", "ServerName", "Service", "ServiceStartType", "ServiceType",
    "ShareLocalPath", "ShareName", "Signature", "SignatureStatus", "Signed", "SourceAddress",
    "SourceFilename", "SourceHostname", "SourceImage", "SourceIsIpv6", "SourceName", "SourceUser",
    "StartAddress", "StartFunction", "StartModule", "State", "Status", "SubStatus",
    "SubcategoryGuid", "SubjectDomainName", "SubjectLogonId", "SubjectUserSid", "TargetImage",
    "TargetName", "TargetOutboundUserName", "TargetParentProcessId", "TargetServerName",
    "TargetSid", "TargetUserSid", "TaskName", "TicketEncryptionType", "TicketOptions", "UserName",
    "Workstation", "WorkstationName",
})
# Values the ingest leaves out of search_text (app.ingest.normalization.event_data_search), plus
# "false", which it drops when a parser stores the boolean. Kept in step by a test.
EVENT_DATA_UNSEARCHED_VALUES = frozenset({"-", "--", "0x0", "0", "n/a", "null", "none", "%%1833", "%%1843", "false"})
_SEARCH_TEXT_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")


def _search_text_form(value: str) -> str:
    """A value as it appears in search_text.wildcard_lc."""
    return re.sub(r"\s+", " ", _SEARCH_TEXT_CONTROL_CHARS.sub(" ", value.replace("\x00", ""))).strip().lower()


def _event_data_value_in_search_text(form: str, modifier: str | None) -> bool:
    """Whether every EventData value the rule value matches is sure to be in search_text.

    A value the rule matches is left out only when it is a placeholder; that can happen when the
    rule value is (for its modifier) part of one.
    """
    if not form:
        return False
    for unsearched in EVENT_DATA_UNSEARCHED_VALUES:
        if modifier is None and form == unsearched:
            return False
        if modifier == "startswith" and unsearched.startswith(form):
            return False
        if modifier == "endswith" and unsearched.endswith(form):
            return False
        if modifier == "contains" and form in unsearched:
            return False
    return True


def _escape_wildcard_backslash(value: str) -> str:
    return value.replace("\\", "\\\\")


def _linux_clause(kind: str, field: str, value: object) -> dict:
    """A candidate clause on a linux.* keyword field, case-insensitive.

    The in-memory test compares case-insensitively, but a plain term / wildcard on an exact-case
    keyword field is case-sensitive, so a candidate query built without this would drop an event
    the rule does match (`UNION SELECT` in a rule, `union select` in the log).
    """
    if kind == "wildcard":
        value = _escape_wildcard_backslash(str(value))
    return {kind: {field: {"value": value, "case_insensitive": True}}}


def build_sigma_query_from_compiled(compiled_rule: dict, *, field_exact: Mapping[str, bool] | None = None) -> dict:
    """The candidate query of a rule: a superset of the events the in-memory test will match.

    It only narrows what is read; the exact test runs on every candidate. So it may return too
    much, never too little. ``field_exact`` (from the case index mapping) says which fields a
    clause can be trusted on; when any clause of the rule cannot be expressed exactly (a text
    field, a regular expression, a value that may be absent, too many values) the rule's clauses
    are left out altogether and the log source filters alone pick the candidates. A partial OR
    would silently drop events that only the missing clause brings.
    """
    if not field_exact:
        field_exact = None
    should: list[dict] = []
    keyword_should: list[dict] = []
    linux_should: list[dict] = []
    linux_fields: set[str] = set()
    content_is_superset = True
    uses_search_text = False
    for clauses in dict((compiled_rule.get("compiled_query") or {}).get("selections") or {}).values():
        for clause in clauses or []:
            mapped_fields = [str(item) for item in (clause.get("mapped_fields") or [])]
            modifier = str(clause.get("modifier") or "") or None
            if modifier and modifier.endswith("|all"):
                # The candidate query is a superset: any one of the values; the exact test needs them all.
                modifier = modifier[: -len("|all")]
            raw_values = _flatten_values(clause.get("expected"))
            values = [str(item) for item in raw_values]
            if modifier == "keyword":
                # One superset clause per keyword, kept out of the 50-clause cap below:
                # truncating them would silently drop keywords and miss real matches.
                keyword_should.extend(_keyword_candidate_clause(value) for value in values)
                continue
            has_windows_field = any(not field.startswith("linux.") for field in mapped_fields)
            if (
                not values
                # A null or empty value matches an event without the field.
                or any(item is None or str(item) == "" for item in raw_values)
                or modifier not in {None, "startswith", "endswith", "contains", "re"}
                # A Sigma regular expression is not a Lucene one (anchoring, classes, effort limit).
                or (modifier == "re" and has_windows_field)
            ):
                content_is_superset = False
            alt_field, alt_names = basename_alternates(str(clause.get("base_field") or ""), modifier, values)
            if field_exact is None or field_exact.get(alt_field):
                for alt_name in alt_names:
                    should.append({"term": {alt_field: {"value": alt_name, "case_insensitive": True}}})
            for mapped_field in mapped_fields:
                if mapped_field.startswith("linux."):
                    # Every value of the rule, not just the first: a list is an OR, and dropping
                    # values would silently miss events that match only a later one.
                    linux_fields.add(mapped_field)
                    for value in values:
                        if modifier is None:
                            linux_should.append(_linux_clause("term", mapped_field, value))
                        elif modifier == "startswith":
                            linux_should.append(_linux_clause("prefix", mapped_field, value))
                        elif modifier == "endswith":
                            linux_should.append(_linux_clause("wildcard", mapped_field, f"*{value}"))
                        elif modifier == "contains":
                            linux_should.append(_linux_clause("wildcard", mapped_field, f"*{value}*"))
                        elif modifier == "re":
                            linux_should.append(_linux_clause("regexp", mapped_field, value))
                    continue
                if mapped_field.startswith(_NON_QUERYABLE_FIELD_PREFIXES):
                    # EventData is not indexed field by field; its short values are in search_text.
                    event_data_name = mapped_field.rsplit(".", 1)[-1]
                    if f"{EVENT_DATA_FIELD_PREFIX}{event_data_name}" in mapped_fields and not mapped_field.startswith(EVENT_DATA_FIELD_PREFIX):
                        # winlog.event_data is the same EventData block, kept under a second name.
                        continue
                    if not mapped_field.startswith(EVENT_DATA_FIELD_PREFIX) or event_data_name not in EVENT_DATA_SHORT_FIELDS or modifier == "re":
                        content_is_superset = False
                        continue
                    for value in values:
                        form = _search_text_form(value)
                        if not _event_data_value_in_search_text(form, modifier):
                            content_is_superset = False
                            break
                        should.append({"wildcard": {SEARCH_TEXT_SUBSTRING_FIELD: {"value": f"*{_escape_wildcard_backslash(form)}*"}}})
                    uses_search_text = True
                    continue
                if field_exact is not None:
                    if mapped_field not in field_exact:
                        # Not in the index: no event has it, so a clause on it brings nothing.
                        continue
                    if not field_exact[mapped_field]:
                        if mapped_field in SEARCH_TEXT_COVERED_TEXT_FIELDS:
                            for value in values:
                                form = _search_text_form(value)
                                if not form:
                                    content_is_superset = False
                                    break
                                should.append({"wildcard": {SEARCH_TEXT_SUBSTRING_FIELD: {"value": f"*{_escape_wildcard_backslash(form)}*"}}})
                            uses_search_text = True
                        else:
                            content_is_superset = False
                        continue
                # Every value, case-insensitive, as the in-memory test compares them.
                for value in values:
                    if modifier is None:
                        should.append({"term": {mapped_field: {"value": value, "case_insensitive": True}}})
                    elif modifier == "startswith":
                        should.append({"prefix": {mapped_field: {"value": value, "case_insensitive": True}}})
                    elif modifier == "endswith":
                        should.append({"wildcard": {mapped_field: {"value": f"*{_escape_wildcard_backslash(value)}", "case_insensitive": True}}})
                    elif modifier == "contains":
                        should.append({"wildcard": {mapped_field: {"value": f"*{_escape_wildcard_backslash(value)}*", "case_insensitive": True}}})
    if len(should) > MAX_CANDIDATE_CLAUSES:
        content_is_superset = False
    search_text_chars = sum(len(clause["wildcard"][SEARCH_TEXT_SUBSTRING_FIELD]["value"]) for clause in should if SEARCH_TEXT_SUBSTRING_FIELD in clause.get("wildcard", {}))
    if search_text_chars > SEARCH_TEXT_PATTERN_CHAR_BUDGET:
        content_is_superset = False
    if uses_search_text:
        # Events whose search_text was cut, or that predate the substring subfield, cannot be
        # judged by it: they stay candidates.
        should.append({"term": {"data_quality": SEARCH_TEXT_TRUNCATED_FLAG}})
        should.append({"bool": {"must_not": [{"exists": {"field": SEARCH_TEXT_SUBSTRING_FIELD}}]}})
    if not content_is_superset:
        should = []
    bool_query: dict[str, object] = {"must": []}
    if len(linux_should) > MAX_LINUX_CANDIDATE_CLAUSES:
        # Too many values to list. Dropping some would miss events; asking only for the field to be
        # present is a safe, broader superset, and the exact test still runs in memory.
        linux_should = [{"exists": {"field": field}} for field in sorted(linux_fields)]
    if len(should) + len(keyword_should) + len(linux_should) > MAX_TOTAL_CANDIDATE_CLAUSES:
        # OpenSearch refuses a query with more than 1024 clauses (the run's own filters count
        # too); the whole search failed and the rule found nothing.
        should, content_is_superset = [], False
    if not content_is_superset:
        # The Linux and keyword clauses are only part of the OR now; alone they would drop events.
        linux_should, keyword_should = [], []
    if should or keyword_should or linux_should:
        bool_query["should"] = should + keyword_should + linux_should
        bool_query["minimum_should_match"] = 1
    return {"query": {"bool": bool_query}}
