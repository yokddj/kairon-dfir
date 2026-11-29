from copy import deepcopy
from datetime import UTC
from ipaddress import ip_address
import logging
import re
import time
from urllib.error import URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Query, Request as FastAPIRequest
from sqlalchemy.orm import Session

from dateutil import parser as date_parser

from app.core.app_settings import get_setting, set_setting
from app.core.app_settings import load_runtime_settings
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db
from app.core.opensearch import SEARCH_TEXT_SUBSTRING_FIELD, count_documents, get_events_index, get_index_health, get_opensearch_client, index_exists, is_index_queryable, resolve_aggregatable_field, search_text_substring_clause
from app.models.case_host import CaseHost
from app.models.evidence import Evidence
from app.schemas.event import SearchRequest, SearchResponse, SiemRequest
from app.ingest.normalization.field_quality import normalize_event_fields
from app.ingest.normalization.registry_modifications import enrich_registry_command_document, normalize_registry_modification_event
from app.ingest.powershell.entity_normalization import normalize_powershell_entities
from app.ingest.powershell.semantic_evtx import normalize_powershell_evtx_semantics
from app.services.host_identity import expand_host_filter, normalize_host_alias, resolve_canonical_host
from app.services.search_service import build_text_query_for_mode, normalize_text_match_mode, DOMAIN_FIELDS, FILENAME_FIELDS, HASH_FIELDS, IP_FIELDS, PATH_FIELDS, build_search_v2_params, event_context as event_context_v2, quick_filters as search_quick_filters, search_around_event as search_around_event_v2, search_case_v2, search_related_to_finding as search_related_to_finding_v2


router = APIRouter(tags=["search"])
logger = logging.getLogger(__name__)
settings = get_settings()
_FACETS_CACHE_TTL = 10.0
_FACETS_CACHE: dict[str, tuple[float, dict]] = {}

SORT_FIELD_MAP = {
    "@timestamp": "@timestamp",
    "timestamp": "@timestamp",
    "event.severity": "event.severity",
    "severity": "event.severity",
    "host.name": "host.name",
    "host": "host.name",
    "user.name": "user.name",
    "user": "user.name",
    "event.category": "event.category",
    "category": "event.category",
    "event.type": "event.type",
    "artifact.type": "artifact.type",
    "artifact.name": "artifact.name",
    "artifact": "artifact.type",
    "windows.event_id": "windows.event_id",
    "file.created": "file.created",
    "file.modified": "file.modified",
    "file.accessed": "file.accessed",
    "file.changed": "file.changed",
    "file.size": "file.size",
    "mft.entry_number": "mft.entry_number",
    "mft.si_created": "mft.si_created",
    "mft.si_modified": "mft.si_modified",
    "mft.si_accessed": "mft.si_accessed",
    "mft.si_changed": "mft.si_changed",
    "mft.fn_created": "mft.fn_created",
    "mft.fn_modified": "mft.fn_modified",
    "mft.fn_accessed": "mft.fn_accessed",
    "mft.fn_changed": "mft.fn_changed",
    "process.name": "process.name",
    "network.source_ip": "network.source_ip",
    "network.destination_ip": "network.destination_ip",
    "risk_score": "risk_score",
}
SIEM_FILTER_FIELDS = {
    "event.category",
    "event.type",
    "event.severity",
    "event.action",
    "artifact.type",
    "artifact.name",
    "artifact.parser",
    "host.name",
    "user.name",
    "process.name",
    "process.path",
    "process.command_line",
    "file.path",
    "file.name",
    "file.extension",
    "browser.domain",
    "browser.url",
    "browser.name",
    "browser.profile",
    "browser.artifact_type",
    "browser.search_terms",
    "execution.interpretation",
    "execution.confidence",
    "amcache.program_name",
    "amcache.publisher",
    "amcache.product_name",
    "shimcache.path",
    "appcompat.path",
    "srum.app_id",
    "srum.app_name",
    "srum.package_name",
    "srum.user_sid",
    "srum.interface_profile",
    "srum.network_profile",
    "powershell.command",
    "powershell.command_preview",
    "powershell.decoded_command_preview",
    "powershell.source_file",
    "powershell.urls",
    "powershell.domains",
    "powershell.paths",
    "powershell.indicators",
    "shellbag.path",
    "shellbag.absolute_path",
    "shellbag.bag_path",
    "shellbag.shell_type",
    "shellbag.hive_path",
    "shellbag.source_file",
    "jumplist.app_id",
    "jumplist.app_name",
    "jumplist.app_id_description",
    "jumplist.effective_path",
    "jumplist.target_path",
    "jumplist.local_path",
    "jumplist.common_path",
    "jumplist.relative_path",
    "jumplist.arguments",
    "jumplist.working_directory",
    "jumplist.source_file",
    "jumplist.stream_name",
    "jumplist.parse_method",
    "jumplist.drive_serial_number",
    "jumplist.machine_id",
    "usb.device_instance_id",
    "usb.raw_instance_id",
    "usb.vendor",
    "usb.product",
    "usb.revision",
    "usb.serial",
    "usb.vid",
    "usb.pid",
    "usb.friendly_name",
    "usb.container_id",
    "usb.parent_id_prefix",
    "usb.class_guid",
    "usb.class_name",
    "usb.service",
    "usb.driver",
    "usb.inf_path",
    "bits.job_id",
    "bits.job_guid",
    "bits.display_name",
    "bits.owner",
    "bits.owner_sid",
    "bits.state",
    "bits.type",
    "bits.priority",
    "bits.remote_name",
    "bits.remote_url",
    "bits.local_name",
    "bits.local_path",
    "bits.notify_cmd_line",
    "bits.error_code",
    "bits.error_description",
    "bits.source_file",
    "bits.raw_qmgr_path",
    "bits.parser_status",
    "cloud.provider",
    "cloud.account",
    "cloud.account_email",
    "cloud.sync_root",
    "cloud.local_path",
    "cloud.remote_path",
    "cloud.cloud_path",
    "cloud.status",
    "cloud.sync_status",
    "cloud.source_file",
    "autoruns.category",
    "autoruns.entry_location",
    "autoruns.entry",
    "autoruns.profile",
    "autoruns.publisher",
    "autoruns.company",
    "autoruns.signer",
    "autoruns.image_path",
    "autoruns.launch_string",
    "autoruns.command_line",
    "autoruns.hash_md5",
    "autoruns.hash_sha1",
    "autoruns.hash_sha256",
    "autoruns.vt_link",
    "autoruns.user",
    "autoruns.sid",
    "autoruns.source_file",
    "persistence.mechanism",
    "persistence.location",
    "persistence.name",
    "persistence.command",
    "persistence.path",
    "wmi.namespace",
    "wmi.class_name",
    "wmi.name",
    "wmi.filter_name",
    "wmi.consumer_name",
    "wmi.query",
    "wmi.command_line_template",
    "wmi.script_preview",
    "wmi.executable_path",
    "wmi.creator_sid",
    "wmi.source_file",
    "volume.guid",
    "volume.drive_letter",
    "volume.serial",
    "volume.mounted_device",
    "volume.dos_device",
    "network.share_name",
    "network.destination_hostname",
    "recycle.original_path",
    "recycle.original_file_name",
    "recycle.sid",
    "recycle.pair_id",
    "download.target_path",
    "download.file_name",
    "detection.threat_name",
    "detection.threat_id",
    "detection.path",
    "detection.resource",
    "detection.action",
    "detection.status",
    "detection.category",
    "detection.user_sid",
    "threat.name",
    "threat.id",
    "defender.action",
    "defender.severity",
    "defender.path",
    "url.domain",
    "url.full",
    "network.source_ip",
    "network.destination_ip",
    "windows.event_id",
    "windows.channel",
    "windows.provider",
    "windows.logon_type",
    "windows.service_name",
    "windows.task_name",
    "tags",
}
TEXT_SEARCH_FIELDS = [
    "process.command_line^5",
    "process.parent.command_line^4",
    "process.parent_command_line^4",
    "search_text^3",
    "key_entity^3",
    "file.path^3",
    "object.name^3",
    "defender.path^3",
    "threat.name^3",
    "event.message^2",
    "raw_summary^2",
    "registry.path^2",
    "dns.question.name^2",
    "url.full^2",
    "url.domain^2",
    "source_file",
]
COMMAND_KEYWORD_FIELDS = [
    SEARCH_TEXT_SUBSTRING_FIELD,
    "file.path",
    "file.name",
    "process.executable",
    "process.path",
    "process.name",
    "process.parent.executable",
    "process.parent.path",
    "process.parent.name",
    "object.name",
    "object.path",
    "registry.path",
    "dns.question.name",
    "dns.query",
    "dns.domain",
    "url.full",
    "url.domain",
    "network.domain",
    "browser.domain",
    "browser.url",
    "download.target_path",
    "download.file_name",
    "source_file",
    "key_entity",
    "threat.name",
    "defender.path",
    "detection.threat_name",
    "detection.path",
    "shortcut.target_path",
    "lnk.target_path",
    "jumplist.target_path",
    "amcache.file_path",
    "shimcache.path",
]
FACET_FIELDS = {
    "artifact.type": "artifact.type",
    "artifact.parser": "artifact.parser",
    "artifact.name": "artifact.name",
    "event.category": "event.category",
    "event.type": "event.type",
    "event.severity": "event.severity",
    "tags": "tags",
    "host.name": "host.name",
    "user.name": "user.name",
    "evidence_id": "evidence_id",
}
# --- Ransomware-oriented MFT heuristics -------------------------------------
# Extensions a mass-rename would plausibly target. Used to spot the
# "<original name>.<original ext>.<new ext>" shape ransomware leaves behind.
RANSOM_TARGET_EXTENSIONS = (
    "doc|docx|xls|xlsx|ppt|pptx|pdf|txt|rtf|csv|jpg|jpeg|png|gif|bmp|zip|rar|7z|"
    "sql|bak|mdb|accdb|odt|ods|psd|dwg|kdbx|pst|ost|eml|msg"
)
# Trailing extensions that legitimately follow another extension (installers,
# shortcuts, Windows component files, archives). Without excluding these, the
# double-extension heuristic flags things like "Windows.Data.Pdf.dll" or
# "users.txt.lnk", which drowns the real signal.
BENIGN_TRAILING_EXTENSIONS = [
    ".lnk", ".dll", ".exe", ".sys", ".url", ".ini", ".log", ".tmp", ".old",
    ".config", ".json", ".xml", ".md", ".gz", ".zip", ".bak", ".manifest",
    ".cat", ".mui", ".txt", ".sqlite", ".db", ".dat", ".png", ".jpg", ".jpeg",
    ".svg", ".js", ".css", ".html", ".htm", ".pdf", ".mum", ".cdxml", ".psd1",
    ".psm1", ".resx", ".xsd", ".pri", ".winmd", ".nupkg", ".sig",
]
# Extensions publicly associated with ransomware families. Deliberately a
# curated list rather than a heuristic: it is high precision and easy to extend
# as new families appear.
KNOWN_RANSOMWARE_EXTENSIONS = [
    ".locked", ".encrypted", ".crypt", ".crypted", ".crypto", ".enc", ".enc1",
    ".lockbit", ".conti", ".ryk", ".ryuk", ".wcry", ".wncry", ".wannacry",
    ".djvu", ".basta", ".akira", ".royal", ".hive", ".blackcat", ".alphv",
    ".phobos", ".dharma", ".makop", ".mallox", ".stop", ".cuba", ".avos",
    ".babuk", ".clop", ".egregor", ".maze", ".revil", ".sodinokibi", ".zeppelin",
]


FACET_ALIASES = {
    "artifact.type": "artifact_type",
    "artifact.parser": "parser",
    "artifact.name": "artifact_name",
    "event.category": "event_category",
    "event.type": "event_type",
    "event.severity": "severity",
    "host.name": "host",
    "user.name": "user",
}
TIMELINE_LOW_VALUE_TYPES = {"file_observed", "generic_record", "process_observed"}
SIEM_HISTORY_KEY = "SIEM_QUERY_HISTORY"


# The event types the Artifact Views "DNS" view shows (frontend: DNS_EVENT_TYPES in ArtifactExplorer).
DNS_EVENT_TYPES = ("dns_query", "dns_query_failed", "dns_cache_entry", "dns_config", "sysmon_dns_query")


def _empty_search_facets() -> dict:
    facets = {key: {} for key in FACET_FIELDS}
    for source_key, alias in FACET_ALIASES.items():
        facets[alias] = dict(facets.get(source_key) or {})
    facets["derived"] = {"dns": 0}
    return facets


def _same_host_family(left: str | None, right: str | None) -> bool:
    left_norm = normalize_host_alias(left)
    right_norm = normalize_host_alias(right)
    if not left_norm or not right_norm:
        return False
    left_aliases = {left_norm, left_norm.split(".", 1)[0]}
    right_aliases = {right_norm, right_norm.split(".", 1)[0]}
    return bool(left_aliases & right_aliases)


def _canonical_host_facet_key(db: Session, case_id: str | None, evidence_id: str | None, host: str) -> str:
    if not case_id:
        return host
    query = db.query(Evidence).filter(Evidence.case_id == case_id)
    if evidence_id:
        query = query.filter(Evidence.id == evidence_id)
    for evidence in query.all():
        metadata = dict(evidence.metadata_json or {})
        provided = str(metadata.get("provided_host") or "").strip()
        detected = str(metadata.get("detected_host") or evidence.detected_host or "").strip()
        if provided and (_same_host_family(host, provided) or _same_host_family(host, detected)):
            return provided
    resolved = resolve_canonical_host(db, case_id, host)
    if resolved:
        return str(resolved.get("canonical_name") or host)
    return host


def _group_host_facet(db: Session, case_id: str | None, evidence_id: str | None, values: dict[str, int]) -> dict[str, int]:
    grouped: dict[str, int] = {}
    for host, count in values.items():
        key = _canonical_host_facet_key(db, case_id, evidence_id, host)
        grouped[key] = grouped.get(key, 0) + int(count or 0)
    return dict(sorted(grouped.items(), key=lambda item: item[1], reverse=True))
SIEM_SAVED_SEARCHES_KEY = "SIEM_SAVED_SEARCHES"


def _dedupe_text(values: list[str | None]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        output.append(text)
    return output


def _host_query_variants(*values: str | None) -> list[str]:
    variants: list[str | None] = []
    for value in values:
        normalized = normalize_host_alias(value)
        raw = str(value or "").strip()
        if raw:
            variants.append(raw)
        if normalized:
            variants.extend([normalized, normalized.upper()])
            short = normalized.split(".", 1)[0]
            if short:
                variants.extend([short, short.upper()])
    return _dedupe_text(variants)


def _evidence_aliases_for_host_filter(db: Session | None, case_id: str | None, values: list[str]) -> tuple[list[str], list[str]]:
    if not db or not case_id or not values:
        return [], []
    wanted = {normalize_host_alias(value) for value in values if normalize_host_alias(value)}
    wanted |= {item.split(".", 1)[0] for item in list(wanted) if item and "." in item}
    aliases: list[str] = []
    evidence_ids: list[str] = []
    if not wanted:
        return [], []
    for evidence in db.query(Evidence).filter(Evidence.case_id == case_id).all():
        metadata = dict(evidence.metadata_json or {})
        evidence_values = [
            metadata.get("provided_host"),
            metadata.get("detected_host"),
            evidence.detected_host,
        ]
        normalized_values = {normalize_host_alias(value) for value in evidence_values if normalize_host_alias(value)}
        normalized_values |= {item.split(".", 1)[0] for item in list(normalized_values) if item and "." in item}
        if normalized_values & wanted:
            evidence_ids.append(str(evidence.id))
            aliases.extend(_host_query_variants(*evidence_values))
    return _dedupe_text(aliases), _dedupe_text(evidence_ids)


def _build_host_filter(case_id: str | None, values: list[str], db: Session | None = None) -> dict:
    expanded: list[str] = []
    for value in values:
        resolved_values = expand_host_filter(db, case_id, value) if db and case_id else [value]
        expanded.extend(_host_query_variants(*resolved_values, value))
    evidence_aliases, evidence_ids = _evidence_aliases_for_host_filter(db, case_id, expanded)
    expanded = _dedupe_text([*expanded, *evidence_aliases])
    fields = ["host.name", "host.hostname", "host.canonical", "host.aliases", "observed_host.name", "observed_host.hostname"]
    should: list[dict] = [
        {"terms": {"host.name": expanded}},
        {"terms": {"observed_host.name": expanded}},
    ]
    wildcard_aliases = _dedupe_text([*expanded, *[f"{alias}.*" for alias in expanded if "." not in alias]])
    should.extend(
        {"wildcard": {field: {"value": f"{_escape_wildcard_term(alias[:-2])}.*" if alias.endswith(".*") else _escape_wildcard_term(alias), "case_insensitive": True}}}
        for field in fields
        for alias in wildcard_aliases
    )
    if evidence_ids:
        should.append({"bool": {"filter": [{"terms": {"evidence_id": evidence_ids}}], "must_not": [{"exists": {"field": "host.name"}}]}})
        should.append({"bool": {"filter": [{"terms": {"evidence_id": evidence_ids}}, {"term": {"host.name": "-"}}]}})
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _normalize_time_filter(value: str | None, timezone_name: str | None) -> str | None:
    if not value:
        return None
    parsed = date_parser.parse(value)
    if parsed.tzinfo is None:
        try:
            parsed = parsed.replace(tzinfo=ZoneInfo(timezone_name or "UTC"))
        except ZoneInfoNotFoundError as exc:
            raise HTTPException(status_code=400, detail=f"Unknown timezone: {timezone_name}") from exc
    return parsed.astimezone(UTC).isoformat()


def _load_json_setting(key: str, default: list | dict) -> list | dict:
    db = SessionLocal()
    try:
        value = get_setting(db, key, default)
    finally:
        db.close()
    return value if isinstance(value, type(default)) else default


def _save_json_setting(key: str, value: list | dict) -> None:
    db = SessionLocal()
    try:
        set_setting(db, key, value)
    finally:
        db.close()


def _resolve_index(payload_case_id: str | None) -> str:
    return get_events_index(payload_case_id)


def _http_available(url: str) -> tuple[bool, str | None]:
    try:
        request = Request(url, headers={"User-Agent": "dfir-platform"})
        with urlopen(request, timeout=5) as response:  # noqa: S310
            if 200 <= getattr(response, "status", 200) < 500:
                return True, None
        return False, "Unexpected HTTP status"
    except URLError as exc:
        return False, str(exc)
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _escape_wildcard_term(value: str) -> str:
    return re.sub(r"([*?\\\\])", r"\\\1", value)


def _multi_field_should(fields: list[str], values: list[str], *, wildcard: bool) -> dict:
    """Same shape as search_service.py's v2 domain/ip/hash/file_name/file_path
    filters (kept in lockstep with those field lists so both search
    endpoints match the same documents for the same value)."""
    if wildcard:
        clauses = [{"wildcard": {field: {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}} for field in fields for value in values]
    else:
        clauses = [{"term": {field: value}} for field in fields for value in values]
    return {"bool": {"should": clauses, "minimum_should_match": 1}}


def _query_looks_like_ip(value: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", value.strip()))


def _query_looks_like_hash(value: str) -> bool:
    value = value.strip()
    return bool(re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", value))


def _query_looks_like_url(value: str) -> bool:
    value = value.strip().lower()
    return value.startswith(("http://", "https://")) or "/" in value or "." in value


def _query_looks_like_windows_path(value: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:\\", value.strip()))


def _query_looks_like_event_id(value: str) -> bool:
    normalized = value.strip()
    return bool(re.fullmatch(r"\d{1,6}", normalized))


def _strip_balanced_quotes(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        return text[1:-1].strip()
    return text


def _query_looks_command_like(value: str) -> bool:
    text = _strip_balanced_quotes(value)
    lower = text.lower()
    return bool(
        re.search(r"(?<!\w)-[a-z][\w-]*", text)
        or re.search(r"(^|\s)/[a-z](\s|$)", lower)
        or "\\" in text
        or "/" in text
        or re.search(r"\.(?:exe|dll|ps1|bat|cmd|vbs|js|jse|wsf|hta|lnk|iso|zip|7z|rar|msi|scr|pif)\b", lower)
        or re.search(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", lower)
    )


def _query_variants_for_command(value: str) -> list[str]:
    text = _strip_balanced_quotes(value)
    variants: list[str] = []
    for candidate in (
        text,
        text.lower(),
        text.replace("/", "\\"),
        text.replace("\\", "/"),
        text.replace("\\\\", "\\"),
    ):
        candidate = candidate.strip()
        if candidate and candidate not in variants:
            variants.append(candidate)
    basename_source = text.replace("\\", "/").rstrip("/")
    basename = basename_source.rsplit("/", 1)[-1].strip()
    if basename and basename != text and basename not in variants:
        variants.append(basename)
        lowered = basename.lower()
        if lowered not in variants:
            variants.append(lowered)
    return variants[:10]


def _build_command_like_query(query: str) -> dict:
    value = _strip_balanced_quotes(query)
    should: list[dict] = [
        {"multi_match": {"query": value, "fields": TEXT_SEARCH_FIELDS, "operator": "and", "type": "best_fields"}},
        {"multi_match": {"query": value, "fields": TEXT_SEARCH_FIELDS, "type": "phrase", "slop": 3}},
    ]
    for variant in _query_variants_for_command(value):
        escaped = _escape_wildcard_term(variant.lower())
        if len(escaped) > 128:
            continue
        should.extend(
            search_text_substring_clause(f"*{escaped}*") if field == SEARCH_TEXT_SUBSTRING_FIELD else {"wildcard": {field: {"value": f"*{escaped}*", "case_insensitive": True}}}
            for field in COMMAND_KEYWORD_FIELDS
        )
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _build_ioc_query(query: str) -> dict:
    value = query.strip()
    if not value:
        return {"match_all": {}}
    should: list[dict] = []
    if _query_looks_like_event_id(value):
        should.append({"term": {"windows.event_id": int(value)}})
    if _query_looks_like_hash(value):
        should.extend(
            [
                {"term": {"file.md5": value}},
                {"term": {"file.sha1": value}},
                {"term": {"file.sha256": value}},
            ]
        )
    if _query_looks_like_ip(value):
        should.extend(
            [
                {"term": {"network.source_ip": value}},
                {"term": {"network.destination_ip": value}},
                {"term": {"host.ip": value}},
            ]
        )
    if _query_looks_like_windows_path(value):
        should.extend(
            [
                {"wildcard": {"file.path": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
                {"wildcard": {"process.path": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
            ]
        )
    if "." in value:
        should.extend(
            [
                {"wildcard": {"file.name": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
                {"wildcard": {"browser.domain": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
                {"wildcard": {"network.domain": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
            ]
        )
    if _query_looks_like_url(value):
        should.extend(
            [
                {"wildcard": {"browser.url": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
                {"wildcard": {"network.url": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}},
                search_text_substring_clause(f"*{_escape_wildcard_term(value.lower())}*"),
            ]
        )
    if not should:
        should.append({"simple_query_string": {"query": value, "fields": TEXT_SEARCH_FIELDS, "default_operator": "and"}})
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _build_text_query(payload: SearchRequest) -> dict:
    query = (payload.query or "").strip()
    if not query or query == "*":
        return {"match_all": {}}
    raw_mode = str(payload.search_mode or "smart").strip().lower()
    if raw_mode == "ioc":
        return _build_ioc_query(query)
    # Bare Windows event IDs ("4624") are a term match on the event-id fields
    # in every mode; a substring or phrase over all text would drown them.
    if _query_looks_like_event_id(query):
        return _build_ioc_query(query)
    mode = normalize_text_match_mode(raw_mode)
    if mode == "smart" and any(char in query for char in "*?"):
        return {"query_string": {"query": query, "fields": TEXT_SEARCH_FIELDS, "default_operator": "AND"}}
    # Same engine as Search, Timeline and Command History (GET endpoints), so
    # a text means the same thing in Artifact Views as everywhere else.
    return build_text_query_for_mode(query, mode)


def _recommended_view(artifact_types: set[str], categories: set[str]) -> str:
    if len(artifact_types) == 1:
        artifact_type = next(iter(artifact_types))
        if artifact_type in {"mft", "usn"}:
            return "filesystem"
        if artifact_type == "evtx":
            return "evtx"
        if artifact_type in {"amcache", "shimcache", "appcompat"}:
            return "execution_artifacts"
        if artifact_type == "srum":
            return "srum"
        if artifact_type == "registry":
            return "registry"
        if artifact_type == "cloud_sync":
            return "cloud_sync"
        if artifact_type in {"autoruns", "autorun"}:
            return "autoruns"
        if artifact_type == "browser":
            return "browser"
        if artifact_type in {"defender", "detection"}:
            return "defender"
        if artifact_type == "powershell":
            return "powershell"
        if artifact_type == "recycle_bin":
            return "recycle_bin"
    if len(categories) == 1:
        category = next(iter(categories))
        if category == "registry":
            return "registry"
        if category == "persistence":
            if "cloud_sync" in artifact_types:
                return "cloud_sync"
            return "autoruns" if {"autoruns", "autorun"} & artifact_types else "persistence"
        if category == "execution":
            return "execution"
        if category == "detection":
            return "defender"
        if category == "powershell":
            return "powershell"
        if category == "browser":
            return "browser"
        if category in {"web", "file_transfer"}:
            return "browser"
        if category == "network":
            return "network"
        if category in {"persistence", "service", "scheduled_task"}:
            return "persistence"
        if category in {"file", "filesystem"}:
            return "filesystem"
        if category in {"windows_event", "logon", "authentication", "remote_access"}:
            return "evtx"
    return "generic"


def _build_result_profile(payload: SearchRequest, items: list[dict]) -> dict:
    artifact_types = {
        str(((item.get("artifact") or {}) if isinstance(item, dict) else {}).get("type") or "").lower()
        for item in items
        if str(((item.get("artifact") or {}) if isinstance(item, dict) else {}).get("type") or "").strip()
    }
    categories = {
        str(((item.get("event") or {}) if isinstance(item, dict) else {}).get("category") or "").lower()
        for item in items
        if str(((item.get("event") or {}) if isinstance(item, dict) else {}).get("category") or "").strip()
    }
    if len(payload.filters.artifact_type) == 1:
        artifact_types = {payload.filters.artifact_type[0].lower()}
    if len(payload.filters.event_category) == 1:
        categories = {payload.filters.event_category[0].lower()}
    recommended = _recommended_view(artifact_types, categories)
    return {
        "is_homogeneous": recommended != "generic",
        "artifact_types": sorted(artifact_types),
        "event_categories": sorted(categories),
        "recommended_view": recommended,
    }


def _index_available(index: str) -> bool:
    client = get_opensearch_client()
    return index_exists(client, index)


def _cache_get(cache: dict[str, tuple[float, dict]], key: str, ttl_seconds: float) -> dict | None:
    item = cache.get(key)
    if not item:
        return None
    expires_at, value = item
    if expires_at < time.monotonic():
        cache.pop(key, None)
        return None
    return deepcopy(value)


def _cache_put(cache: dict[str, tuple[float, dict]], key: str, ttl_seconds: float, value: dict) -> dict:
    cache[key] = (time.monotonic() + ttl_seconds, deepcopy(value))
    return value


def build_search_query(payload: SearchRequest, timeline: bool = False, db: Session | None = None) -> dict:
    filters = []
    registry_command_requested = any(str(value).lower() == "registry_command" for value in (payload.filters.artifact_type or []))
    registry_event_requested = any(str(value).lower() == "registry_event" for value in (payload.filters.artifact_type or []))
    def _expand_artifact_types(values: list[str] | None) -> list[str]:
        expanded: list[str] = []
        for value in values or []:
            lowered = str(value).lower()
            expanded.append(lowered)
            if lowered == "defender":
                expanded.append("detection")
            elif lowered == "detection":
                expanded.append("defender")
            elif lowered == "autorun":
                expanded.append("autoruns")
            elif lowered == "autoruns":
                expanded.append("autorun")
            elif lowered == "user_activity":
                expanded.extend(["shellbag", "userassist", "recentdocs", "runmru", "opensavemru"])
            elif lowered == "registry_command":
                expanded.extend(["windows_event", "powershell", "evtx"])
            elif lowered == "registry_event":
                expanded.extend(["windows_event", "evtx", "registry_event"])
        return sorted(set(expanded))
    if payload.case_id:
        filters.append({"term": {"case_id": payload.case_id}})
    if payload.filters.artifact_type:
        from app.services.search_service import USER_ACTIVITY_SUBTYPE_PARSERS

        expanded_types = _expand_artifact_types(payload.filters.artifact_type)
        # User-activity subtypes also match RECmd's user_activity records of their own parsers only.
        subtype_parsers = sorted({parser for value in expanded_types for parser in USER_ACTIVITY_SUBTYPE_PARSERS.get(value, ())})
        if subtype_parsers and "user_activity" not in expanded_types:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"terms": {"artifact.type": expanded_types}},
                            {"bool": {"filter": [{"term": {"artifact.type": "user_activity"}}, {"terms": {"artifact.parser": subtype_parsers}}]}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        else:
            filters.append({"terms": {"artifact.type": expanded_types}})
        if registry_command_requested:
            filters.append(
                {
                    "bool": {
                        "filter": [
                            {
                                "query_string": {
                                    "query": r'("reg add" OR "reg delete" OR "reg import" OR "reg load" OR "reg unload" OR Set-ItemProperty OR New-ItemProperty OR Remove-ItemProperty)',
                                    "fields": ["process.command_line", "powershell.command", "powershell.command_preview", "search_text"],
                                    "default_operator": "OR",
                                }
                            },
                            {
                                "bool": {
                                    "should": [
                                        {"wildcard": {field: {"value": pattern, "case_insensitive": True}}}
                                        for field in ["process.command_line", "powershell.command", "powershell.command_preview", "search_text"]
                                        for pattern in ["*HKLM\\\\*", "*HKCU\\\\*", "*HKU\\\\*", "*HKLM:\\\\*", "*HKCU:\\\\*", "*Registry::HKEY_LOCAL_MACHINE\\\\*", "*Registry::HKEY_CURRENT_USER\\\\*", "*HKEY_LOCAL_MACHINE\\\\*", "*HKEY_CURRENT_USER\\\\*", "*HKEY_USERS\\\\*"]
                                    ],
                                    "minimum_should_match": 1,
                                }
                            },
                        ]
                    }
                }
            )
        if registry_event_requested:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {
                                "bool": {
                                    "filter": [
                                        {"terms": {"windows.event_id": [12, 13, 14]}},
                                        {
                                            "bool": {
                                                "should": [
                                                    {"wildcard": {"event.provider": {"value": "*sysmon*", "case_insensitive": True}}},
                                                    {"wildcard": {"windows.provider": {"value": "*sysmon*", "case_insensitive": True}}},
                                                    {"wildcard": {"event.channel": {"value": "*sysmon*", "case_insensitive": True}}},
                                                    {"wildcard": {"windows.channel": {"value": "*sysmon*", "case_insensitive": True}}},
                                                ],
                                                "minimum_should_match": 1,
                                            }
                                        },
                                    ]
                                }
                            },
                            {"terms": {"windows.event_id": [4657]}},
                            {"term": {"artifact.type": "registry_event"}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
    if payload.filters.artifact_name:
        filters.append({"terms": {"artifact.name": payload.filters.artifact_name}})
    if payload.filters.event_category:
        filters.append({"terms": {"event.category": payload.filters.event_category}})
    if payload.filters.tags:
        filters.append({"terms": {"tags": payload.filters.tags}})
    if payload.filters.host:
        filters.append(_build_host_filter(payload.case_id, payload.filters.host, db))
    if payload.filters.user:
        filters.append({"terms": {"user.name": payload.filters.user}})
    if payload.filters.parser:
        filters.append({"terms": {"artifact.parser": payload.filters.parser}})
    backend_variants = {str(value).strip().lower() for value in payload.filters.backend_variant if str(value).strip()}
    if payload.filters.parser_backend:
        filters.append({"terms": {"artifact.parser_backend": payload.filters.parser_backend}})
    if backend_variants and "all" not in backend_variants:
        filters.append({"terms": {"artifact.backend_variant": sorted(backend_variants)}})
    if payload.filters.source_file:
        filters.append(
            {
                "bool": {
                    "should": [
                        {"terms": {"source_file": payload.filters.source_file}},
                        *[
                            {"wildcard": {"source_file": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}}
                            for value in payload.filters.source_file
                        ],
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    if payload.filters.severity:
        filters.append({"terms": {"event.severity": payload.filters.severity}})
    if payload.filters.event_type:
        filters.append({"terms": {"event.type": payload.filters.event_type}})
    if payload.filters.evidence_id:
        filters.append({"terms": {"evidence_id": payload.filters.evidence_id}})
    if payload.filters.event_id:
        numeric_event_ids = [int(item) for item in payload.filters.event_id if _query_looks_like_event_id(str(item))]
        non_numeric_event_ids = [str(item) for item in payload.filters.event_id if not _query_looks_like_event_id(str(item))]
        event_id_should: list[dict] = []
        if numeric_event_ids:
            event_id_should.append({"terms": {"windows.event_id": numeric_event_ids}})
        if non_numeric_event_ids:
            event_id_should.append({"terms": {"event_id": non_numeric_event_ids}})
        if event_id_should:
            filters.append({"bool": {"should": event_id_should, "minimum_should_match": 1}})
    if payload.filters.activity:
        filters.append({"terms": {"event.action": payload.filters.activity}})
    if payload.filters.deleted_only:
        filters.append({"term": {"file.deleted": "true"}})
    if payload.filters.in_use_only:
        filters.append({"term": {"mft.in_use": True}})
    if payload.filters.has_path is True:
        filters.append({"exists": {"field": "file.path"}})
    if payload.filters.has_path is False:
        filters.append({"bool": {"must_not": [{"exists": {"field": "file.path"}}]}})
    if payload.filters.suspicious_paths_only:
        filters.append({"term": {"tags": "suspicious_path"}})
    if payload.filters.double_extension_only:
        # "report.docx.locked": a document extension still in the name, with a
        # different extension appended. file.extension holds only the trailing
        # one, so the benign trailing extensions are excluded there rather than
        # trying to express the exclusion inside the regexp.
        filters.append(
            {
                "bool": {
                    "must": [
                        {
                            "regexp": {
                                "file.name": {
                                    "value": rf".*\.({RANSOM_TARGET_EXTENSIONS})\.[-a-z0-9_]{{2,12}}",
                                    "case_insensitive": True,
                                }
                            }
                        }
                    ],
                    "must_not": [{"terms": {"file.extension": BENIGN_TRAILING_EXTENSIONS}}],
                }
            }
        )
    if payload.filters.ransomware_extension_only:
        filters.append({"terms": {"file.extension": KNOWN_RANSOMWARE_EXTENSIONS}})
    if payload.filters.extension:
        filters.append({"terms": {"file.extension": payload.filters.extension}})
    if payload.filters.domain:
        filters.append(_multi_field_should(DOMAIN_FIELDS, payload.filters.domain, wildcard=True))
    if payload.filters.ip:
        filters.append(_multi_field_should(IP_FIELDS, payload.filters.ip, wildcard=False))
    if payload.filters.hash:
        filters.append(_multi_field_should(HASH_FIELDS, payload.filters.hash, wildcard=False))
    if payload.filters.file_name:
        filters.append(_multi_field_should(FILENAME_FIELDS, payload.filters.file_name, wildcard=True))
    if payload.filters.file_path:
        filters.append(_multi_field_should(PATH_FIELDS, payload.filters.file_path, wildcard=True))
    if payload.filters.process_name:
        filters.append({"terms": {"process.name": payload.filters.process_name}})
    if payload.filters.has_timestamp is True:
        filters.append({"exists": {"field": "@timestamp"}})
    if payload.filters.has_timestamp is False:
        filters.append({"bool": {"must_not": [{"exists": {"field": "@timestamp"}}]}})
    if payload.filters.time_from or payload.filters.time_to:
        range_filter = {}
        if payload.filters.time_from:
            range_filter["gte"] = _normalize_time_filter(payload.filters.time_from, payload.timezone)
        if payload.filters.time_to:
            range_filter["lte"] = _normalize_time_filter(payload.filters.time_to, payload.timezone)
        filters.append({"range": {"@timestamp": range_filter}})
    selected_timeline_artifact_types: set[str] = set()
    timeline_includes_filesystem = False
    if timeline:
        selected_timeline_artifact_types = set(_expand_artifact_types(payload.filters.artifact_type))
        timeline_includes_filesystem = (
            "mft" in selected_timeline_artifact_types
            or "filesystem" in selected_timeline_artifact_types
            or payload.include_filesystem_timeline
        )
    if timeline and not payload.include_undated:
        filters.append({"exists": {"field": "@timestamp"}})
    if timeline and not payload.include_low_value and not timeline_includes_filesystem:
        filters.append({"bool": {"must_not": [{"terms": {"event.type": list(TIMELINE_LOW_VALUE_TYPES)}}]}})
    if timeline:
        filters.append({"bool": {"should": [{"term": {"event.timeline_include": True}}, {"bool": {"must_not": [{"exists": {"field": "event.timeline_include"}}]}}], "minimum_should_match": 1}})
        if not timeline_includes_filesystem:
            filters.append({"bool": {"must_not": [{"term": {"artifact.type": "mft"}}]}})
    if timeline and not payload.include_low_confidence_timestamps:
        filters.append({"bool": {"must_not": [{"term": {"timestamp_precision": "unknown"}}]}})
    must = [_build_text_query(payload)]
    must_not = []
    if not backend_variants and not payload.filters.parser_backend:
        must_not.append({"term": {"artifact.backend_variant": "advanced"}})
    if payload.filters.exclude_artifact_type:
        must_not.append({"terms": {"artifact.type": _expand_artifact_types(payload.filters.exclude_artifact_type)}})
    if payload.filters.exclude_host:
        must_not.append(_build_host_filter(payload.case_id, payload.filters.exclude_host, db))
    if payload.filters.exclude_user:
        must_not.append({"terms": {"user.name": payload.filters.exclude_user}})
    if payload.filters.exclude_parser:
        must_not.append({"terms": {"artifact.parser": payload.filters.exclude_parser}})
    if payload.filters.exclude_source_file:
        must_not.append(
            {
                "bool": {
                    "should": [
                        {"terms": {"source_file": payload.filters.exclude_source_file}},
                        *[
                            {"wildcard": {"source_file": {"value": f"*{_escape_wildcard_term(value)}*", "case_insensitive": True}}}
                            for value in payload.filters.exclude_source_file
                        ],
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    if payload.filters.exclude_query.strip():
        must_not.append(_build_text_query(payload.model_copy(update={"query": payload.filters.exclude_query})))
    if payload.filters.exclude_domain:
        must_not.append(_multi_field_should(DOMAIN_FIELDS, payload.filters.exclude_domain, wildcard=True))
    if payload.filters.exclude_ip:
        must_not.append(_multi_field_should(IP_FIELDS, payload.filters.exclude_ip, wildcard=False))
    if payload.filters.exclude_hash:
        must_not.append(_multi_field_should(HASH_FIELDS, payload.filters.exclude_hash, wildcard=False))
    if payload.filters.exclude_file_name:
        must_not.append(_multi_field_should(FILENAME_FIELDS, payload.filters.exclude_file_name, wildcard=True))
    if payload.filters.exclude_file_path:
        must_not.append(_multi_field_should(PATH_FIELDS, payload.filters.exclude_file_path, wildcard=True))
    if payload.filters.exclude_process_name:
        must_not.append({"terms": {"process.name": payload.filters.exclude_process_name}})
    sort_field = SORT_FIELD_MAP.get(payload.sort_by)
    if not sort_field:
        raise HTTPException(status_code=400, detail=f"Unsupported sort field: {payload.sort_by}")
    sort_order = "asc" if payload.sort_order == "asc" else "desc"
    if timeline and payload.sort_by in {"@timestamp", "timestamp"}:
        sort_order = "asc"
    return {
        "from": (payload.page - 1) * payload.page_size,
        "size": payload.page_size,
        "query": {"bool": {"must": must, "filter": filters, **({"must_not": must_not} if must_not else {})}},
        "sort": [{sort_field: {"order": sort_order, "missing": "_last"}}],
    }


def run_search(payload: SearchRequest, timeline: bool = False) -> SearchResponse:
    client = get_opensearch_client()
    index = _resolve_index(payload.case_id)
    db = SessionLocal()
    try:
        runtime_settings = load_runtime_settings(db)
        max_page_size = min(int(runtime_settings.get("SEARCH_MAX_PAGE_SIZE", payload.page_size)), 200)
        if payload.page_size > max_page_size:
            raise HTTPException(status_code=400, detail=f"Requested page_size exceeds SEARCH_MAX_PAGE_SIZE ({max_page_size}).")
        if not _index_available(index):
            return SearchResponse(total=0, page=payload.page, page_size=payload.page_size, total_pages=0, items=[])
        if not is_index_queryable(client, index):
            raise HTTPException(status_code=503, detail=f"Index {index} is not queryable right now (health={get_index_health(client, index)}). Please retry shortly.")
        from_value = (payload.page - 1) * payload.page_size
        result_window_limit = 10000
        if from_value + payload.page_size > result_window_limit:
            raise HTTPException(status_code=400, detail="Deep pagination beyond 10,000 results is not supported yet. Narrow your filters or implement export/search_after.")
        body = build_search_query(payload, timeline=timeline, db=db)
        body["track_total_hits"] = True
        try:
            result = client.search(index=index, body=body, params={"ignore_unavailable": "true"})
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"OpenSearch query failed: {exc}") from exc
    finally:
        db.close()
    hits = result["hits"]["hits"]
    total_meta = result["hits"]["total"]
    if isinstance(total_meta, dict):
        total = total_meta["value"]
        total_relation = total_meta.get("relation", "eq")
    else:
        total = total_meta
        total_relation = "eq"
    total_pages = (total + payload.page_size - 1) // payload.page_size if total else 0
    total_pages_visible = min(total_pages, result_window_limit // payload.page_size if payload.page_size else 0)
    items = [_normalize_search_item({"id": hit["_id"], **hit["_source"]}) for hit in hits]
    return SearchResponse(
        total=total,
        total_relation=total_relation,
        has_more=total_relation != "eq",
        page=payload.page,
        page_size=payload.page_size,
        total_pages=total_pages,
        total_pages_visible=total_pages_visible,
        deep_pagination_supported=False,
        result_window_limit=result_window_limit,
        has_more_beyond_window=total > result_window_limit,
        result_profile=_build_result_profile(payload, items),
        items=items,
    )


def _normalize_search_item(item: dict) -> dict:
    artifact = item.get("artifact") if isinstance(item.get("artifact"), dict) else {}
    if str(artifact.get("type") or "").lower() == "powershell":
        item = normalize_powershell_evtx_semantics(normalize_powershell_entities(item))
    item = normalize_registry_modification_event(item)
    item = enrich_registry_command_document(item)
    return normalize_event_fields(item)


def build_siem_query(payload: SiemRequest) -> dict:
    sort_field = SORT_FIELD_MAP.get(payload.sort_by)
    if not sort_field:
        raise HTTPException(status_code=400, detail=f"Unsupported sort field: {payload.sort_by}")
    sort_order = "asc" if payload.sort_order == "asc" else "desc"
    base = {"from": (payload.page - 1) * payload.page_size, "size": payload.page_size, "sort": [{sort_field: {"order": sort_order, "missing": "_last"}}]}
    if payload.mode == "dsl":
        body = deepcopy(payload.dsl or {})
        body.setdefault("from", base["from"])
        body.setdefault("size", base["size"])
        body.setdefault("sort", base["sort"])
        if payload.case_id:
            existing_query = body.get("query", {"match_all": {}})
            body["query"] = {"bool": {"filter": [{"term": {"case_id": payload.case_id}}], "must": [existing_query]}}
        return body
    filters = [{"term": {"case_id": payload.case_id}}] if payload.case_id else []
    if payload.time_from or payload.time_to:
        range_filter = {}
        if payload.time_from:
            range_filter["gte"] = _normalize_time_filter(payload.time_from, payload.timezone)
        if payload.time_to:
            range_filter["lte"] = _normalize_time_filter(payload.time_to, payload.timezone)
        filters.append({"range": {"@timestamp": range_filter}})
    for filter_item in payload.filters:
        if filter_item.field not in SIEM_FILTER_FIELDS:
            raise HTTPException(status_code=400, detail=f"Unsupported SIEM filter field: {filter_item.field}")
        operator = (filter_item.operator or "eq").lower()
        value = filter_item.value
        if operator == "eq":
            filters.append({"term": {filter_item.field: value}})
        elif operator == "neq":
            filters.append({"bool": {"must_not": [{"term": {filter_item.field: value}}]}})
        elif operator == "exists":
            filters.append({"exists": {"field": filter_item.field}})
        elif operator == "not_exists":
            filters.append({"bool": {"must_not": [{"exists": {"field": filter_item.field}}]}})
        elif operator in {"gte", "lte"}:
            filters.append({"range": {filter_item.field: {operator: value}}})
        elif operator == "contains":
            filters.append({"wildcard": {filter_item.field: {"value": f"*{_escape_wildcard_term(str(value))}*", "case_insensitive": True}}})
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported SIEM filter operator: {filter_item.operator}")
    must = [{"query_string": {"query": payload.query or "*", "default_operator": "AND"}}]
    if ":" not in (payload.query or "") and payload.query not in {"*", ""}:
        must = [{"simple_query_string": {"query": payload.query or "*", "default_operator": "and"}}]
    return {**base, "query": {"bool": {"must": must, "filter": filters}}}


def run_siem_query(payload: SiemRequest) -> SearchResponse:
    client = get_opensearch_client()
    index = _resolve_index(payload.case_id)
    db = SessionLocal()
    runtime_settings = load_runtime_settings(db)
    db.close()
    max_page_size = min(int(runtime_settings.get("SEARCH_MAX_PAGE_SIZE", payload.page_size)), 200)
    if payload.page_size > max_page_size:
        raise HTTPException(status_code=400, detail=f"Requested page_size exceeds SEARCH_MAX_PAGE_SIZE ({max_page_size}).")
    if not _index_available(index):
        return SearchResponse(total=0, page=payload.page, page_size=payload.page_size, total_pages=0, items=[])
    result_window_limit = 10000
    from_value = (payload.page - 1) * payload.page_size
    if from_value + payload.page_size > result_window_limit:
        raise HTTPException(status_code=400, detail="This query goes beyond the OpenSearch result window. Use narrower filters, export, or search_after deep pagination.")
    body = build_siem_query(payload)
    body["track_total_hits"] = True
    try:
        result = client.search(index=index, body=body, params={"ignore_unavailable": "true"})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"SIEM query failed: {exc}") from exc
    hits = result["hits"]["hits"]
    total_meta = result["hits"]["total"]
    if isinstance(total_meta, dict):
        total = total_meta["value"]
        total_relation = total_meta.get("relation", "eq")
    else:
        total = total_meta
        total_relation = "eq"
    total_pages = (total + payload.page_size - 1) // payload.page_size if total else 0
    total_pages_visible = min(total_pages, result_window_limit // payload.page_size if payload.page_size else 0)
    items = [{"id": hit["_id"], **hit["_source"]} for hit in hits]
    return SearchResponse(
        total=total,
        total_relation=total_relation,
        has_more=total_relation != "eq",
        page=payload.page,
        page_size=payload.page_size,
        total_pages=total_pages,
        total_pages_visible=total_pages_visible,
        deep_pagination_supported=False,
        result_window_limit=result_window_limit,
        has_more_beyond_window=total > result_window_limit,
        result_profile=_build_result_profile(SearchRequest(case_id=payload.case_id, query=payload.query, search_mode="smart"), items),
        items=items,
    )


@router.get("/api/search/facets")
def search_facets(
    case_id: str | None = None,
    evidence_id: str | None = None,
    host_id: str | None = Query(default=None),
    host_scope: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    client = get_opensearch_client()
    index = _resolve_index(case_id)
    if not _index_available(index):
        return _empty_search_facets()
    host_key = host_id or host_scope or "all"
    cache_key = f"{index}:{case_id or 'all'}:{evidence_id or 'all'}:{host_key}"
    cached = _cache_get(_FACETS_CACHE, cache_key, _FACETS_CACHE_TTL)
    if cached is not None:
        return cached
    if not is_index_queryable(client, index):
        logger.warning("Skipping facet computation for %s because index health is %s", index, get_index_health(client, index))
        return _empty_search_facets()
    scope_filters = []
    if case_id:
        scope_filters.append({"term": {"case_id": case_id}})
    if evidence_id:
        scope_filters.append({"term": {"evidence_id": evidence_id}})
    if host_id and host_id not in ("unassigned", "conflicted"):
        host = db.get(CaseHost, host_id) if db else None
        if host and host.canonical_name:
            expanded = list(expand_host_filter(db, host.case_id, host.canonical_name))
            # Exact `terms` matches below only help artifact types whose
            # ingest enrichment populated host.evidence_host_id/identity_id
            # -- high-volume types like MFT only ever get a bare host.name,
            # and its casing ("WS01") does not necessarily match
            # canonical_name's lowercase storage convention. Add a
            # case-insensitive wildcard fallback (mirroring
            # search_service._host_id_filter) so those types still show up
            # in a host-scoped artifact-type facet instead of silently
            # vanishing from the Artifact Views dropdown for that host.
            scope_filters.append({
                "bool": {
                    "should": [
                        {"term": {"host.evidence_host_id": host_id}},
                        {"term": {"host.identity_id": host_id}},
                        {"terms": {"host.canonical": expanded}},
                        {"terms": {"host.name": expanded}},
                        *[
                            {"wildcard": {field: {"value": alias, "case_insensitive": True}}}
                            for field in ("host.name", "host.canonical")
                            for alias in expanded
                        ],
                    ],
                    "minimum_should_match": 1,
                }
            })
    elif host_scope in ("unassigned", "conflicted") or (host_id in ("unassigned", "conflicted")):
        scope_filters.append({
            "bool": {
                "should": [
                    {"bool": {"must_not": [{"exists": {"field": "host.evidence_host_id"}}]}},
                ],
                "minimum_should_match": 1,
            }
        })
    facets = {}
    for key, field in FACET_FIELDS.items():
        resolved_field = resolve_aggregatable_field(client, index, field)
        if not resolved_field:
            facets[key] = {}
            continue
        bucket_key = key.replace(".", "_")
        body = {"size": 0, "aggs": {bucket_key: {"terms": {"field": resolved_field, "size": 100}}}}
        if scope_filters:
            body["query"] = {"bool": {"filter": scope_filters}}
        try:
            result = client.search(index=index, body=body, params={"ignore_unavailable": "true"})
            facets[key] = {
                str(item.get("key") or "").strip(): int(item.get("doc_count") or 0)
                for item in result.get("aggregations", {}).get(bucket_key, {}).get("buckets", [])
                if str(item.get("key") or "").strip()
            }
            if key == "host.name":
                facets[key] = _group_host_facet(db, case_id, evidence_id, facets[key])
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not compute facets for %s using %s: %s", key, resolved_field, exc)
            facets[key] = {}
    for source_key, alias in FACET_ALIASES.items():
        facets.setdefault(alias, dict(facets.get(source_key) or {}))
    # DNS is a view across artifact types (matched by event.type), so the artifact.type facet
    # cannot say whether the case has any; count it directly so the UI offers it only when it does.
    dns_query: dict = {"bool": {"filter": [*scope_filters, {"terms": {"event.type": list(DNS_EVENT_TYPES)}}]}}
    try:
        dns_count = int(client.count(index=index, body={"query": dns_query}, params={"ignore_unavailable": "true"}).get("count") or 0)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not count DNS events for the facets: %s", exc)
        dns_count = 0
    facets["derived"] = {"dns": dns_count}
    return _cache_put(_FACETS_CACHE, cache_key, _FACETS_CACHE_TTL, facets)


@router.post("/api/search", response_model=SearchResponse)
def search_events(payload: SearchRequest) -> SearchResponse:
    return run_search(payload, timeline=False)


@router.get("/api/cases/{case_id}/search")
def search_case_events_and_findings(
    case_id: str,
    q: str = Query(default=""),
    search_mode: str = Query(default="smart"),
    exclude_q: str = Query(default=""),
    filters: str | None = Query(default=None),
    scope: str = Query(default="all"),
    evidence_id: str | None = Query(default=None),
    platform: str | None = Query(default=None),
    artifact_type: list[str] | None = Query(default=None),
    parser: list[str] | None = Query(default=None),
    exclude_artifact_type: list[str] | None = Query(default=None),
    exclude_parser: list[str] | None = Query(default=None),
    hide_routine: bool = Query(default=False),
    event_type: list[str] | None = Query(default=None),
    event_category: list[str] | None = Query(default=None),
    severity: list[str] | None = Query(default=None),
    risk_min: int | None = Query(default=None),
    risk_max: int | None = Query(default=None),
    status: list[str] | None = Query(default=None),
    confidence: list[str] | None = Query(default=None),
    finding_type: list[str] | None = Query(default=None),
    host: str | None = Query(default=None),
    host_id: str | None = Query(default=None),
    host_scope: str | None = Query(default=None),
    user: str | None = Query(default=None),
    exclude_host: str | None = Query(default=None),
    exclude_user: str | None = Query(default=None),
    process_name: str | None = Query(default=None),
    source_file: str | None = Query(default=None),
    source_category: str | None = Query(default=None),
    source: str | None = Query(default=None),
    exclude_source_file: str | None = Query(default=None),
    file_name: str | None = Query(default=None),
    file_path: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    hash: str | None = Query(default=None),
    url: str | None = Query(default=None),
    suspicious_reason: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    marked_only: bool = Query(default=False),
    marking_status: str | None = Query(default=None),
    marked_has_note: bool = Query(default=False),
    marked_in_finding: bool = Query(default=False),
    time_from: str | None = Query(default=None),
    time_to: str | None = Query(default=None),
    sort: str = Query(default="timestamp_desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=100, ge=1, le=500),
    cursor: str | None = Query(default=None),
    include_highlights: bool = Query(default=True),
    include_facets: bool = Query(default=True),
    include_filesystem_timeline: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> dict:
    params = build_search_v2_params(
        q=q,
        search_mode=search_mode,
        exclude_q=exclude_q,
        filters=filters,
        scope=scope,
        evidence_id=evidence_id,
        platform=platform,
        artifact_type=artifact_type,
        parser=parser,
        exclude_artifact_type=exclude_artifact_type,
        exclude_parser=exclude_parser,
        hide_routine=hide_routine,
        event_type=event_type,
        event_category=event_category,
        severity=severity,
        risk_min=risk_min,
        risk_max=risk_max,
        status=status,
        confidence=confidence,
        finding_type=finding_type,
        host=host,
        host_id=host_id,
        host_scope=host_scope,
        user=user,
        exclude_host=exclude_host,
        exclude_user=exclude_user,
        process_name=process_name,
        source_file=source_file,
        exclude_source_file=exclude_source_file,
        file_name=file_name,
        file_path=file_path,
        domain=domain,
        ip=ip,
        hash=hash,
        url=url,
        suspicious_reason=suspicious_reason,
        tag=tag,
        marked_only=marked_only,
        marking_status=marking_status,
        marked_has_note=marked_has_note,
        marked_in_finding=marked_in_finding,
        time_from=time_from,
        time_to=time_to,
        sort=sort,
        page=page,
        page_size=page_size,
        cursor=cursor,
        include_highlights=include_highlights,
        include_facets=include_facets,
        include_filesystem_timeline=include_filesystem_timeline,
    )
    params["source_category"] = source_category or source
    return search_case_v2(db, case_id, params)


@router.get("/api/cases/{case_id}/search/quick-filters")
def case_search_quick_filters(case_id: str) -> dict:
    return {"case_id": case_id, "items": search_quick_filters()}


@router.get("/api/cases/{case_id}/search/presets")
def case_search_presets(case_id: str, db: Session = Depends(get_db)) -> dict:
    """Predefined searches for every OS and source, each saying whether this case can answer it."""
    from app.services.search_presets import case_presets

    return case_presets(db, case_id)


@router.get("/api/cases/{case_id}/search/around-event/{event_id}")
def search_around_event(case_id: str, event_id: str, window: str = Query(default="30m"), page_size: int = Query(default=100, ge=1, le=200)) -> dict:
    return search_around_event_v2(case_id, event_id, window=window, page_size=page_size)


@router.get("/api/cases/{case_id}/search/related-to-finding/{finding_id}")
def search_related_to_finding(case_id: str, finding_id: str, page_size: int = Query(default=100, ge=1, le=200), db: Session = Depends(get_db)) -> dict:
    return search_related_to_finding_v2(db, case_id, finding_id, page_size=page_size)


@router.get("/api/cases/{case_id}/events/{event_id}/context")
def get_event_context(case_id: str, event_id: str, db: Session = Depends(get_db)) -> dict:
    return event_context_v2(db, case_id, event_id)


@router.get("/api/cases/{case_id}/search/entity")
def search_by_entity(
    case_id: str,
    type: str = Query(alias="type"),
    value: str = Query(alias="value"),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    params = build_search_v2_params(scope="events", page_size=page_size)
    normalized_type = type.strip().lower()
    if normalized_type == "file":
        params["file_path"] = value
    elif normalized_type == "domain":
        params["domain"] = value
    elif normalized_type == "ip":
        params["ip"] = value
    elif normalized_type == "user":
        params["user"] = value
    elif normalized_type == "host":
        params["host"] = value
    elif normalized_type == "process":
        params["process_name"] = value
    else:
        params["q"] = value
    return search_case_v2(db, case_id, params)


_MFT_MACB_EVENT_LABELS: dict[str, str] = {
    "si_created": "Created (SI)",
    "si_modified": "Modified (SI)",
    "si_accessed": "Accessed (SI)",
    "si_changed": "MFT entry changed (SI)",
    "fn_created": "Created (FN)",
    "fn_modified": "Modified (FN)",
    "fn_accessed": "Accessed (FN)",
    "fn_changed": "MFT entry changed (FN)",
}

_USN_EVENT_LABELS: dict[str, str] = {
    "file_created": "File created",
    "file_deleted": "File deleted",
    "file_rename_old_name": "Renamed (old name)",
    "file_rename_new_name": "Renamed (new name)",
    "file_modified": "Data modified",
    "file_metadata_changed": "Metadata changed",
    "usn_record": "USN record",
}


@router.get("/api/cases/{case_id}/file-history")
def get_file_history(
    case_id: str,
    path: str = Query(...),
    host: str | None = None,
    evidence_id: str | None = None,
    max_records: int = Query(default=1000, ge=1, le=5000),
) -> dict:
    """A single MFT record is a snapshot: its 8 MACB fields describe what is
    currently known about the file, not eight distinct moments someone
    observed it change. USN Journal records are the opposite -- each one is
    a discrete, timestamped, reason-coded event (created/deleted/renamed/
    modified) captured as it happened. Neither alone gives a reliable
    lifecycle; this merges both, chronologically, clearly labeled by source,
    without trying to deduplicate one against the other -- collapsing an MFT
    MACB point onto a USN event for the "same" change would assert a
    precision neither source actually supports on its own.
    """
    normalized_path = path.strip()
    if not normalized_path:
        raise HTTPException(status_code=400, detail="path is required")
    index = _resolve_index(case_id)
    if not index_exists(get_opensearch_client(), index):
        return {"path": normalized_path, "events": [], "mft_records": 0, "usn_records": 0}
    client = get_opensearch_client()

    filters: list[dict] = [{"term": {"case_id": case_id}}, {"term": {"file.path": normalized_path}}]
    if host:
        filters.append({"term": {"host.name": host}})
    if evidence_id:
        filters.append({"term": {"evidence_id": evidence_id}})

    def _fetch(artifact_type: str) -> list[dict]:
        body = {
            "query": {"bool": {"filter": [*filters, {"term": {"artifact.type": artifact_type}}]}},
            "sort": [{"@timestamp": {"order": "asc", "missing": "_last"}}],
            "size": max_records,
        }
        result = client.search(index=index, body=body, params={"ignore_unavailable": "true"})
        return [hit["_source"] for hit in result["hits"]["hits"]]

    mft_docs = _fetch("mft")
    usn_docs = _fetch("usn")

    events: list[dict] = []
    for doc in mft_docs:
        mft = doc.get("mft") or {}
        for field, label in _MFT_MACB_EVENT_LABELS.items():
            timestamp = mft.get(field)
            if not timestamp:
                continue
            events.append(
                {
                    "timestamp": timestamp,
                    "source": "mft",
                    "label": label,
                    "host": (doc.get("host") or {}).get("name"),
                    "evidence_id": doc.get("evidence_id"),
                    "mft_entry_number": mft.get("entry_number"),
                    "in_use": mft.get("in_use"),
                    "extension": (doc.get("file") or {}).get("extension") or mft.get("extension"),
                }
            )
    for doc in usn_docs:
        usn = doc.get("usn") or {}
        event_type = str((doc.get("event") or {}).get("type") or "usn_record")
        events.append(
            {
                "timestamp": usn.get("timestamp") or doc.get("@timestamp"),
                "source": "usn",
                "label": f"USN: {_USN_EVENT_LABELS.get(event_type, event_type)}",
                "host": (doc.get("host") or {}).get("name"),
                "evidence_id": doc.get("evidence_id"),
                "usn_reason": usn.get("reasons") or usn.get("reason"),
                "usn_file_reference": usn.get("file_reference"),
            }
        )

    events.sort(key=lambda item: str(item.get("timestamp") or ""))
    return {"path": normalized_path, "events": events, "mft_records": len(mft_docs), "usn_records": len(usn_docs)}


@router.post("/api/timeline", response_model=SearchResponse)
def timeline_events(payload: SearchRequest) -> SearchResponse:
    return run_search(payload, timeline=True)


@router.post("/api/siem", response_model=SearchResponse)
def siem_query(payload: SiemRequest) -> SearchResponse:
    return run_siem_query(payload)


def _facet_sample_values(facets: dict, field: str, limit: int = 5) -> list[str]:
    """Most frequent values of a facet ({value: count}) as samples."""
    buckets = facets.get(field) or {}
    if isinstance(buckets, dict):
        return [str(value) for value, _count in sorted(buckets.items(), key=lambda item: -int(item[1] or 0))[:limit]]
    return [str(value) for value in list(buckets)[:limit]]


@router.get("/api/siem/fields")
def siem_fields(case_id: str | None = None, sample_size: int = 25, db: Session = Depends(get_db)) -> dict:
    client = get_opensearch_client()
    index = _resolve_index(case_id)
    # Called as a function, so every parameter is passed: left out, the
    # Query()/Depends() defaults arrive as objects and the call fails.
    facets = search_facets(case_id, evidence_id=None, host_id=None, host_scope=None, db=db)
    indexed_fields: list[dict] = []
    normalized_fields = [
        "event.category",
        "event.type",
        "event.action",
        "event.severity",
        "artifact.type",
        "artifact.name",
        "artifact.parser",
        "host.name",
        "user.name",
        "process.name",
        "process.command_line",
        "process.path",
        "file.path",
        "file.name",
        "file.extension",
        "windows.event_id",
        "windows.channel",
        "windows.provider",
        "windows.logon_type",
        "windows.service_name",
        "windows.task_name",
        "network.source_ip",
        "network.destination_ip",
        "tags",
    ]
    if _index_available(index):
        try:
            mapping = client.indices.get_mapping(index=index)
            properties = next(iter(mapping.values())).get("mappings", {}).get("properties", {})
            for field_name in normalized_fields:
                resolved = resolve_aggregatable_field(client, index, field_name)
                sample_values = facets.get(field_name, [])
                field_type = "unknown"
                cursor = properties
                for part in field_name.split("."):
                    cursor = (cursor.get(part) or {}).get("properties", {}) if isinstance(cursor, dict) and part in cursor and "properties" in cursor.get(part, {}) else (cursor.get(part) if isinstance(cursor, dict) else {})
                    if isinstance(cursor, dict) and cursor.get("type"):
                        field_type = str(cursor.get("type"))
                indexed_fields.append(
                    {
                        "name": field_name,
                        "type": field_type,
                        "searchable": True,
                        "aggregatable": resolved is not None,
                        "sample_values": sample_values[:5],
                    }
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not inspect SIEM fields for %s: %s", index, exc)
    raw_fields_sample: list[dict] = []
    if _index_available(index):
        try:
            result = client.search(index=index, body={"size": sample_size, "_source": ["raw"]}, params={"ignore_unavailable": "true"})
            counts: dict[str, int] = {}
            values: dict[str, list[str]] = {}
            for hit in result.get("hits", {}).get("hits", []):
                raw = (hit.get("_source") or {}).get("raw") or {}
                if isinstance(raw, dict):
                    for key, value in raw.items():
                        counts[key] = counts.get(key, 0) + 1
                        if len(values.setdefault(key, [])) < 3 and value is not None:
                            values[key].append(str(value)[:120])
            raw_fields_sample = [
                {"name": f"raw.{name}", "count": count, "sample_values": values.get(name, []), "searchable": False, "aggregatable": False}
                for name, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
            ]
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not build raw SIEM sample fields for %s: %s", index, exc)
    return {
        "indexed_fields": indexed_fields,
        "normalized_fields": [
            {
                "name": field,
                "type": "known_normalized",
                "searchable": True,
                "aggregatable": resolve_aggregatable_field(client, index, field) is not None if _index_available(index) else False,
                "sample_values": _facet_sample_values(facets, field),
            }
            for field in normalized_fields
        ],
        "raw_fields_sample": raw_fields_sample[:100],
        "unmapped_raw_fields": [],
        "missing_common_fields": [],
        "message": "Raw fields are visible in event details but are not indexed/searchable unless mapped into normalized fields.",
    }


@router.get("/api/siem/external/links")
def siem_external_links(
    request: FastAPIRequest,
    db: Session = Depends(get_db),
    case_id: str | None = None,
    query: str | None = None,
    artifact_type: str | None = None,
    event_id: str | None = None,
    detection_id: str | None = None,
) -> dict:
    detection_filter = ""
    if detection_id:
        detection_filter = f'detection_id:"{detection_id}"'
    query_string = " AND ".join([part for part in [detection_filter, query] if part]) or None
    case_filter = f'case_id:"{case_id}"' if case_id else ""
    artifact_filter = f'artifact.type:"{artifact_type}"' if artifact_type else ""
    event_filter = f'event_id:"{event_id}"' if event_id else ""
    return {
        "case_filter": case_filter,
        "kql_or_lucene_query": " AND ".join([part for part in [case_filter, artifact_filter, event_filter, query_string] if part]) or "*",
        "copyable_filters": {
            "case_id": case_filter,
            "artifact_type": artifact_filter,
            "event_id": event_filter,
        },
    }


@router.get("/api/siem/query-history")
def siem_query_history() -> list[dict]:
    history = _load_json_setting(SIEM_HISTORY_KEY, [])
    return history if isinstance(history, list) else []


@router.post("/api/siem/query-history")
def save_siem_query_history(payload: dict) -> list[dict]:
    history = _load_json_setting(SIEM_HISTORY_KEY, [])
    entry = {
        "query": payload.get("query", "*"),
        "mode": payload.get("mode", "query_string"),
        "case_id": payload.get("case_id"),
        "time_from": payload.get("time_from"),
        "time_to": payload.get("time_to"),
        "saved_at": payload.get("saved_at"),
    }
    history = [entry, *history[:19]]
    _save_json_setting(SIEM_HISTORY_KEY, history)
    return history


@router.get("/api/cases/{case_id}/mft/extension-anomalies")
def mft_extension_anomalies(
    case_id: str,
    host: str | None = Query(default=None),
    min_files: int = Query(default=20, ge=2, le=100000),
    min_double_extension_ratio: float = Query(default=0.5, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
) -> dict:
    """Extensions that look like the result of a mass rename.

    Mass encryption is an aggregate event, not a property of any single file:
    one .baklava file is noise, twenty thousand is an incident. So this cannot
    be a row filter.

    The signal used is intrinsic rather than a whitelist. Trying to enumerate
    every legitimate Windows extension is a losing game (.mfl, .adml, .inf_loc,
    .ps1xml ... there is always one more), and every miss becomes a false
    positive. Instead: ransomware appends its extension to the existing name,
    so the files under a rename-created extension nearly all still carry their
    original document extension. Ordinary system extensions almost never do.
    That ratio separates the two without needing to know what Windows ships.
    """
    client = get_opensearch_client()
    index = _resolve_index(case_id)
    if not _index_available(index):
        return {"case_id": case_id, "min_files": min_files, "candidates": [], "warnings": ["No indexed events for this case."]}
    filters: list[dict] = [{"term": {"case_id": case_id}}, {"term": {"artifact.type": "mft"}}]
    if host:
        filters.append({"terms": {"host.name": [host, host.lower(), host.upper()]}})
    double_extension = {
        "regexp": {
            "file.name": {
                "value": rf".*\.({RANSOM_TARGET_EXTENSIONS})\.[-a-z0-9_]{{2,12}}",
                "case_insensitive": True,
            }
        }
    }
    body = {
        "size": 0,
        "query": {"bool": {"filter": filters}},
        "aggs": {
            "ext": {
                "terms": {"field": "file.extension", "size": 400, "order": {"_count": "desc"}},
                "aggs": {"double": {"filter": double_extension}},
            }
        },
    }
    try:
        result = client.search(index=index, body=body, params={"ignore_unavailable": "true"})
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not aggregate MFT extensions for %s: %s", case_id, exc)
        return {"case_id": case_id, "min_files": min_files, "candidates": [], "warnings": [f"Aggregation failed: {exc}"]}
    known_ransomware = {item.lower() for item in KNOWN_RANSOMWARE_EXTENSIONS}
    candidates = []
    for bucket in result.get("aggregations", {}).get("ext", {}).get("buckets", []):
        extension = str(bucket.get("key") or "").strip().lower()
        count = int(bucket.get("doc_count") or 0)
        if not extension or count < min_files:
            continue
        renamed = int((bucket.get("double") or {}).get("doc_count") or 0)
        ratio = renamed / count if count else 0.0
        if ratio < min_double_extension_ratio:
            continue
        candidates.append(
            {
                "extension": extension,
                "file_count": count,
                "renamed_file_count": renamed,
                "double_extension_ratio": round(ratio, 3),
                "known_ransomware": extension in known_ransomware,
            }
        )
    candidates.sort(key=lambda item: (-item["file_count"], item["extension"]))
    return {"case_id": case_id, "host": host, "min_files": min_files, "candidates": candidates[:50], "warnings": []}


@router.get("/api/siem/saved-searches")
def siem_saved_searches() -> list[dict]:
    searches = _load_json_setting(SIEM_SAVED_SEARCHES_KEY, [])
    return searches if isinstance(searches, list) else []


@router.post("/api/siem/saved-searches")
def create_siem_saved_search(payload: dict) -> dict:
    searches = _load_json_setting(SIEM_SAVED_SEARCHES_KEY, [])
    entry = {
        "id": payload.get("id"),
        "name": payload.get("name"),
        "query": payload.get("query", "*"),
        "mode": payload.get("mode", "query_string"),
        "case_id": payload.get("case_id"),
        "time_from": payload.get("time_from"),
        "time_to": payload.get("time_to"),
        "dsl": payload.get("dsl"),
    }
    searches = [entry, *[item for item in searches if item.get("id") != entry["id"]]]
    _save_json_setting(SIEM_SAVED_SEARCHES_KEY, searches[:50])
    return entry


@router.delete("/api/siem/saved-searches/{search_id}")
def delete_siem_saved_search(search_id: str) -> dict:
    searches = _load_json_setting(SIEM_SAVED_SEARCHES_KEY, [])
    searches = [item for item in searches if item.get("id") != search_id]
    _save_json_setting(SIEM_SAVED_SEARCHES_KEY, searches)
    return {"status": "deleted"}
