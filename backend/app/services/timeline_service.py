from __future__ import annotations

import base64
from bisect import bisect_left, bisect_right
import hashlib
import json
import re
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from dateutil import parser as date_parser
from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.activity import log_activity
from app.core.config import get_settings
from app.core.opensearch import fetch_event_by_id
from app.models.artifact import Artifact
from app.models.case import Case
from app.models.detection_result import DetectionResult
from app.models.evidence import Evidence
from app.models.event_marking import EventMarking
from app.models.finding import Finding, FindingStatus
from app.services.mitre_tactics import primary_tactic
from app.models.incident_timeline_draft import IncidentTimelineDraft
from app.models.timeline_bookmark import TimelineBookmark, TimelineBookmarkCategory, TimelineBookmarkImportance
from app.services.case_capabilities import capability_route
from app.services.command_history import get_command_history
from app.services.host_identity import normalize_host_alias, resolve_canonical_host
from app.services.investigation_memory import (
    add_event_source_provenance,
    memory_timeline_items,
    normalize_source_category,
    wants_memory_source,
    wants_non_memory_source,
)
from app.services.indicator_resolution import extract_and_resolve_indicators
from app.services.search_service import (
    _artifact_type_values,
    _dedupe,
    _format_event_result,
    _format_finding_result,
    _parse_time,
    _parse_window,
    _risk_bucket,
    _sort_mixed_items,
    search_events_v2,
    search_findings_v2,
    search_related_to_finding as search_related_to_finding_v2,
)


INCIDENT_PHASES = [
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
    "cleanup",
    "unknown",
]
_INCIDENT_DRAFT_CACHE: dict[str, tuple[datetime, dict[str, Any]]] = {}
_INCIDENT_DRAFT_CACHE_SECONDS = 300
INCIDENT_TIMELINE_BUILDER_VERSION = "v2"
# How many findings / analyst markings a single incident timeline build pulls.
# Whenever one of these caps is actually hit the build emits a warning, because
# an incident timeline that quietly drops the analyst's own curated evidence is
# worse than a slow one.
INCIDENT_TIMELINE_SOURCE_LIMIT = 500

# Floor of the "medium" risk bucket used across the product (see
# command_history._risk_bucket). Commands below it carry no scorer signal at all.
INCIDENT_COMMAND_RISK_MIN = 25

DEFAULT_INCIDENT_TIMELINE_SOURCES = [
    "marked_events",
    "findings",
    "command_history",
    "defender",
    "memory",
]
TIMELINE_QUICK_FILTERS = [
    {"id": "high_risk", "label": "High risk", "params": {"risk_min": 70}},
    {"id": "findings_only", "label": "Findings only", "params": {"include_findings": True, "kind": "finding"}},
    {"id": "process_executions", "label": "Process executions", "params": {"event_type": ["process_start"]}},
    {"id": "downloads", "label": "Downloads", "params": {"event_type": ["file_downloaded"]}},
    {"id": "defender_detections", "label": "Defender detections", "params": {"artifact_type": ["defender", "detection"]}},
    {"id": "persistence", "label": "Persistence", "params": {"event_category": ["persistence"]}},
    {"id": "network", "label": "Network", "params": {"event_category": ["network"]}},
    {"id": "cloud_usb", "label": "Cloud / USB", "params": {"artifact_type": ["cloud", "cloud_sync", "usb"]}},
    {"id": "deleted_files", "label": "Deleted files", "params": {"event_type": ["file_deleted"]}},
    {"id": "memory_volatility", "label": "Memory (Volatility)", "params": {"artifact_type": ["volatility"]}},
    {"id": "memory_memprocfs", "label": "Memory (MemProcFS)", "params": {"artifact_type": ["memprocfs"]}},
    {"id": "key_events", "label": "Key events", "params": {"key_events_only": True}},
]


def _encode_cursor(offset: int) -> str | None:
    if offset < 0:
        return None
    return base64.urlsafe_b64encode(str(offset).encode("utf-8")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        return max(0, int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Invalid cursor") from exc


def _normalize_iso(value: str | datetime | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = date_parser.parse(str(value))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


_MFT_MACB_TIMELINE_FIELDS: dict[str, str] = {
    "si_created": "MFT: Created (SI)",
    "si_modified": "MFT: Modified (SI)",
    "si_accessed": "MFT: Accessed (SI)",
    "si_changed": "MFT: Entry changed (SI)",
    "fn_created": "MFT: Created (FN)",
    "fn_modified": "MFT: Modified (FN)",
    "fn_accessed": "MFT: Accessed (FN)",
    "fn_changed": "MFT: Entry changed (FN)",
}


def _mft_macb_timeline_points(compact_item: dict[str, Any], *, time_from: datetime | None, time_to: datetime | None) -> list[dict[str, Any]]:
    """An MFT document already contributes one timeline entry at its single
    derived @timestamp (whichever MACB field won _infer_timestamp_for_mft's
    priority race). Browsing a specific hour should also surface this same
    file's OTHER known MACB points if they land in that same window --
    otherwise "this file was also modified at 14:32" never appears just
    because "changed" (a different field) happened to win the priority race.
    Only expands documents already fetched for the window (bounded by
    time_from/time_to on the primary @timestamp) -- a file whose primary
    timestamp falls outside the requested window is not retroactively
    pulled in just because a secondary MACB point falls inside it; doing
    that would require querying every MACB field, not just @timestamp.
    """
    raw = compact_item.get("raw") or {}
    if str(compact_item.get("artifact_type") or "") != "mft":
        return []
    mft = raw.get("mft") if isinstance(raw.get("mft"), dict) else {}
    if not mft:
        return []
    primary_precision = str(raw.get("timestamp_precision") or "")
    primary_field = primary_precision[len("mft_") :] if primary_precision.startswith("mft_") else None
    points: list[dict[str, Any]] = []
    for field, label in _MFT_MACB_TIMELINE_FIELDS.items():
        if field == primary_field:
            continue
        value = mft.get(field)
        if not value:
            continue
        parsed = _parse_time(str(value))
        if parsed is None:
            continue
        if time_from and parsed < time_from:
            continue
        if time_to and parsed > time_to:
            continue
        point = dict(compact_item)
        point["id"] = f"{compact_item.get('id')}::{field}"
        point["timestamp"] = value
        point["time_bucket"] = None
        point["title"] = label
        point["event_type"] = f"mft_{field}"
        points.append(point)
    return points


def _compact_event_row(row: dict[str, Any], *, related_finding_ids: list[str] | None = None, bookmark: TimelineBookmark | None = None) -> dict[str, Any]:
    raw = dict(row.get("raw") or {})
    return {
        "id": row.get("id"),
        "kind": "event",
        "timestamp": row.get("timestamp"),
        "time_bucket": None,
        "title": row.get("title"),
        "summary": row.get("summary"),
        "artifact_type": row.get("artifact_type"),
        "parser": row.get("parser"),
        "event_type": row.get("event_type"),
        "event_category": ((raw.get("event") or {}) if isinstance(raw.get("event"), dict) else {}).get("category"),
        "risk_score": int(row.get("risk_score") or 0),
        "severity": row.get("severity"),
        "host": row.get("host"),
        "user": row.get("user"),
        "evidence_id": raw.get("evidence_id"),
        "source_file": row.get("source_file"),
        "key_entity": _event_key_entity(raw),
        "related_finding_ids": related_finding_ids or [],
        "related_process_node_ids": _event_process_nodes(raw),
        "is_key_event": bool(bookmark),
        "bookmark": _serialize_bookmark(bookmark) if bookmark else None,
        "data_quality": list(raw.get("data_quality") or []),
        "raw": raw,
    }


def _compact_event_row_lightweight(row: dict[str, Any], *, related_finding_ids: list[str] | None = None) -> dict[str, Any]:
    raw = dict(row.get("raw") or {})
    compact_raw: dict[str, Any] = {}
    for key in ("id", "event_id", "stable_event_id", "evidence_id", "case_id", "source_file", "risk_score", "timestamp_precision"):
        if raw.get(key) is not None:
            compact_raw[key] = raw.get(key)
    for key in ("artifact", "event", "process", "file", "url", "browser", "network", "windows", "user", "host", "powershell", "amcache", "shimcache", "jumplist", "scheduled_task", "mft", "usn"):
        value = raw.get(key)
        if isinstance(value, dict) and value:
            compact_raw[key] = value
    return {
        "id": row.get("id"),
        "kind": "event",
        "timestamp": row.get("timestamp"),
        "time_bucket": None,
        "title": row.get("title"),
        "summary": row.get("summary"),
        "artifact_type": row.get("artifact_type"),
        "parser": row.get("parser"),
        "event_type": row.get("event_type"),
        "event_category": ((compact_raw.get("event") or {}) if isinstance(compact_raw.get("event"), dict) else {}).get("category"),
        "risk_score": int(row.get("risk_score") or 0),
        "severity": row.get("severity"),
        "host": row.get("host"),
        "user": row.get("user"),
        "evidence_id": compact_raw.get("evidence_id"),
        "source_file": row.get("source_file"),
        "key_entity": _event_key_entity(compact_raw),
        "related_finding_ids": related_finding_ids or [],
        "related_process_node_ids": _event_process_nodes(compact_raw),
        "is_key_event": False,
        "bookmark": None,
        "data_quality": list(compact_raw.get("data_quality") or []),
        "raw": compact_raw,
    }


def _compact_finding_row(row: dict[str, Any], *, bookmark: TimelineBookmark | None = None) -> dict[str, Any]:
    raw = dict(row.get("raw") or {})
    return {
        "id": row.get("id"),
        "kind": "finding",
        "timestamp": row.get("timestamp"),
        "time_bucket": None,
        "title": row.get("title"),
        "summary": row.get("summary"),
        "artifact_type": row.get("artifact_type"),
        "event_type": row.get("event_type"),
        "event_category": "finding",
        "risk_score": int(row.get("risk_score") or 0),
        "severity": row.get("severity"),
        "host": row.get("host"),
        "user": row.get("user"),
        "evidence_id": raw.get("evidence_id"),
        "source_file": None,
        "key_entity": _finding_key_entity(raw),
        "related_finding_ids": [str(row.get("id"))],
        "related_process_node_ids": list(raw.get("related_process_node_ids") or []),
        "is_key_event": bool(bookmark),
        "bookmark": _serialize_bookmark(bookmark) if bookmark else None,
        "data_quality": list(raw.get("data_quality") or []),
        "raw": raw,
    }


def _compact_bookmark_row(bookmark: TimelineBookmark, *, event: dict[str, Any] | None = None, case_id: str | None = None, db: Session | None = None) -> dict[str, Any]:
    raw = event or {}
    source_event = _compact_event_row(_format_event_result({"_id": raw.get("id"), "_source": raw}, case_id=case_id, db=db), bookmark=bookmark) if raw else None
    return {
        "id": bookmark.id,
        "kind": "bookmark",
        "timestamp": _normalize_iso(bookmark.timestamp),
        "time_bucket": None,
        "title": bookmark.title,
        "summary": bookmark.summary or bookmark.note or "",
        "artifact_type": source_event.get("artifact_type") if source_event else "bookmark",
        "event_type": source_event.get("event_type") if source_event else bookmark.category.value,
        "event_category": "bookmark",
        "risk_score": source_event.get("risk_score") if source_event else 0,
        "severity": bookmark.importance.value,
        "host": source_event.get("host") if source_event else None,
        "user": source_event.get("user") if source_event else None,
        "evidence_id": (source_event.get("evidence_id") if source_event else None),
        "source_file": source_event.get("source_file") if source_event else None,
        "key_entity": source_event.get("key_entity") if source_event else None,
        "related_finding_ids": [bookmark.finding_id] if bookmark.finding_id else [],
        "related_process_node_ids": source_event.get("related_process_node_ids") if source_event else [],
        "is_key_event": True,
        "bookmark": _serialize_bookmark(bookmark),
        "data_quality": [],
        "raw": raw,
    }


def _event_process_nodes(raw: dict[str, Any]) -> list[str]:
    process = raw.get("process") or {}
    if not isinstance(process, dict):
        return []
    values = [process.get("entity_id"), process.get("guid")]
    return [str(value) for value in values if value]


def _event_key_entity(raw: dict[str, Any]) -> str | None:
    for value in (
        ((raw.get("file") or {}) if isinstance(raw.get("file"), dict) else {}).get("path"),
        ((raw.get("process") or {}) if isinstance(raw.get("process"), dict) else {}).get("command_line"),
        ((raw.get("process") or {}) if isinstance(raw.get("process"), dict) else {}).get("path"),
        ((raw.get("download") or {}) if isinstance(raw.get("download"), dict) else {}).get("target_path"),
        ((raw.get("dns") or {}) if isinstance(raw.get("dns"), dict) else {}).get("domain"),
        ((raw.get("url") or {}) if isinstance(raw.get("url"), dict) else {}).get("full"),
        ((raw.get("network") or {}) if isinstance(raw.get("network"), dict) else {}).get("destination_ip"),
    ):
        if value:
            return str(value)
    return None


def _finding_key_entity(raw: dict[str, Any]) -> str | None:
    for collection_name in ("related_files", "related_domains", "related_ips", "related_hosts", "related_users"):
        values = raw.get(collection_name) or []
        if values:
            return str(values[0])
    return None


def _serialize_bookmark(bookmark: TimelineBookmark) -> dict[str, Any]:
    return {
        "id": bookmark.id,
        "case_id": bookmark.case_id,
        "event_id": bookmark.event_id,
        "stable_event_id": bookmark.stable_event_id,
        "finding_id": bookmark.finding_id,
        "timestamp": _normalize_iso(bookmark.timestamp),
        "title": bookmark.title,
        "summary": bookmark.summary,
        "note": bookmark.note,
        "category": bookmark.category.value,
        "importance": bookmark.importance.value,
        "created_at": _normalize_iso(bookmark.created_at),
        "updated_at": _normalize_iso(bookmark.updated_at),
        "created_by": bookmark.created_by,
        "order_index": bookmark.order_index,
        "include_in_report": bookmark.include_in_report,
        "remap_status": bookmark.remap_status,
    }


def _matches_timeline_filters(item: dict[str, Any], params: dict[str, Any]) -> bool:
    kind = str(params.get("kind") or "").strip().lower()
    if kind and str(item.get("kind") or "").lower() != kind:
        return False

    # Same aliases as the OpenSearch filter ("memprocfs" -> every memprocfs_* type, ...).
    artifact_types = set(_artifact_type_values([str(value) for value in params.get("artifact_type") or []]))
    if artifact_types and str(item.get("artifact_type") or "").strip().lower() not in artifact_types:
        return False

    event_types = {str(value).strip().lower() for value in params.get("event_type") or [] if str(value).strip()}
    if event_types and str(item.get("event_type") or "").strip().lower() not in event_types:
        return False

    event_categories = {str(value).strip().lower() for value in params.get("event_category") or [] if str(value).strip()}
    if event_categories and str(item.get("event_category") or "").strip().lower() not in event_categories:
        return False

    risk_score = int(item.get("risk_score") or 0)
    risk_min = params.get("risk_min")
    risk_max = params.get("risk_max")
    if risk_min is not None and risk_score < int(risk_min):
        return False
    if risk_max is not None and risk_score > int(risk_max):
        return False

    host = str(params.get("host") or "").strip().lower()
    if host and str(item.get("host") or "").strip().lower() != host:
        return False

    user = str(params.get("user") or "").strip().lower()
    if user and str(item.get("user") or "").strip().lower() != user:
        return False

    evidence_id = str(params.get("evidence_id") or "").strip()
    if evidence_id and str(item.get("evidence_id") or "").strip() != evidence_id:
        return False

    return True


def _event_map_for_ids(case_id: str, event_ids: list[str]) -> dict[str, dict[str, Any]]:
    items: dict[str, dict[str, Any]] = {}
    for event_id in _dedupe(event_ids):
        event = fetch_event_by_id(case_id, event_id, event_index=None, opensearch_id=event_id) or fetch_event_by_id(case_id, event_id, event_index=None, opensearch_id=None)
        if event:
            items[event_id] = {"id": event_id, **event}
    return items


def _timeline_groups(items: list[dict[str, Any]], group_by: str) -> list[dict[str, Any]]:
    if group_by not in {"hour", "day"}:
        return []
    buckets: dict[str, dict[str, Any]] = {}
    for item in items:
        timestamp = item.get("timestamp")
        if not timestamp:
            continue
        parsed = _parse_time(str(timestamp))
        if not parsed:
            continue
        bucket = parsed.replace(minute=0, second=0, microsecond=0) if group_by == "hour" else parsed.replace(hour=0, minute=0, second=0, microsecond=0)
        bucket_key = bucket.isoformat().replace("+00:00", "Z")
        entry = buckets.setdefault(
            bucket_key,
            {
                "key": bucket_key,
                "label": bucket.strftime("%d %b %Y %H:00") if group_by == "hour" else bucket.strftime("%d %b %Y"),
                "count": 0,
                "high_risk_count": 0,
            },
        )
        entry["count"] += 1
        if int(item.get("risk_score") or 0) >= 70 or str(item.get("severity") or "") in {"high", "critical"}:
            entry["high_risk_count"] += 1
        item["time_bucket"] = bucket_key
    return [buckets[key] for key in sorted(buckets.keys())]


def _timeline_facets(items: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    facets = {
        "artifact_type": Counter(),
        "event_type": Counter(),
        "risk_bucket": Counter(),
        "host": Counter(),
        "user": Counter(),
        "evidence": Counter(),
        "kind": Counter(),
    }
    for item in items:
        if item.get("artifact_type"):
            facets["artifact_type"][str(item["artifact_type"])] += 1
        if item.get("event_type"):
            facets["event_type"][str(item["event_type"])] += 1
        facets["risk_bucket"][_risk_bucket(int(item.get("risk_score") or 0))] += 1
        if item.get("host"):
            facets["host"][str(item["host"])] += 1
        if item.get("user"):
            facets["user"][str(item["user"])] += 1
        if item.get("evidence_id"):
            facets["evidence"][str(item["evidence_id"])] += 1
        facets["kind"][str(item.get("kind") or "event")] += 1
    return {key: dict(value) for key, value in facets.items()}


def _incident_search_url(case_id: str, item: dict[str, Any]) -> str:
    params: list[str] = []
    if item.get("event_id"):
        params.append(f"event_id={item['event_id']}")
    if item.get("evidence_id"):
        params.append(f"evidence_id={item['evidence_id']}")
    if item.get("host"):
        params.append(f"host={item['host']}")
    if item.get("query"):
        from urllib.parse import quote_plus

        params.append(f"q={quote_plus(str(item['query']))}")
    return f"/cases/{case_id}/search" + (f"?{'&'.join(params)}" if params else "")


def _incident_search_around_url(case_id: str, item: dict[str, Any], *, query: str | None = None, minutes: int = 5) -> str:
    from urllib.parse import quote_plus

    params = ["view=timeline"]
    if item.get("host"):
        params.append(f"host={quote_plus(str(item['host']))}")
    if query:
        params.append(f"q={quote_plus(query)}")
    timestamp = _parse_time(str(item.get("timestamp") or ""))
    if timestamp:
        delta = timedelta(minutes=minutes)
        params.append(f"time_from={(timestamp - delta).isoformat()}")
        params.append(f"time_to={(timestamp + delta).isoformat()}")
    return f"/cases/{case_id}/search?{'&'.join(params)}"


def _incident_execution_story_url(case_id: str, event_id: str | None, evidence_id: str | None, host: str | None) -> str | None:
    if not event_id:
        return None
    from urllib.parse import quote_plus

    params = [f"story_event_id={quote_plus(str(event_id))}", "mode=execution_story"]
    if evidence_id:
        params.append(f"evidence_id={quote_plus(str(evidence_id))}")
    if host:
        params.append(f"host={quote_plus(str(host))}")
    return f"{capability_route('windows.execution.stories', case_id)}?{'&'.join(params)}"


def _fallback_display_host(host: str | None) -> str | None:
    normalized = normalize_host_alias(host)
    if not normalized:
        return None
    short = normalized.split(".", 1)[0]
    if short and short not in {"localhost", "unknown", "-"}:
        return short.upper()
    return normalized.upper()


def _canonical_incident_host(
    db: Session,
    case_id: str,
    host: Any,
    cache: dict[str, dict[str, Any] | None],
) -> tuple[str | None, str | None]:
    raw = str(host or "").strip()
    if not raw:
        return None, None
    key = raw.lower()
    if key not in cache:
        try:
            cache[key] = resolve_canonical_host(db, case_id, raw)
        except Exception:  # noqa: BLE001
            cache[key] = None
    resolved = cache.get(key) or {}
    resolved_name = resolved.get("display_name") or resolved.get("canonical_name")
    display = _fallback_display_host(str(resolved_name or raw)) or str(resolved_name or raw)
    alias = raw if raw and raw.lower() != display.lower() else None
    return display, alias


def _canonicalize_incident_item_hosts(db: Session, case_id: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cache: dict[str, dict[str, Any] | None] = {}
    output: list[dict[str, Any]] = []
    for item in items:
        row = dict(item)
        host, alias = _canonical_incident_host(db, case_id, row.get("host"), cache)
        if host:
            row["host"] = host
            if alias:
                row["host_alias"] = alias
            row["search_url"] = _incident_search_url(case_id, row)
            row["execution_story_url"] = _incident_execution_story_url(case_id, row.get("event_id"), row.get("evidence_id"), host)
        output.append(row)
    return output


# Finding types that name a real ATT&CK-style concept without carrying a phase
# word in the string itself. Anything whose name already contains its phase --
# "persistence_execution", "credential_access_dump" -- is handled structurally
# by _phase_from_finding_type and does not belong here.
_FINDING_TYPE_PHASE_ALIASES = {
    "process_chain": "execution",
    "suspicious_process_chain": "execution",
    "autorun": "persistence",
    "startup_item": "persistence",
    "scheduled_task": "persistence",
    "service_install": "persistence",
    "registry_run_key": "persistence",
    "credential_dump": "credential_access",
    "kerberoasting": "credential_access",
    "dcsync": "credential_access",
    "data_staging": "collection",
    "data_transfer": "exfiltration",
    "ransomware": "impact",
    "inhibit_system_recovery": "impact",
    "log_clearing": "defense_evasion",
    "av_tampering": "defense_evasion",
}


def _phase_from_finding_type(value: str) -> str | None:
    """Map the finding-type taxonomy onto the incident-phase vocabulary.

    These two vocabularies grew separately and the fallback used to require
    exact equality, so a single near-miss was fatal: a case whose findings are
    all typed "persistence_execution" got every one of them classified
    "unknown", because the phase is spelled "persistence". Match structurally
    on the phase component instead, longest phase first so "credential_access"
    is not shadowed by a shorter name.
    """
    normalized = re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")
    if not normalized:
        return None
    if normalized in INCIDENT_PHASES and normalized != "unknown":
        return normalized
    for phase in sorted(INCIDENT_PHASES, key=len, reverse=True):
        if phase == "unknown":
            continue
        if normalized.startswith(f"{phase}_") or normalized.endswith(f"_{phase}"):
            return phase
    return _FINDING_TYPE_PHASE_ALIASES.get(normalized)


def _infer_incident_phase(text: str, *, fallback: str = "unknown") -> tuple[str, str]:
    # Every token here must describe attacker tradecraft, never an artefact of
    # one investigation. Literal indicators from a past case (an IP, a specific
    # filename) and words that occur throughout normal Windows ("onedrive",
    # "desktop", "downloads") do not identify a phase: they mislabel healthy
    # hosts with confidence, which is worse than leaving a row unclassified.
    lower = text.lower()
    if any(token in lower for token in ("psexec", "psexesvc", "\\\\ws", "winrs", "wmic ", "ssh -", "scp ", "sshpass")):
        return "lateral_movement", "medium"
    if any(token in lower for token in ("rubeus", "kerberoast", "dcsync", "mimikatz", "lsass", "sekurlsa", "/etc/shadow", "unshadow", "keychain", "dump-keychain")):
        return "credential_access", "medium"
    if any(token in lower for token in ("whoami", "nltest", "ipconfig", "net view", "net group", "net user", "hostname", "uname -a", "cat /etc/passwd", "ifconfig", "dscl ")):
        return "discovery", "medium"
    if any(token in lower for token in ("-ep bypass", "executionpolicy bypass", "-nop", "-w hidden", "powershell", "cmd.exe /c")):
        return "execution", "medium"
    if any(token in lower for token in ("schtasks", "runonce", "\\startup\\", "currentversion\\run", "crontab", "systemctl enable", "authorized_keys", "launchctl load", "/library/launchdaemons")):
        return "persistence", "medium"
    if any(token in lower for token in ("disablerealtimemonitoring", "defender", "tamper", "wevtutil", "clear-eventlog", "history -c", "unset histfile", "setenforce 0")):
        return "defense_evasion", "medium"
    if any(token in lower for token in ("filezilla", "exfil", "megasync", "rclone")):
        return "exfiltration", "medium"
    if any(token in lower for token in (".encrypted", ".locked", "ransom", "encryptor")):
        return "impact", "medium"
    inferred = _phase_from_finding_type(fallback)
    if inferred:
        return inferred, "high"
    return "unknown", "low"


def _linked_finding_phase(db: Session, finding_id: str | None, known: dict[str, tuple[str, str]]) -> tuple[str, str] | None:
    """Phase of the finding a marked event is attached to (the analyst placed
    the event in that finding's story), or None if unknown/unclassified."""
    if not finding_id:
        return None
    if finding_id not in known:
        try:
            finding = db.get(Finding, finding_id)
        except Exception:  # noqa: BLE001 - fakes without get()
            finding = None
        known[finding_id] = _finding_incident_phase(finding, f"{finding.title} {finding.description or ''}") if finding else ("unknown", "low")
    phase, confidence = known[finding_id]
    return (phase, confidence) if phase != "unknown" else None


def _finding_incident_phase(finding: Finding, text: str) -> tuple[str, str]:
    """Phase of a finding, from its most structured classification first.

    A finding typed with a phase name ("lateral_movement", "persistence_*") or
    tagged with MITRE techniques says what it is; keywords in its free text are
    only a fallback. Trying keywords first labelled a ransomware finding
    "execution" because its description mentions PowerShell.
    """
    typed = _phase_from_finding_type(str(finding.finding_type or ""))
    if typed:
        return typed, "high"
    tactic = primary_tactic([*(finding.mitre or []), *(finding.tags or [])])
    if tactic in INCIDENT_PHASES:
        return tactic, "high"
    return _infer_incident_phase(text)


_COMMAND_TITLE_MAX_CHARS = 90


def _command_incident_title(command: dict[str, Any], command_text: str) -> str:
    """Title that identifies which command, not just what launched it.

    Titling these "<launcher> command" gave a timeline dozens of rows reading
    "powershell.exe command", with the one thing that separates the attacker's
    invocation from the platform's own left in the summary. Lead with the
    command itself and keep the launcher as context.
    """
    launcher = str(command.get("launcher") or command.get("shell_family") or "Command").strip()
    text = " ".join(str(command_text or "").split())
    if not text:
        return f"{launcher} command"
    if len(text) > _COMMAND_TITLE_MAX_CHARS:
        text = text[: _COMMAND_TITLE_MAX_CHARS - 1].rstrip() + "\u2026"
    return f"{launcher}: {text}" if launcher and launcher.lower() not in text.lower() else text


def _incident_item(
    case_id: str,
    *,
    source: str,
    title: str,
    summary: str = "",
    timestamp: Any = None,
    host: str | None = None,
    phase: str = "unknown",
    phase_confidence: str = "low",
    artifact_type: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    risk_score: int | None = None,
    event_id: str | None = None,
    evidence_id: str | None = None,
    finding_id: str | None = None,
    command_id: str | None = None,
    query: str | None = None,
    notes: str = "",
    status: str | None = None,
    confidence: str | None = None,
    source_type: str | None = None,
) -> dict[str, Any]:
    phase = phase if phase in INCIDENT_PHASES else "unknown"
    source_type = source_type or _timeline_source_type(source)
    item = {
        "id": f"{source}:{event_id or finding_id or command_id or title}:{host or ''}:{phase}",
        "timestamp": _normalize_iso(timestamp) if timestamp else None,
        "host": host,
        "phase": phase,
        "phase_confidence": phase_confidence,
        "confidence": confidence,
        "title": title,
        "summary": summary,
        "source": source,
        "source_type": source_type,
        "artifact_type": artifact_type,
        "event_type": event_type,
        "severity": severity,
        "risk_score": int(risk_score or 0),
        "event_id": event_id,
        "evidence_id": evidence_id,
        "finding_id": finding_id,
        "command_id": command_id,
        "query": query,
        "notes": notes,
        "included": True,
    }
    if status:
        item["status"] = status
    if confidence:
        item["confidence"] = confidence
    item["provenance_badge"] = _timeline_provenance_badge(item)
    item["search_url"] = _incident_search_url(case_id, item)
    item["execution_story_url"] = _incident_execution_story_url(case_id, event_id, evidence_id, host)
    return item


def _timeline_source_type(source: str | None) -> str:
    normalized = str(source or "").strip().lower()
    mapping = {
        "finding": "finding",
        "marked_event": "marked_event",
        "defender": "defender_detection",
        "command_history": "command_history",
        "sigma": "sigma_detection",
        "sigma_detection": "sigma_detection",
        "execution_story": "execution_story",
        "heuristic": "heuristic_candidate",
        "heuristic_candidate": "heuristic_candidate",
    }
    return mapping.get(normalized, normalized or "unknown")


def _timeline_provenance_badge(item: dict[str, Any]) -> str:
    confidence = str(item.get("confidence") or "").lower()
    source_type = str(item.get("source_type") or item.get("source") or "").lower()
    if confidence == "analyst_verified":
        return "Analyst verified"
    if source_type == "finding":
        return "Finding"
    if source_type == "marked_event":
        return "Marked event"
    if source_type == "defender_detection":
        return "Defender"
    if source_type == "command_history":
        return "Command History"
    if source_type == "heuristic_candidate":
        return "Suggested"
    return source_type.replace("_", " ").title() or "Unknown"


def _classify_story_target(item: dict[str, Any]) -> dict[str, str]:
    source_type = str(item.get("source_type") or item.get("source") or "").lower()
    artifact_type = str(item.get("artifact_type") or "").lower()
    event_type = str(item.get("event_type") or "").lower()
    phase = str(item.get("phase") or "").lower()
    text = " ".join(str(item.get(key) or "") for key in ("title", "summary", "query", "notes")).lower()
    has_event = bool(item.get("event_id"))
    has_story = bool(item.get("execution_story_url"))
    has_command = bool(item.get("command_id")) or source_type == "command_history"

    if source_type == "defender_detection" or artifact_type == "defender":
        return {
            "story_target_type": "defender_detection",
            "story_target_confidence": "high" if has_event else "medium",
            "story_target_reason": "defender event present",
            "story_primary_action": "Open Defender bundle",
        }
    if phase == "lateral_movement" or any(token in text for token in ("psexec", "psexesvc", "lateral", " -> ", "\\\\ws", "\\\\srv", "\\\\dc")):
        return {
            "story_target_type": "lateral_movement",
            "story_target_confidence": "high" if has_command or has_event else "medium",
            "story_target_reason": "multi-host movement or remote execution indicator",
            "story_primary_action": "Open Movement Story",
        }
    # "windows_event" covers every evtx-sourced record (service installs,
    # logons, Kerberos ticket requests, ...), not just process creation --
    # matching on it alone routed non-process events (e.g. a Service
    # Control Manager 7045 "service_created" record whose summary happens
    # to mention a ".exe" path) straight to "exact_process", landing users
    # on a process tree with nothing to draw. Require the underlying
    # event's own type to actually be a process-creation event instead.
    processish_artifacts = {"process", "command_history", "powershell", "sysmon", "security"}
    process_creation_event_types = {"process_start"}
    command_tokens = ("powershell", "cmd", ".ps1", ".exe", "-ep", "-nop", "noexit", "rundll32")
    if has_story and has_event and (event_type in process_creation_event_types or artifact_type in processish_artifacts or has_command or phase == "execution") and any(token in text for token in command_tokens):
        return {
            "story_target_type": "exact_process",
            "story_target_confidence": "high",
            "story_target_reason": "source event has process identity",
            "story_primary_action": "Open Execution Story",
        }
    if has_command:
        return {
            "story_target_type": "command",
            "story_target_confidence": "medium",
            "story_target_reason": "command history item present",
            "story_primary_action": "Open Command Bundle",
        }
    file_artifacts = {"mft", "filesystem", "recentdocs", "opensavemru", "userassist", "lnk", "jumplist", "amcache", "shimcache"}
    file_tokens = (".iso", ".lnk", ".encrypted", ".locked", "readme.txt", "\\users\\", "/users/", "content.outlook")
    if artifact_type in file_artifacts or any(token in text for token in file_tokens):
        return {
            "story_target_type": "file_artifact",
            "story_target_confidence": "high" if artifact_type in file_artifacts else "medium",
            "story_target_reason": "artifact/file evidence only",
            "story_primary_action": "Open File Story",
        }
    if has_story and has_event:
        return {
            "story_target_type": "candidate_process",
            "story_target_confidence": "medium",
            "story_target_reason": "event link exists but exact process identity is uncertain",
            "story_primary_action": "Choose related process",
        }
    if item.get("search_url"):
        return {
            "story_target_type": "evidence_bundle",
            "story_target_confidence": "low",
            "story_target_reason": "insufficient process identity; use linked evidence context",
            "story_primary_action": "Open Evidence Bundle",
        }
    return {
        "story_target_type": "none",
        "story_target_confidence": "low",
        "story_target_reason": "insufficient process identity",
        "story_primary_action": "No exact story available",
    }


def _curation_defaults(source: str, *, case_mode: str = "investigation") -> dict[str, str]:
    source_type = _timeline_source_type(source)
    if source_type in {"finding", "marked_event"}:
        return {"source_type": source_type, "status": "accepted", "confidence": "analyst_verified"}
    if case_mode in {"validation", "demo", "training"}:
        return {"source_type": source_type, "status": "accepted", "confidence": "high"}
    if source_type in {"command_history", "defender_detection", "sigma_detection", "execution_story"}:
        return {"source_type": source_type, "status": "candidate", "confidence": "medium"}
    return {"source_type": source_type, "status": "candidate", "confidence": "low"}


def _event_to_incident_item(case_id: str, row: dict[str, Any], *, source: str, phase: str | None = None, query: str | None = None, title: str | None = None, summary: str | None = None) -> dict[str, Any]:
    raw = row.get("raw") if isinstance(row.get("raw"), dict) else {}
    event_id = str(row.get("id") or raw.get("id") or raw.get("event_id") or "")
    text = " ".join(str(value or "") for value in (title, summary, row.get("title"), row.get("summary"), row.get("key_entity"), query))
    inferred_phase, confidence = _infer_incident_phase(text, fallback=phase or "unknown")
    return _incident_item(
        case_id,
        source=source,
        title=title or str(row.get("title") or row.get("summary") or query or "Timeline event"),
        summary=summary or str(row.get("summary") or row.get("key_entity") or ""),
        timestamp=row.get("timestamp") or raw.get("@timestamp"),
        host=str(row.get("host") or (((raw.get("host") or {}) if isinstance(raw.get("host"), dict) else {}).get("name") or "")) or None,
        phase=inferred_phase,
        phase_confidence=confidence,
        artifact_type=str(row.get("artifact_type") or (((raw.get("artifact") or {}) if isinstance(raw.get("artifact"), dict) else {}).get("type") or "")) or None,
        event_type=str(row.get("event_type") or (((raw.get("event") or {}) if isinstance(raw.get("event"), dict) else {}).get("type") or "")) or None,
        severity=str(row.get("severity") or raw.get("severity") or "") or None,
        risk_score=int(row.get("risk_score") or raw.get("risk_score") or 0),
        event_id=event_id or None,
        evidence_id=str(raw.get("evidence_id") or "") or None,
        query=query,
    )


def _dedupe_incident_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    output: list[dict[str, Any]] = []
    for item in items:
        key = "|".join(
            str(part or "").strip().lower()
            for part in (
                item.get("event_id"),
                item.get("finding_id"),
                item.get("command_id"),
                item.get("host"),
                item.get("phase"),
                item.get("title"),
            )
        )
        if key in seen:
            continue
        seen.add(key)
        output.append(item)
    return output


def _apply_curation_metadata(items: list[dict[str, Any]], *, case_mode: str = "investigation") -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for item in items:
        row = dict(item)
        defaults = _curation_defaults(str(row.get("source") or ""), case_mode=case_mode)
        row["source_type"] = str(row.get("source_type") or defaults["source_type"])
        row["status"] = str(row.get("status") or defaults["status"])
        row["confidence"] = str(row.get("confidence") or defaults["confidence"])
        row["provenance_badge"] = _timeline_provenance_badge(row)
        output.append(row)
    return output


def _apply_story_target_metadata(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for item in items:
        row = dict(item)
        row.update(_classify_story_target(row))
        output.append(row)
    return output


def _incident_groups(items: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    by_phase = Counter(str(item.get("phase") or "unknown") for item in items)
    by_host = Counter(str(item.get("host") or "unknown") for item in items)
    return {
        "phase": [{"key": key, "count": count} for key, count in sorted(by_phase.items())],
        "host": [{"key": key, "count": count} for key, count in sorted(by_host.items())],
    }


def _incident_curation_summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    by_status = Counter(str(item.get("status") or "candidate") for item in items)
    by_source_type = Counter(str(item.get("source_type") or item.get("source") or "unknown") for item in items)
    by_confidence = Counter(str(item.get("confidence") or "low") for item in items)
    return {
        "official_count": int(by_status.get("accepted", 0)),
        "candidate_count": int(by_status.get("candidate", 0)),
        "needs_review_count": int(by_status.get("needs_review", 0)),
        "dismissed_count": int(by_status.get("dismissed", 0)),
        "by_status": dict(sorted(by_status.items())),
        "by_source_type": dict(sorted(by_source_type.items())),
        "by_confidence": dict(sorted(by_confidence.items())),
    }


def _bookmark_query(db: Session, case_id: str, params: dict[str, Any]) -> list[TimelineBookmark]:
    query = db.query(TimelineBookmark).filter(TimelineBookmark.case_id == case_id)
    if params.get("evidence_id") or params.get("host"):
        bookmarks = query.order_by(TimelineBookmark.timestamp.asc(), TimelineBookmark.created_at.asc()).all()
        event_map = _event_map_for_ids(case_id, [bookmark.event_id for bookmark in bookmarks])
        filtered: list[TimelineBookmark] = []
        evidence_filter = str(params.get("evidence_id") or "").strip()
        host_filter = str(params.get("host") or "").strip().lower()
        for bookmark in bookmarks:
            event = event_map.get(bookmark.event_id) or {}
            if evidence_filter and str(event.get("evidence_id") or "") != evidence_filter:
                continue
            if host_filter:
                host_name = str(((event.get("host") or {}) if isinstance(event.get("host"), dict) else {}).get("name") or "").strip().lower()
                if host_name != host_filter:
                    continue
            filtered.append(bookmark)
        return filtered
    return query.order_by(TimelineBookmark.timestamp.asc(), TimelineBookmark.created_at.asc()).all()


def timeline_quick_filters() -> list[dict[str, Any]]:
    return TIMELINE_QUICK_FILTERS


def _json_default(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _stable_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=_json_default)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _row_count_and_max(db: Session, model: Any, case_id: str, column: Any) -> dict[str, Any]:
    count, max_value = db.query(func.count(model.id), func.max(column)).filter(model.case_id == case_id).one()
    return {"count": int(count or 0), "max": max_value.isoformat() if isinstance(max_value, datetime) else str(max_value or "")}


def _incident_data_fingerprint(db: Session, case_id: str) -> tuple[str, dict[str, Any]]:
    evidence_count, evidence_processed_max = (
        db.query(func.count(Evidence.id), func.max(Evidence.processed_at))
        .filter(Evidence.case_id == case_id)
        .one()
    )
    artifact_count, artifact_created_max, artifact_record_sum = (
        db.query(func.count(Artifact.id), func.max(Artifact.created_at), func.coalesce(func.sum(Artifact.record_count), 0))
        .filter(Artifact.case_id == case_id)
        .one()
    )
    parts = {
        "builder_version": INCIDENT_TIMELINE_BUILDER_VERSION,
        "event_markings": _row_count_and_max(db, EventMarking, case_id, EventMarking.updated_at),
        "findings": _row_count_and_max(db, Finding, case_id, Finding.updated_at),
        "timeline_bookmarks": _row_count_and_max(db, TimelineBookmark, case_id, TimelineBookmark.updated_at),
        "detections": _row_count_and_max(db, DetectionResult, case_id, DetectionResult.created_at),
        "evidence": {
            "count": int(evidence_count or 0),
            "processed_max": evidence_processed_max.isoformat() if isinstance(evidence_processed_max, datetime) else str(evidence_processed_max or ""),
            "statuses": [
                {"id": row.id, "status": str(row.ingest_status.value if hasattr(row.ingest_status, "value") else row.ingest_status), "processed_at": row.processed_at.isoformat() if isinstance(row.processed_at, datetime) else str(row.processed_at or "")}
                for row in db.query(Evidence.id, Evidence.ingest_status, Evidence.processed_at).filter(Evidence.case_id == case_id).order_by(Evidence.id.asc()).all()
            ],
        },
        "artifacts": {
            "count": int(artifact_count or 0),
            "created_max": artifact_created_max.isoformat() if isinstance(artifact_created_max, datetime) else str(artifact_created_max or ""),
            "record_sum": int(artifact_record_sum or 0),
            "by_type": [
                {"artifact_type": str(row[0] or "unknown"), "count": int(row[1] or 0), "records": int(row[2] or 0)}
                for row in db.query(Artifact.artifact_type, func.count(Artifact.id), func.coalesce(func.sum(Artifact.record_count), 0))
                .filter(Artifact.case_id == case_id)
                .group_by(Artifact.artifact_type)
                .order_by(Artifact.artifact_type.asc())
                .all()
            ],
        },
    }
    return _stable_hash(parts), parts


def _incident_options(
    case_id: str,
    sources: list[str],
    host_filter: set[str],
    phase_filter: set[str],
    max_items: int,
    include_low_signal: bool,
) -> tuple[dict[str, Any], str]:
    options = {
        "case_id": case_id,
        "sources": sorted(sources),
        "host": sorted(host_filter),
        "phase": sorted(phase_filter),
        "max_items": max_items,
        "include_low_signal": include_low_signal,
        "builder_version": INCIDENT_TIMELINE_BUILDER_VERSION,
        "no_mft_flood_default": True,
    }
    return options, _stable_hash(options)


def _draft_to_payload(draft: IncidentTimelineDraft, *, hit: bool, stale: bool, reason: str | None = None) -> dict[str, Any]:
    payload = dict(draft.payload or {})
    case_mode = str(payload.get("case_mode") or "investigation")
    items = _apply_curation_metadata([dict(item) for item in (payload.get("items") or []) if isinstance(item, dict)], case_mode=case_mode)
    items = _apply_story_target_metadata(items)
    payload["items"] = items
    payload["curation"] = _incident_curation_summary(items)
    warnings = list(payload.get("warnings") or [])
    if stale:
        warning = "Timeline may be outdated. Use existing draft or regenerate it."
        if reason:
            warning = f"{warning} Reason: {reason}"
        warnings = _dedupe([warning, *warnings])
    payload["warnings"] = warnings
    payload["cache"] = {
        "hit": hit,
        "persistent": True,
        "status": "stale" if stale else "fresh",
        "draft_id": draft.id,
        "timeline_id": draft.id,
        "created_at": draft.created_at.isoformat() if isinstance(draft.created_at, datetime) else str(draft.created_at or ""),
        "updated_at": draft.updated_at.isoformat() if isinstance(draft.updated_at, datetime) else str(draft.updated_at or ""),
        "generated_at": draft.generated_at.isoformat() if isinstance(draft.generated_at, datetime) else str(draft.generated_at or ""),
        "generation_seconds": draft.generation_seconds,
        "builder_version": draft.builder_version,
        "data_fingerprint": draft.data_fingerprint,
        "stale": stale,
        "reason": reason,
    }
    payload["timeline_id"] = draft.id
    payload["status"] = "stale" if stale else "fresh"
    return payload


def _incident_item_key(item: dict[str, Any]) -> str:
    # The item id ends with the phase; edits must follow the item when only
    # its phase changes (an analyst correction or a better inference).
    return str(item.get("id") or "").rsplit(":", 1)[0]


def _carry_over_analyst_edits(db: Session, case_id: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Re-apply what the analyst changed by hand (status, note, phase) from the
    case's previous drafts. Regenerating rebuilt every item from the sources and
    silently undid the analyst's curation."""
    try:
        drafts = (
            db.query(IncidentTimelineDraft)
            .filter(IncidentTimelineDraft.case_id == case_id)
            .order_by(IncidentTimelineDraft.updated_at.asc())
            .all()
        )
    except Exception:  # noqa: BLE001 - unit-test fakes and non-SQL stores
        return items
    edits: dict[str, dict[str, Any]] = {}
    for draft in drafts:
        for previous in (draft.payload or {}).get("items") or []:
            if isinstance(previous, dict) and previous.get("analyst_edits"):
                edits[_incident_item_key(previous)] = dict(previous["analyst_edits"])
    if not edits:
        return items
    for item in items:
        edit = edits.get(_incident_item_key(item))
        if not edit:
            continue
        _apply_analyst_edit(item, edit)
    return items


def _apply_analyst_edit(item: dict[str, Any], edit: dict[str, Any]) -> None:
    if edit.get("status"):
        item["status"] = edit["status"]
    if edit.get("note"):
        item["notes"] = edit["note"]
    if edit.get("phase") in INCIDENT_PHASES:
        item["phase"] = edit["phase"]
        item["phase_confidence"] = "analyst"
    item["analyst_edits"] = edit
    item["provenance_badge"] = _timeline_provenance_badge(item)


def _persist_incident_draft(
    db: Session,
    *,
    case_id: str,
    option_key: str,
    cache_key: str,
    sources: list[str],
    filters: dict[str, Any],
    data_fingerprint: str,
    fingerprint_metadata: dict[str, Any],
    payload: dict[str, Any],
    generation_seconds: float,
    generated_by: str,
) -> IncidentTimelineDraft:
    existing = db.query(IncidentTimelineDraft).filter(IncidentTimelineDraft.cache_key == cache_key).one_or_none()
    if existing is None:
        existing = IncidentTimelineDraft(case_id=case_id, option_key=option_key, cache_key=cache_key)
        db.add(existing)
    existing.builder_version = INCIDENT_TIMELINE_BUILDER_VERSION
    existing.data_fingerprint = data_fingerprint
    existing.status = "fresh"
    existing.generated_by = generated_by
    existing.sources = sorted(sources)
    existing.filters = filters
    existing.payload = payload
    existing.item_count = int(payload.get("total") or len(payload.get("items") or []))
    existing.hosts = list(payload.get("hosts") or [])
    existing.phases = list(payload.get("phases") or [])
    existing.generation_seconds = generation_seconds
    existing.generated_at = datetime.now(tz=UTC)
    existing.error_message = None
    existing.summary_metadata = {
        "fingerprint": fingerprint_metadata,
        "item_count": existing.item_count,
        "hosts": existing.hosts,
        "phases": existing.phases,
    }
    stale_rows = (
        db.query(IncidentTimelineDraft)
        .filter(
            IncidentTimelineDraft.case_id == case_id,
            IncidentTimelineDraft.option_key == option_key,
            IncidentTimelineDraft.cache_key != cache_key,
            IncidentTimelineDraft.status == "fresh",
        )
        .all()
    )
    for row in stale_rows:
        row.status = "stale"
    db.commit()
    db.refresh(existing)
    return existing


_INCIDENT_EXCLUDED_FINDING_STATUSES = [
    FindingStatus.false_positive,
    FindingStatus.archived,
    FindingStatus.suppressed,
]


def build_incident_timeline_draft(db: Session, case_id: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    params = dict(params or {})
    case = db.get(Case, case_id)
    raw_case_mode = getattr(case, "mode", "") if case is not None else ""
    case_mode = str(getattr(raw_case_mode, "value", raw_case_mode) or "investigation")
    force_regenerate = bool(params.get("regenerate") or params.get("force"))
    generated_by = str(params.get("generated_by") or ("manual" if force_regenerate else "auto")).strip() or "manual"
    sources = [str(item).strip() for item in (params.get("sources") or DEFAULT_INCIDENT_TIMELINE_SOURCES) if str(item).strip()]
    source_set = set(sources)
    raw_host_filter = [str(item).strip() for item in (params.get("host") or params.get("hosts") or []) if str(item).strip()]
    host_filter = {
        (_fallback_display_host(item) or item).strip().lower()
        for item in raw_host_filter
        if str(item).strip()
    }
    phase_filter = {str(item).strip().lower() for item in (params.get("phase") or params.get("phases") or []) if str(item).strip()}
    max_items = min(max(int(params.get("max_items") or 60), 1), 200)
    include_low_signal = bool(params.get("include_low_signal"))
    option_filters, option_key = _incident_options(case_id, sources, host_filter, phase_filter, max_items, include_low_signal)
    persistent_enabled = True
    try:
        data_fingerprint, fingerprint_metadata = _incident_data_fingerprint(db, case_id)
    except Exception:  # noqa: BLE001 - unit-test fakes and non-SQL stores fall back to process cache.
        persistent_enabled = False
        fingerprint_metadata = {"fallback": "memory_only"}
        data_fingerprint = _stable_hash({"case_id": case_id, "builder_version": INCIDENT_TIMELINE_BUILDER_VERSION, "fallback": "memory_only"})
    cache_key = _stable_hash({"option_key": option_key, "data_fingerprint": data_fingerprint})
    now = datetime.now(tz=UTC)
    cached = _INCIDENT_DRAFT_CACHE.get(cache_key)
    if not force_regenerate and cached and (now - cached[0]).total_seconds() <= _INCIDENT_DRAFT_CACHE_SECONDS:
        cached_payload = dict(cached[1])
        cached_payload["cache"] = {
            **dict(cached_payload.get("cache") or {}),
            "hit": True,
            "memory": True,
            "ttl_seconds": _INCIDENT_DRAFT_CACHE_SECONDS,
            "persistent": bool((cached_payload.get("cache") or {}).get("persistent")),
        }
        return cached_payload
    if persistent_enabled and not force_regenerate:
        try:
            fresh_draft = db.query(IncidentTimelineDraft).filter(IncidentTimelineDraft.cache_key == cache_key, IncidentTimelineDraft.status == "fresh").order_by(IncidentTimelineDraft.updated_at.desc()).first()
            if fresh_draft is not None:
                payload = _draft_to_payload(fresh_draft, hit=True, stale=False)
                _INCIDENT_DRAFT_CACHE[cache_key] = (now, payload)
                return payload
            stale_draft = db.query(IncidentTimelineDraft).filter(IncidentTimelineDraft.case_id == case_id, IncidentTimelineDraft.option_key == option_key).order_by(IncidentTimelineDraft.updated_at.desc()).first()
            if stale_draft is not None:
                stale_draft.status = "stale"
                db.commit()
                payload = _draft_to_payload(stale_draft, hit=True, stale=True, reason="Relevant case data changed.")
                _INCIDENT_DRAFT_CACHE[cache_key] = (now, payload)
                return payload
        except Exception:  # noqa: BLE001
            persistent_enabled = False
    warnings: list[str] = []
    items: list[dict[str, Any]] = []
    generation_started = time.perf_counter()

    # Phase of each finding, so the events an analyst attached to it share it.
    finding_phases: dict[str, tuple[str, str]] = {}
    if "findings" in source_set:
        # Fetch one past the cap purely to detect truncation: this list is
        # ordered oldest-first, so a silent cap drops the most recent findings
        # -- exactly the ones an investigation is usually converging on.
        rows = (
            db.query(Finding)
            # A finding the analyst dismissed or archived is not part of the
            # incident story; only the marked-event source filtered this before.
            .filter(Finding.case_id == case_id, Finding.status.notin_(_INCIDENT_EXCLUDED_FINDING_STATUSES))
            .order_by(Finding.time_start.asc().nullslast(), Finding.created_at.asc())
            .limit(INCIDENT_TIMELINE_SOURCE_LIMIT + 1)
            .all()
        )
        if len(rows) > INCIDENT_TIMELINE_SOURCE_LIMIT:
            rows = rows[:INCIDENT_TIMELINE_SOURCE_LIMIT]
            warnings.append(
                f"Only the first {INCIDENT_TIMELINE_SOURCE_LIMIT} findings (oldest first) were used to build this timeline; "
                "more exist in this case. Review Findings directly to see the rest."
            )
        for finding in rows:
            text = " ".join(
                str(value or "")
                for value in (
                    finding.title,
                    finding.description,
                    " ".join(str(item) for item in (finding.reasons or [])),
                    " ".join(str(item) for item in (finding.tags or [])),
                )
            )
            phase, confidence = _finding_incident_phase(finding, text)
            finding_phases[str(finding.id)] = (phase, confidence)
            host = str((finding.related_hosts or [None])[0] or "")
            items.append(
                _incident_item(
                    case_id,
                    source="finding",
                    title=finding.title,
                    summary=finding.description or "; ".join(str(reason) for reason in (finding.reasons or [])[:3]),
                    timestamp=finding.time_start or finding.created_at,
                    host=host or None,
                    phase=phase,
                    phase_confidence=confidence,
                    severity=str(finding.severity.value if hasattr(finding.severity, "value") else finding.severity),
                    risk_score=int(finding.risk_score or 0),
                    finding_id=finding.id,
                    evidence_id=finding.evidence_id,
                    notes="Finding-linked timeline seed.",
                )
            )

    if "marked_events" in source_set:
        markings = (
            db.query(EventMarking)
            .filter(EventMarking.case_id == case_id, EventMarking.status.in_(["suspicious", "important"]))
            .order_by(EventMarking.timestamp.asc().nullslast(), EventMarking.created_at.asc())
            .limit(INCIDENT_TIMELINE_SOURCE_LIMIT + 1)
            .all()
        )
        if len(markings) > INCIDENT_TIMELINE_SOURCE_LIMIT:
            markings = markings[:INCIDENT_TIMELINE_SOURCE_LIMIT]
            warnings.append(
                f"Only the first {INCIDENT_TIMELINE_SOURCE_LIMIT} marked events (oldest first) were used to build this timeline; "
                "you have marked more than that in this case."
            )
        event_map = _event_map_for_ids(case_id, [marking.event_id for marking in markings])
        for marking in markings:
            event = event_map.get(marking.event_id) or {}
            if event:
                row = _format_event_result({"_id": marking.event_id, "_source": event}, case_id=case_id, db=db)
                item = _event_to_incident_item(case_id, row, source="marked_event", summary=marking.note or None)
            else:
                phase, confidence = _infer_incident_phase(f"{marking.artifact_type or ''} {marking.note or ''}")
                item = _incident_item(
                    case_id,
                    source="marked_event",
                    title=f"Marked {marking.status} event",
                    summary=marking.note or "",
                    timestamp=marking.timestamp,
                    host=marking.host,
                    phase=phase,
                    phase_confidence=confidence,
                    artifact_type=marking.artifact_type,
                    severity=marking.status,
                    risk_score=80 if marking.status == "suspicious" else 60,
                    event_id=marking.event_id,
                    evidence_id=marking.evidence_id,
                    finding_id=marking.finding_id,
                )
            item["notes"] = marking.note or item.get("notes") or ""
            linked_phase = _linked_finding_phase(db, marking.finding_id, finding_phases)
            if linked_phase:
                item["phase"], item["phase_confidence"] = linked_phase
            items.append(item)

    if "command_history" in source_set:
        try:
            commands = get_command_history(
                case_id,
                {
                    "page": 1,
                    "page_size": min(max_items, 100),
                    # "Suspicious" is risk >= 50, which needs two independent
                    # signals to stack. A draft timeline wants everything the
                    # scorer flagged at all -- these rows enter as candidates,
                    # not conclusions -- so use the medium bucket floor from
                    # _risk_bucket instead. Asking for only_suspicious here
                    # returned nothing on cases where the attacker used plain
                    # commands, dropping the whole source without a word.
                    "risk_min": INCIDENT_COMMAND_RISK_MIN,
                    "sort": "timestamp_asc",
                },
            ).get("items", [])
            for command in commands:
                text = str(command.get("command") or "")
                phase, confidence = _infer_incident_phase(text)
                parent = command.get("parent_process") if isinstance(command.get("parent_process"), dict) else {}
                summary = "; ".join(str(reason) for reason in (command.get("risk_reasons") or [])[:4])
                if parent.get("name") or parent.get("pid"):
                    summary = f"Parent {parent.get('name') or 'unknown'} PID {parent.get('pid') or '-'}" + (f"; {summary}" if summary else "")
                supporting = [item for item in (command.get("supporting_events") or []) if isinstance(item, dict)]
                source_event = supporting[0] if supporting else {}
                event_id = str(source_event.get("event_doc_id") or source_event.get("event_id") or command.get("source_event_id") or "") or None
                items.append(
                    _incident_item(
                        case_id,
                        source="command_history",
                        title=_command_incident_title(command, text),
                        summary=summary or text,
                        timestamp=command.get("timestamp"),
                        host=command.get("host"),
                        phase=phase,
                        phase_confidence=confidence,
                        artifact_type="command_history",
                        severity=_risk_bucket(int(command.get("risk_score") or 0)),
                        risk_score=int(command.get("risk_score") or 0),
                        event_id=event_id,
                        evidence_id=command.get("evidence_id"),
                        command_id=command.get("id"),
                        query=text,
                    )
                )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Command History source could not be loaded: {exc}")

    if "defender" in source_set:
        try:
            _total, rows, defender_warnings, _facets = search_events_v2(
                case_id,
                {"artifact_type": ["defender"], "page": 1, "page_size": 50, "sort": "risk_desc", "include_facets": False},
                db=db,
            )
            warnings.extend(defender_warnings)
            for row in rows:
                items.append(_event_to_incident_item(case_id, row, source="defender", phase="defense_evasion"))
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Defender source could not be loaded: {exc}")

    if "memory" in source_set:
        try:
            memory_payload = memory_timeline_items(db, case_id, {"page": 1, "page_size": min(max_items, 100), "sort": "timestamp_asc"})
            for row in memory_payload.get("items") or []:
                raw = row.get("raw") if isinstance(row.get("raw"), dict) else {}
                phase = "execution" if row.get("event_type") in {"process_start", "process_exit"} else "discovery"
                item = _incident_item(
                    case_id,
                    source="memory",
                    title=str(row.get("title") or "Memory event"),
                    summary=str(row.get("summary") or ""),
                    timestamp=row.get("timestamp"),
                    host=row.get("host"),
                    phase=phase,
                    phase_confidence="medium",
                    artifact_type=str(row.get("artifact_type") or "memory_timeline_event"),
                    event_type=str(row.get("event_type") or "") or None,
                    severity="info",
                    risk_score=int(row.get("risk_score") or 0),
                    event_id=str(row.get("id") or ""),
                    evidence_id=row.get("evidence_id") or raw.get("evidence_id"),
                )
                item["source_type"] = "memory"
                item["source_category"] = "Memory"
                item["source_plugin_or_parser"] = row.get("source_plugin_or_parser")
                item["search_url"] = f"/cases/{case_id}/search?source_category=Memory&evidence_id={row.get('evidence_id') or raw.get('evidence_id') or ''}"
                item["timeline_url"] = f"/cases/{case_id}/timeline?source_category=Memory&evidence_id={row.get('evidence_id') or raw.get('evidence_id') or ''}"
                item["raw"] = raw
                items.append(item)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Memory source could not be loaded: {exc}")

    items = _apply_curation_metadata(items, case_mode=case_mode)
    items = _canonicalize_incident_item_hosts(db, case_id, items)
    items = _apply_story_target_metadata(items)
    items = _dedupe_incident_items(items)
    items = _carry_over_analyst_edits(db, case_id, items)
    if host_filter:
        items = [item for item in items if str(item.get("host") or "").strip().lower() in host_filter]
    if phase_filter:
        items = [item for item in items if str(item.get("phase") or "").strip().lower() in phase_filter]
    def _chronological_key(item: dict[str, Any]) -> tuple[Any, str, str]:
        return (
            _parse_time(str(item.get("timestamp") or "")) or datetime.max.replace(tzinfo=UTC),
            str(item.get("host") or ""),
            str(item.get("phase") or ""),
        )

    def _recency_key(item: dict[str, Any]) -> tuple[Any, str, str]:
        # Undated items sort last for display, but they must not win the
        # recency selection below -- treating "no timestamp" as "newest" would
        # let undated rows evict the very events the cap is meant to keep.
        return (
            _parse_time(str(item.get("timestamp") or "")) or datetime.min.replace(tzinfo=UTC),
            str(item.get("host") or ""),
            str(item.get("phase") or ""),
        )

    # "total" below is computed after this slice, so without an explicit signal
    # a caller cannot tell a case that genuinely produced max_items items from
    # one where everything past max_items was dropped. Capture the real
    # candidate count first and say so.
    candidate_total = len(items)
    # Selection is by recency, presentation is chronological. Selecting in
    # chronological order instead keeps the OLDEST max_items candidates, and on
    # a real case the oldest rows are Windows baseline noise -- default
    # scheduled tasks and service installs stamped 1992-2024 -- while the
    # intrusion is the newest thing in the case. That combination silently
    # produced incident timelines containing none of the incident.
    items.sort(key=_recency_key, reverse=True)
    items = items[:max_items]
    items.sort(key=_chronological_key)
    if candidate_total > len(items):
        warnings.append(
            f"Showing the {len(items)} most recent of {candidate_total} timeline candidates "
            f"(max_items={max_items}); older candidates were dropped. "
            "Raise max_items or narrow by host/phase to review the rest."
        )
    payload = {
        "case_id": case_id,
        "case_mode": case_mode,
        "query": {
            "sources": sources,
            "host": sorted(host_filter),
            "phase": sorted(phase_filter),
            "max_items": max_items,
            "include_low_signal": include_low_signal,
            "builder_version": INCIDENT_TIMELINE_BUILDER_VERSION,
        },
        "total": len(items),
        "total_candidates": candidate_total,
        "items": items,
        "hosts": sorted({str(item.get("host") or "unknown") for item in items}),
        "phases": [phase for phase in INCIDENT_PHASES if any(item.get("phase") == phase for item in items)],
        "groups": _incident_groups(items),
        "curation": _incident_curation_summary(items),
        "warnings": _dedupe([str(warning) for warning in warnings if str(warning).strip()])[:20],
        "no_mft_flood_default": True,
        "available_sources": DEFAULT_INCIDENT_TIMELINE_SOURCES
        + ["sigma_detections", "selected_search", "mft_user_activity"],
        "phase_options": INCIDENT_PHASES,
        "cache": {
            "hit": False,
            "persistent": True,
            "status": "fresh",
            "builder_version": INCIDENT_TIMELINE_BUILDER_VERSION,
            "data_fingerprint": data_fingerprint,
            "ttl_seconds": _INCIDENT_DRAFT_CACHE_SECONDS,
        },
    }
    generation_seconds = round(time.perf_counter() - generation_started, 3)
    if persistent_enabled:
        try:
            draft = _persist_incident_draft(
                db,
                case_id=case_id,
                option_key=option_key,
                cache_key=cache_key,
                sources=sources,
                filters=option_filters,
                data_fingerprint=data_fingerprint,
                fingerprint_metadata=fingerprint_metadata,
                payload=payload,
                generation_seconds=generation_seconds,
                generated_by=generated_by,
            )
            payload = _draft_to_payload(draft, hit=False, stale=False)
        except Exception as exc:  # noqa: BLE001
            payload["warnings"] = _dedupe([*list(payload.get("warnings") or []), f"Persistent timeline draft cache could not be updated: {exc}"])[:20]
            payload["cache"] = {**dict(payload.get("cache") or {}), "persistent": False, "status": "fresh", "generation_seconds": generation_seconds}
    else:
        payload["cache"] = {**dict(payload.get("cache") or {}), "persistent": False, "status": "fresh", "generation_seconds": generation_seconds}
    _INCIDENT_DRAFT_CACHE[cache_key] = (now, payload)
    return payload


def export_incident_timeline_markdown(case_id: str, payload: dict[str, Any]) -> str:
    items = [dict(item) for item in (payload.get("items") or []) if isinstance(item, dict)]
    include_candidates = bool(payload.get("include_candidates"))
    if not include_candidates:
        items = [item for item in items if str(item.get("status") or "accepted") == "accepted"]
    title = str(payload.get("title") or "Incident Timeline").strip() or "Incident Timeline"
    if not items:
        return f"## {title}\n\nNo incident timeline items selected.\n"
    group_by = str(payload.get("group_by") or "phase").strip().lower()
    items.sort(key=lambda item: (_parse_time(str(item.get("timestamp") or "")) or datetime.max.replace(tzinfo=UTC), str(item.get("host") or ""), str(item.get("phase") or "")))
    lines = [f"## {title}", "", "| Time | Host | Phase | Event | Evidence | Provenance |", "|---|---|---|---|---|---|"]
    for item in items:
        evidence = ", ".join(
            part
            for part in (
                str(item.get("source") or ""),
                str(item.get("artifact_type") or ""),
                f"event `{item.get('event_id')}`" if item.get("event_id") else "",
                f"finding `{item.get('finding_id')}`" if item.get("finding_id") else "",
            )
            if part
        )
        lines.append(
            "| "
            + " | ".join(
                _escape_markdown_cell(str(value or "-"))
                for value in (
                    _normalize_iso(item.get("timestamp")) or "unknown",
                    item.get("host"),
                    item.get("phase"),
                    f"{item.get('title') or 'Timeline item'} - {item.get('summary') or ''}".strip(" -"),
                    evidence,
                    item.get("provenance_badge") or item.get("source_type") or item.get("source"),
                )
            )
            + " |"
        )
    if group_by in {"phase", "host"}:
        lines.extend(["", f"Grouped by `{group_by}` in the UI."])
    return "\n".join(lines).strip() + "\n"


def update_incident_timeline_item_status(db: Session, case_id: str, timeline_id: str, item_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    status = str(payload.get("status") or "").strip().lower()
    phase = str(payload.get("phase") or "").strip().lower()
    if phase and phase not in INCIDENT_PHASES:
        raise HTTPException(status_code=400, detail="Invalid timeline item phase")
    if status and status not in {"candidate", "accepted", "dismissed", "needs_review"}:
        raise HTTPException(status_code=400, detail="Invalid timeline item status")
    if not status and not phase:
        raise HTTPException(status_code=400, detail="Nothing to update: give a status or a phase")
    note = str(payload.get("note") or "").strip()
    draft = db.query(IncidentTimelineDraft).filter(IncidentTimelineDraft.id == timeline_id, IncidentTimelineDraft.case_id == case_id).one_or_none()
    if draft is None:
        raise HTTPException(status_code=404, detail="Incident timeline draft not found")
    draft_payload = dict(draft.payload or {})
    items = [dict(item) for item in (draft_payload.get("items") or []) if isinstance(item, dict)]
    updated_item: dict[str, Any] | None = None
    previous_status = "candidate"
    for item in items:
        if str(item.get("id") or "") != item_id:
            continue
        previous_status = str(item.get("status") or "candidate")
        edit = dict(item.get("analyst_edits") or {})
        if status:
            edit["status"] = status
        if note:
            edit["note"] = note
        if phase:
            edit["phase"] = phase
        _apply_analyst_edit(item, edit)
        updated_item = item
        break
    if updated_item is None:
        raise HTTPException(status_code=404, detail="Incident timeline item not found")
    draft_payload["items"] = items
    draft_payload["curation"] = _incident_curation_summary(items)
    draft_payload["total"] = len(items)
    draft.payload = draft_payload
    draft.item_count = len(items)
    draft.summary_metadata = {**dict(draft.summary_metadata or {}), "curation": draft_payload["curation"]}
    try:
        log_activity(
            db,
            activity_type="incident_timeline_item_status_updated",
            title="Incident timeline item updated",
            message=f"Timeline item updated: status {previous_status} -> {status or previous_status}" + (f", phase {phase}" if phase else ""),
            case_id=case_id,
            metadata={"timeline_id": timeline_id, "item_id": item_id, "previous_status": previous_status, "new_status": status or previous_status, "phase": phase or None},
        )
    except Exception:
        pass
    db.commit()
    db.refresh(draft)
    _INCIDENT_DRAFT_CACHE.clear()
    return {"timeline_id": draft.id, "item": updated_item, "curation": draft_payload["curation"]}


def build_incident_timeline_story_bundle(db: Session, case_id: str, item_id: str) -> dict[str, Any]:
    draft = build_incident_timeline_draft(db, case_id, {"max_items": 80})
    items = [dict(item) for item in draft.get("items") or [] if isinstance(item, dict)]
    item = next((row for row in items if str(row.get("id") or "") == item_id), None)
    if item is None:
        raise HTTPException(status_code=404, detail="Incident timeline item not found")
    target_type = str(item.get("story_target_type") or "evidence_bundle")
    host = str(item.get("host") or "").strip()
    query = str(item.get("query") or "").strip()
    file_reference = _select_file_reference(item)
    file_basename = _extract_file_basename(file_reference) if file_reference else None
    exact_reference_query = file_reference or query or str(item.get("title") or "").strip()
    pivots = {
        "find_this_file": _incident_search_url(case_id, {**item, "query": file_basename or file_reference or query}) if (file_basename or file_reference or query) else item.get("search_url"),
        "view_activity_around_time": _incident_search_around_url(case_id, item, query=file_basename or file_reference or query),
        "search_exact_command_reference": _incident_search_url(case_id, {**item, "query": exact_reference_query}) if exact_reference_query else None,
        "execution_story": item.get("execution_story_url") if target_type == "exact_process" else None,
        "open_artifact_evidence": f"/cases/{case_id}/artifacts" + (f"?host={host}" if host else ""),
    }
    text = " ".join(str(item.get(key) or "") for key in ("title", "summary", "query"))
    movement = None
    if target_type == "lateral_movement":
        movement = {
            "source_host": host or None,
            "destination_host": _extract_destination_host(text),
            "window": "around timeline item timestamp",
            "evidence": [part for part in (item.get("source_type"), item.get("artifact_type"), item.get("event_id"), item.get("command_id")) if part],
        }
    file_story = None
    if target_type == "file_artifact":
        resolution = _referenced_file_resolution(item, file_reference=file_reference, basename=file_basename)
        file_story = {
            "file_name": file_basename,
            "path_or_query": file_reference or query,
            "artifact_type": item.get("artifact_type"),
            "host": host or None,
            "timestamp": item.get("timestamp"),
            "resolution_status": resolution["status"],
            "found_in_mft": resolution["found_in_mft"],
            "found_in_user_activity": resolution["found_in_user_activity"],
            "found_in_defender": resolution["found_in_defender"],
            "found_in_browser": resolution["found_in_browser"],
            "found_only_in_command": resolution["found_only_in_command"],
            "likely_container_or_mounted_media": resolution["likely_container_or_mounted_media"],
            "explanation": resolution["explanation"],
            "suggested_pivots": resolution["suggested_pivots"],
        }
    indicator_resolution = extract_and_resolve_indicators(
        db,
        case_id,
        {
            "source": {
                "title": item.get("title"),
                "summary": item.get("summary"),
                "query": item.get("query"),
                "file_story": file_story,
                "movement": movement,
            },
            "context": {
                "host": host or None,
                "evidence_id": item.get("evidence_id"),
                "timestamp": item.get("timestamp"),
            },
        },
    )
    return {
        "case_id": case_id,
        "item": item,
        "target": {
            "type": target_type,
            "confidence": item.get("story_target_confidence"),
            "reason": item.get("story_target_reason"),
            "primary_action": item.get("story_primary_action"),
        },
        "pivots": pivots,
        "movement": movement,
        "file_story": file_story,
        "indicator_resolution": indicator_resolution,
        "linked_evidence": {
            "event_id": item.get("event_id"),
            "evidence_id": item.get("evidence_id"),
            "finding_id": item.get("finding_id"),
            "command_id": item.get("command_id"),
            "source_type": item.get("source_type"),
            "provenance": item.get("provenance_badge"),
        },
    }


def _extract_destination_host(text: str) -> str | None:
    lowered = str(text or "")
    import re

    match = re.search(r"\\\\([A-Za-z0-9_.-]+)", lowered)
    if match:
        return _fallback_display_host(match.group(1))
    arrow = re.search(r"\b([A-Z]{2,}\d{1,3})\s*[-\u2192>]+\s*([A-Z]{2,}\d{1,3})\b", lowered, flags=re.IGNORECASE)
    if arrow:
        return _fallback_display_host(arrow.group(2))
    return None


def _extract_file_basename(text: str) -> str | None:
    matches = re.findall(r"(?<![A-Za-z0-9_])([.~A-Za-z0-9_:$%{}()\\/\-]+?\.(?:iso|lnk|ps1|exe|dll|txt|encrypted|locked|zip|7z|rar|docx?|xlsx?|bat|cmd|vbs|js|hta))(?![A-Za-z0-9_])", str(text or ""), flags=re.IGNORECASE)
    if not matches:
        return None
    return _clean_file_reference(matches[0]).split("\\")[-1].split("/")[-1]


def _clean_file_reference(value: object | None) -> str:
    return str(value or "").strip().strip("\"'`,;:()[]{}<>")


def _artifact_values(item: dict[str, Any]) -> set[str]:
    raw = item.get("artifact_type")
    if isinstance(raw, list):
        return {str(value).lower() for value in raw if value}
    if raw:
        return {str(raw).lower()}
    return set()


def _select_file_reference(item: dict[str, Any]) -> str | None:
    for key in ("file_path", "file.path", "path", "query"):
        value = item.get(key)
        if value and _extract_file_basename(str(value)):
            return _clean_file_reference(value)
    for key in ("file_name", "file.name", "basename"):
        value = item.get(key)
        if value and _extract_file_basename(str(value)):
            return _clean_file_reference(value)
    indicators = item.get("expected_indicators") or item.get("indicators")
    if isinstance(indicators, list):
        for value in indicators:
            if value and _extract_file_basename(str(value)):
                return _clean_file_reference(value)
    for key in ("summary", "title"):
        basename = _extract_file_basename(str(item.get(key) or ""))
        if basename:
            return basename
    return None


def _referenced_file_resolution(item: dict[str, Any], *, file_reference: str | None, basename: str | None) -> dict[str, Any]:
    artifacts = _artifact_values(item)
    source_type = str(item.get("source_type") or item.get("source") or "").lower()
    found_in_mft = "mft" in artifacts
    found_in_user_activity = bool(artifacts.intersection({"recentdocs", "opensavemru", "userassist", "runmru", "jumplist", "lnk"}) or source_type in {"recentdocs", "opensavemru", "userassist", "user_activity"})
    found_in_defender = "defender" in artifacts or source_type == "defender_detection"
    found_in_browser = "browser" in artifacts or source_type == "browser"
    command_like = source_type in {"command_history", "execution_story"} or bool(item.get("command_id"))
    found_any = found_in_mft or found_in_user_activity or found_in_defender or found_in_browser
    likely_mounted = bool(file_reference and (re.match(r"^[A-Z]:\\", file_reference, flags=re.IGNORECASE) or "\\f\\" in file_reference.lower() or "/f/" in file_reference.lower()))
    return {
        "status": "found_in_artifacts" if found_any else "found_only_in_command" if command_like or basename else "not_resolved",
        "found_in_mft": found_in_mft,
        "found_in_user_activity": found_in_user_activity,
        "found_in_defender": found_in_defender,
        "found_in_browser": found_in_browser,
        "found_only_in_command": not found_any and (command_like or bool(basename)),
        "likely_container_or_mounted_media": likely_mounted,
        "explanation": (
            "The reference is linked to indexed artifact evidence. Use the pivots to inspect the filename/path and nearby host activity."
            if found_any
            else "Referenced by command, but no matching filesystem record was found in indexed MFT/User Activity. Possible reasons: file inside mounted ISO/container, temporary extraction, deleted/unallocated beyond parser visibility, relative path unresolved, or evidence gap."
        ),
        "suggested_pivots": [
            "Find this file",
            "View activity around this time",
            *(["Search exact command/reference", "Command History", "PowerShell logs", "Execution Story"] if command_like else []),
            *(["possible ISO/mounted media"] if not found_any else []),
        ],
    }


def _escape_markdown_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def list_key_events(db: Session, case_id: str) -> list[dict[str, Any]]:
    rows = db.query(TimelineBookmark).filter(TimelineBookmark.case_id == case_id).order_by(TimelineBookmark.order_index.asc(), TimelineBookmark.timestamp.asc(), TimelineBookmark.created_at.asc()).all()
    return [_serialize_bookmark(row) for row in rows]


def create_key_event(db: Session, case_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    event_id = str(payload.get("event_id") or "").strip()
    if not event_id:
        raise HTTPException(status_code=400, detail="event_id is required")
    event = fetch_event_by_id(case_id, event_id, event_index=None, opensearch_id=event_id) or fetch_event_by_id(case_id, event_id, event_index=None, opensearch_id=None)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    try:
        category = TimelineBookmarkCategory(str(payload.get("category") or "other"))
        importance = TimelineBookmarkImportance(str(payload.get("importance") or "medium"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid bookmark category or importance") from exc
    bookmark = TimelineBookmark(
        case_id=case_id,
        event_id=event_id,
        stable_event_id=str(event.get("stable_event_id") or event.get("event_fingerprint") or "").strip() or None,
        finding_id=str(payload.get("finding_id") or "").strip() or None,
        timestamp=_parse_time(str(event.get("@timestamp") or "")),
        title=str(payload.get("title") or ((event.get("event") or {}) if isinstance(event.get("event"), dict) else {}).get("message") or event.get("raw_summary") or event_id),
        summary=str(payload.get("summary") or event.get("raw_summary") or "") or None,
        note=str(payload.get("note") or "").strip() or None,
        category=category,
        importance=importance,
        created_by=str(payload.get("created_by") or "").strip() or None,
        order_index=int(payload.get("order_index") or 0),
        include_in_report=bool(payload.get("include_in_report", True)),
        remap_status="current",
    )
    db.add(bookmark)
    db.commit()
    db.refresh(bookmark)
    return _serialize_bookmark(bookmark)


def update_key_event(db: Session, case_id: str, bookmark_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    bookmark = db.get(TimelineBookmark, bookmark_id)
    if not bookmark or bookmark.case_id != case_id:
        raise HTTPException(status_code=404, detail="Bookmark not found")
    if "note" in payload:
        bookmark.note = str(payload.get("note") or "").strip() or None
    if "category" in payload and payload.get("category"):
        try:
            bookmark.category = TimelineBookmarkCategory(str(payload["category"]))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid bookmark category") from exc
    if "importance" in payload and payload.get("importance"):
        try:
            bookmark.importance = TimelineBookmarkImportance(str(payload["importance"]))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid bookmark importance") from exc
    if "order_index" in payload and payload.get("order_index") is not None:
        bookmark.order_index = int(payload["order_index"])
    if "include_in_report" in payload:
        bookmark.include_in_report = bool(payload["include_in_report"])
    db.add(bookmark)
    db.commit()
    db.refresh(bookmark)
    return _serialize_bookmark(bookmark)


def delete_key_event(db: Session, case_id: str, bookmark_id: str) -> None:
    bookmark = db.get(TimelineBookmark, bookmark_id)
    if not bookmark or bookmark.case_id != case_id:
        raise HTTPException(status_code=404, detail="Bookmark not found")
    db.delete(bookmark)
    db.commit()


def export_key_events_markdown(db: Session, case_id: str, filters: dict[str, Any] | None = None) -> str:
    filters = filters or {}
    rows = db.query(TimelineBookmark).filter(TimelineBookmark.case_id == case_id, TimelineBookmark.include_in_report.is_(True)).order_by(TimelineBookmark.order_index.asc(), TimelineBookmark.timestamp.asc(), TimelineBookmark.created_at.asc()).all()
    lines = [
        f"# Case Timeline Export",
        "",
        f"- Case ID: `{case_id}`",
        f"- Generated at: `{datetime.now(UTC).isoformat().replace('+00:00', 'Z')}`",
    ]
    if filters.get("host"):
        lines.append(f"- Host filter: `{filters['host']}`")
    if filters.get("evidence_id"):
        lines.append(f"- Evidence filter: `{filters['evidence_id']}`")
    lines.append("")
    for bookmark in rows:
        lines.extend(
            [
                f"## {bookmark.title}",
                "",
                f"- Timestamp: `{_normalize_iso(bookmark.timestamp) or 'unknown'}`",
                f"- Event ID: `{bookmark.event_id}`",
                f"- Category: `{bookmark.category.value}`",
                f"- Importance: `{bookmark.importance.value}`",
            ]
        )
        if bookmark.finding_id:
            lines.append(f"- Related finding: `{bookmark.finding_id}`")
        if bookmark.note:
            lines.append(f"- Note: {bookmark.note}")
        if bookmark.summary:
            lines.extend(["", bookmark.summary])
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def build_timeline_response(db: Session, case_id: str, params: dict[str, Any]) -> dict[str, Any]:
    mode = str(params.get("mode") or "full")
    sort = str(params.get("sort") or "timestamp_desc")
    page_size = max(1, min(int(params.get("page_size") or 100), 250))
    offset = _decode_cursor(params.get("cursor")) if params.get("cursor") else max(0, (int(params.get("page") or 1) - 1) * page_size)
    include_findings = bool(params.get("include_findings", True))
    include_bookmarks = bool(params.get("include_bookmarks", True))
    params = {**params}
    params.setdefault("scope", "events")
    params.setdefault("include_facets", True)
    params.setdefault("include_highlights", False)
    params.setdefault("page", 1)
    params.setdefault("cursor", None)
    fetch_limit = min(offset + page_size + 50, 500)
    params["page_size"] = fetch_limit

    warnings: list[str] = []
    if wants_memory_source(params):
        return memory_timeline_items(db, case_id, {**params, "page_size": page_size})
    event_params = dict(params)
    if mode == "investigation" and event_params.get("risk_min") is None:
        event_params["risk_min"] = 40
    event_total, event_rows, event_warnings, _ = search_events_v2(case_id, event_params, db=db)
    warnings.extend(event_warnings)

    finding_rows: list[dict[str, Any]] = []
    finding_models: list[Finding] = []
    if include_findings:
        finding_total, finding_rows, finding_models, finding_warnings = search_findings_v2(
            db,
            case_id,
            {
                **params,
                "page_size": fetch_limit,
                "severity": params.get("severity"),
                "evidence_id": params.get("evidence_id"),
                "host": params.get("host"),
            },
            limit_override=fetch_limit,
        )
        warnings.extend(finding_warnings)
    else:
        finding_total = 0

    related_finding_map: dict[str, list[str]] = {}
    if mode == "investigation":
        related_ids = _dedupe([event_id for finding in finding_models for event_id in (finding.related_event_ids or [])])
        related_event_map = _event_map_for_ids(case_id, related_ids)
        existing_ids = {str(item.get("id")) for item in event_rows}
        for finding in finding_models:
            for event_id in _dedupe(finding.related_event_ids or []):
                related_finding_map.setdefault(event_id, []).append(finding.id)
                if event_id not in existing_ids and event_id in related_event_map:
                    hit = {"_id": event_id, "_source": related_event_map[event_id]}
                    event_rows.append(_format_event_result(hit, case_id=case_id, db=db))
                    existing_ids.add(event_id)

    bookmarks = _bookmark_query(db, case_id, params) if include_bookmarks else []
    bookmark_map = {bookmark.event_id: bookmark for bookmark in bookmarks}

    compact_items = [add_event_source_provenance(_compact_event_row(row, related_finding_ids=related_finding_map.get(str(row.get("id")), []), bookmark=bookmark_map.get(str(row.get("id"))))) for row in event_rows]
    # Either within an explicit, bounded window ("what happened this hour")
    # or under an explicit text query (a file name, say) -- not on the
    # default/open-ended, unfiltered timeline, where every MFT row could add
    # up to 7 extra entries. A text query has no time bound, so
    # time_from/time_to stay None in that case -- _mft_macb_timeline_points
    # treats a None bound as unbounded, i.e. no field is excluded on that
    # side, which is what "show everything about this searched-for file"
    # needs.
    window_from = _parse_time(params.get("time_from")) if params.get("time_from") else None
    window_to = _parse_time(params.get("time_to")) if params.get("time_to") else None
    has_text_query = bool(str(params.get("q") or "").strip())
    if (window_from and window_to) or has_text_query:
        for item in list(compact_items):
            compact_items.extend(_mft_macb_timeline_points(item, time_from=window_from, time_to=window_to))
    compact_findings = [_compact_finding_row(row) for row in finding_rows]
    compact_bookmarks = []
    if include_bookmarks:
        event_map = _event_map_for_ids(case_id, [bookmark.event_id for bookmark in bookmarks])
        compact_bookmarks = [_compact_bookmark_row(bookmark, event=event_map.get(bookmark.event_id), case_id=case_id, db=db) for bookmark in bookmarks]

    memory_payload = None if wants_non_memory_source(params) else memory_timeline_items(db, case_id, {**params, "page": 1, "page_size": fetch_limit})
    memory_items = (memory_payload or {}).get("items") or []
    warnings.extend((memory_payload or {}).get("warnings") or [])
    merged = [item for item in [*compact_items, *compact_findings, *compact_bookmarks, *memory_items] if _matches_timeline_filters(item, params)]
    merged = _filter_timeline_source_category(merged, params)
    merged = _sort_mixed_items(merged, sort)

    if params.get("finding_id"):
        finding_filter = str(params.get("finding_id"))
        merged = [item for item in merged if finding_filter in [str(value) for value in (item.get("related_finding_ids") or [])] or item.get("id") == finding_filter]
    if params.get("process_node_id"):
        process_filter = str(params.get("process_node_id"))
        merged = [item for item in merged if process_filter in [str(value) for value in (item.get("related_process_node_ids") or [])]]
    if params.get("key_events_only"):
        merged = [item for item in merged if item.get("is_key_event")]

    total = len(merged)
    # "total" is the size of the merged, paginable window -- not how many events
    # the query actually matched. The window is bounded by fetch_limit, so on a
    # large case it silently settles near that bound and reads as if the case
    # held only a few hundred events. Say what was really matched.
    if len(event_rows) >= fetch_limit and event_total > len(event_rows):
        warnings.append(
            f"Showing {len(event_rows)} of {event_total} matching events in this view. "
            "Narrow by host, time range or filters to reach the rest."
        )
    page_items = merged[offset : offset + page_size]
    groups = _timeline_groups(page_items, str(params.get("group_by") or "hour"))
    next_cursor = _encode_cursor(offset + page_size) if offset + page_size < total else None
    return {
        "case_id": case_id,
        "query": params,
        "mode": mode,
        "total": total,
        "event_total": event_total,
        "page_size": page_size,
        "next_cursor": next_cursor,
        "items": page_items,
        "groups": groups,
        "facets": _timeline_facets(merged) if params.get("include_facets", False) else {},
        "undated_count": int((memory_payload or {}).get("undated_count") or 0),
        "warnings": warnings,
    }


def _filter_timeline_source_category(rows: list[dict[str, Any]], params: dict[str, Any]) -> list[dict[str, Any]]:
    category = normalize_source_category(params.get("source_category") or params.get("source"))
    if not category:
        return rows
    return [row for row in rows if str(row.get("source_category") or (row.get("raw") or {}).get("source_category") or "") == category]


# Filters only the events index understands: with any of them set, Volatility's memory events
# (which carry none of these fields) are left out rather than shown unfiltered.
_EVENT_ONLY_FILTERS = ("file_path", "domain", "ip", "hash", "url", "severity", "finding_id", "process_node_id", "platform", "key_events_only", "risk_min")
_VOLATILITY_EVENT_CATEGORY = {"processes": "process", "network": "network", "suspicious": "memory", "shell": "process"}
# How many Volatility events one Timeline page merges at most.
_MAX_MEMORY_TIMELINE_ROWS = 5000


def _volatility_timeline_rows(db: Session, case_id: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    """Dated Volatility events (process start/exit, network connections, suspicious memory, timed
    shell commands) of the case's memory images, as lightweight Timeline rows. They live in the
    memory index, not the events index, so search_events_v2 never returns them."""
    from app.services.investigation_memory import _evidence_host_name, memory_evidences
    from app.services.memory.evidence_timeline import VOLATILITY_ARTIFACT_TYPES, VOLATILITY_KINDS, _volatility_items

    if wants_non_memory_source(params) or any(params.get(key) for key in _EVENT_ONLY_FILTERS):
        return []
    try:
        evidences = memory_evidences(db, case_id, params.get("evidence_id"))
    except HTTPException:
        return []
    time_from = _parse_time(params.get("time_from")) if params.get("time_from") else None
    time_to = _parse_time(params.get("time_to")) if params.get("time_to") else None
    text = str(params.get("q") or "").strip().lower()
    process_name = str(params.get("process_name") or "").strip().lower()
    rows: list[dict[str, Any]] = []
    for evidence in evidences:
        host = _evidence_host_name(db, evidence)
        for item in _volatility_items(db, case_id, str(evidence.id), set(VOLATILITY_KINDS)):
            moment = _parse_time(item["timestamp"])
            if moment is None or (time_from and moment < time_from) or (time_to and moment > time_to):
                continue
            if process_name and str(item.get("process_name") or "").lower() != process_name:
                continue
            if text and text not in " ".join(str(item.get(key) or "") for key in ("title", "summary", "process_name", "pid")).lower():
                continue
            artifact_type = VOLATILITY_ARTIFACT_TYPES[item["kind"]]
            row = {
                "id": f"memory:{item['id']}",
                "kind": "event",
                "timestamp": item["timestamp"],
                "time_bucket": None,
                "title": item.get("title"),
                "summary": item.get("summary") or item.get("title"),
                "artifact_type": artifact_type,
                "parser": item.get("source"),
                "event_type": item.get("event_type"),
                "event_category": _VOLATILITY_EVENT_CATEGORY[item["kind"]],
                "risk_score": 0,
                "severity": None,
                "host": host,
                "user": None,
                "evidence_id": str(evidence.id),
                "source_file": None,
                "source_category": "Memory",
                "key_entity": item.get("process_name"),
                "related_finding_ids": [],
                "related_process_node_ids": [],
                "is_key_event": False,
                "bookmark": None,
                "data_quality": [],
                "raw": {
                    "evidence_id": str(evidence.id),
                    "case_id": case_id,
                    "source_category": "Memory",
                    "memory_run_id": item.get("run_id"),
                    "artifact": {"type": artifact_type, "parser": item.get("source")},
                    "process": {"pid": item.get("pid"), "name": item.get("process_name")},
                },
            }
            if _matches_timeline_filters(row, params):
                rows.append(row)
    return rows


def _merged_lightweight_page(case_id: str, event_params: dict[str, Any], memory_rows: list[dict[str, Any]], *, offset: int, page_size: int, descending: bool, db: Session) -> tuple[int, list[dict[str, Any]], list[str]]:
    """One page of the events index's timeline merged with Volatility's memory events.

    The memory events are few (hundreds) and all in hand; the events can be hundreds of thousands
    and are read as one window: the merged page [offset, offset+n) needs event rows from index
    offset-m to offset+n (m memory events can come before it), plus one row before that window
    to place the memory events that fall before it. On equal times event rows come first.
    """
    warnings: list[str] = []

    def key(row: dict[str, Any]) -> datetime:
        return _parse_time(str(row.get("timestamp") or "")) or datetime.min.replace(tzinfo=UTC)

    memory_rows = sorted(memory_rows, key=lambda row: (key(row), row["id"]), reverse=descending)
    if len(memory_rows) > _MAX_MEMORY_TIMELINE_ROWS:
        warnings.append(f"Showing the first {_MAX_MEMORY_TIMELINE_ROWS} of {len(memory_rows)} memory (Volatility) events in this view. Narrow by host, evidence or time range to reach the rest.")
        memory_rows = memory_rows[:_MAX_MEMORY_TIMELINE_ROWS]
    m = len(memory_rows)
    start = max(0, offset - m - 1)
    window_params = {**event_params, "cursor": _encode_cursor(start), "page": None, "page_size": page_size + m + 1, "_page_size_limit": page_size + m + 1}
    total_events, event_rows, event_warnings, _ = search_events_v2(case_id, window_params, db=db)
    warnings.extend(event_warnings)
    window = [_compact_event_row_lightweight(row) for row in event_rows if row.get("timestamp")]

    # Times parsed once; positions by binary search (sign-flipped for newest first, so one
    # ascending comparison serves both orders).
    sign = -1 if descending else 1

    def ordinal(row: dict[str, Any]) -> float:
        return sign * key(row).timestamp()

    memory_keys = [ordinal(row) for row in memory_rows]
    window_keys = [ordinal(row) for row in window]
    placed: list[tuple[int, int, dict[str, Any]]] = []
    for index, row in enumerate(window):
        # Memory rows strictly before this event (on equal times the event comes first).
        placed.append((start + index + bisect_left(memory_keys, window_keys[index]), 0, row))
    for index, row in enumerate(memory_rows):
        if start > 0 and window_keys and memory_keys[index] < window_keys[0]:
            continue  # before the window: on an earlier page
        # Events at or before this memory row's time.
        placed.append((index + start + bisect_right(window_keys, memory_keys[index]), 1, row))
    page = [row for position, _, row in sorted(placed, key=lambda item: (item[0], item[1])) if offset <= position < offset + page_size]
    return total_events + m, page, warnings


def build_lightweight_timeline_response(db: Session, case_id: str, params: dict[str, Any]) -> dict[str, Any]:
    mode = str(params.get("mode") or "full")
    sort = str(params.get("sort") or "timestamp_desc")
    page_size = max(1, min(int(params.get("page_size") or 100), 500))
    offset = _decode_cursor(params.get("cursor")) if params.get("cursor") else max(0, (int(params.get("page") or 1) - 1) * page_size)
    event_params = {
        **params,
        "scope": "events",
        "page_size": page_size,
        "include_facets": False,
        "include_highlights": False,
        "include_findings": False,
        "include_bookmarks": False,
        "has_timestamp": True,
        "timeline_only": True,
        "include_low_value": False,
        "include_low_confidence_timestamps": False,
        "sort": sort,
    }
    memory_rows = _volatility_timeline_rows(db, case_id, params) if sort in ("timestamp_asc", "timestamp_desc") else []
    if memory_rows:
        total, page_items, warnings = _merged_lightweight_page(case_id, event_params, memory_rows, offset=offset, page_size=page_size, descending=sort == "timestamp_desc", db=db)
    else:
        total, event_rows, warnings, _ = search_events_v2(case_id, event_params, db=db)
        page_items = [_compact_event_row_lightweight(row) for row in event_rows if row.get("timestamp")]
    window_from = _parse_time(params.get("time_from")) if params.get("time_from") else None
    window_to = _parse_time(params.get("time_to")) if params.get("time_to") else None
    has_text_query = bool(str(params.get("q") or "").strip())
    if (window_from and window_to) or has_text_query:
        for item in list(page_items):
            page_items.extend(_mft_macb_timeline_points(item, time_from=window_from, time_to=window_to))
    groups = _timeline_groups(page_items, str(params.get("group_by") or "hour"))
    next_cursor = _encode_cursor(offset + page_size) if offset + page_size < total else None
    return {
        "case_id": case_id,
        "query": {**event_params, "lightweight": True},
        "mode": mode,
        "total": total,
        "page_size": page_size,
        "next_cursor": next_cursor,
        "items": page_items,
        "groups": groups,
        "facets": {},
        "warnings": warnings,
        "timeline_status": "lightweight",
        "timestamped_docs_count": total,
        "documents_without_timestamp_count": 0,
    }


def timeline_around_event(db: Session, case_id: str, event_id: str, *, window: str = "30m", page_size: int = 100) -> dict[str, Any]:
    # A timeline row for one of an MFT document's non-primary MACB points
    # (see _mft_macb_timeline_points) has a synthetic id, "<real id>::<macb
    # field>" -- it isn't a document of its own, so anchor on the real
    # document but read the specific MACB field's timestamp, not the
    # document's own @timestamp (which belongs to a different MACB point).
    base_event_id, _, macb_field = event_id.partition("::")
    if macb_field not in _MFT_MACB_TIMELINE_FIELDS:
        base_event_id, macb_field = event_id, ""
    source = fetch_event_by_id(case_id, base_event_id, event_index=None, opensearch_id=base_event_id) or fetch_event_by_id(case_id, base_event_id, event_index=None, opensearch_id=None)
    if not source:
        raise HTTPException(status_code=404, detail="Event not found")
    timestamp_value = ((source.get("mft") or {}).get(macb_field) if macb_field else None) or source.get("@timestamp")
    timestamp = _parse_time(str(timestamp_value or ""))
    if not timestamp:
        raise HTTPException(status_code=400, detail="Event does not have a searchable timestamp")
    delta = _parse_window(window)
    return build_timeline_response(
        db,
        case_id,
        {
            "mode": "full",
            "time_from": (timestamp - delta).isoformat(),
            "time_to": (timestamp + delta).isoformat(),
            "evidence_id": source.get("evidence_id"),
            "sort": "timestamp_asc",
            "page_size": page_size,
            "include_findings": True,
            "include_bookmarks": True,
            "group_by": "hour",
        },
    )


def timeline_around_finding(db: Session, case_id: str, finding_id: str, *, window: str = "30m", page_size: int = 100) -> dict[str, Any]:
    finding = db.get(Finding, finding_id)
    if not finding or finding.case_id != case_id:
        raise HTTPException(status_code=404, detail="Finding not found")
    delta = _parse_window(window)
    start = finding.time_start or finding.created_at
    end = finding.time_end or finding.time_start or finding.created_at
    response = build_timeline_response(
        db,
        case_id,
        {
            "mode": "investigation",
            "time_from": (start.astimezone(UTC) - delta).isoformat() if start else None,
            "time_to": (end.astimezone(UTC) + delta).isoformat() if end else None,
            "evidence_id": finding.evidence_id,
            "host": (finding.related_hosts or [None])[0],
            "finding_id": finding_id,
            "sort": "timestamp_asc",
            "page_size": page_size,
            "include_findings": True,
            "include_bookmarks": True,
            "group_by": "hour",
        },
    )
    response["finding"] = _format_finding_result(finding)
    response["related_events"] = search_related_to_finding_v2(db, case_id, finding_id, page_size=page_size)
    return response
