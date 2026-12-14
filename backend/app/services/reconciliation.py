from __future__ import annotations

import logging
import sys
from collections import Counter
from collections.abc import Iterable
from typing import Any

from sqlalchemy.orm import Session

from app.core.opensearch import get_events_index, get_opensearch_client, index_exists, iter_case_events
from app.ingest.fingerprints import FINGERPRINT_VERSION, compute_event_fingerprint
from app.models.detection_result import DetectionResult
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.timeline_bookmark import TimelineBookmark

logger = logging.getLogger(__name__)

# Values per terms query when looking events up by id. An evidence can hold
# millions of events, so reconciliation never walks the whole evidence: it
# fetches only the events the case's detections, bookmarks and findings point to.
_LOOKUP_BATCH = 500
_COLLISION_EXAMPLES = 20
# Detection statuses set by automation that reconciliation must not overwrite
# when the linked event is gone.
_KEEP_STATUS_WHEN_EVENT_GONE = frozenset({"stale", "stale_event_link", "promoted_to_finding"})


def _event_scope(case_id: str, evidence_id: str, field: str, values: Iterable[Any]) -> list[dict[str, Any]]:
    """Events of one evidence whose `field` (a keyword field such as
    `event_id` or `stable_event_id`) is one of `values`, oldest first."""
    wanted = sorted({str(value).strip() for value in values if str(value or "").strip()})
    events: list[dict[str, Any]] = []
    for start in range(0, len(wanted), _LOOKUP_BATCH):
        query = {
            "bool": {
                "filter": [
                    {"term": {"evidence_id": evidence_id}},
                    {"terms": {field: wanted[start : start + _LOOKUP_BATCH]}},
                ]
            }
        }
        events.extend(iter_case_events(case_id, query=query, max_docs=sys.maxsize))
    return events


def _identity_stats(case_id: str, evidence_id: str) -> dict[str, Any]:
    """Counts of the evidence's events by stable id, computed in OpenSearch
    (aggregations) so the size of the evidence does not matter."""
    stats: dict[str, Any] = {
        "event_count": 0,
        "events_with_stable_id": 0,
        "docs_with_stable_id": 0,
        "best_effort_count": 0,
        "by_artifact_type": {},
        "collision_count": 0,
        "collisions": [],
    }
    client = get_opensearch_client()
    index = get_events_index(case_id)
    if not index_exists(client, index):
        return stats
    scope = {"term": {"evidence_id": evidence_id}}
    try:
        result = client.search(
            index=index,
            body={
                "size": 0,
                "track_total_hits": True,
                "query": scope,
                "aggs": {
                    "with_id": {"filter": {"exists": {"field": "stable_event_id"}}},
                    "best_effort": {"filter": {"term": {"data_quality": "fingerprint_best_effort"}}},
                    "by_type": {"terms": {"field": "artifact.type", "size": 500, "missing": "unknown"}},
                },
            },
            params={"ignore_unavailable": "true"},
        )
        aggs = result.get("aggregations") or {}
        stats["event_count"] = int(((result.get("hits") or {}).get("total") or {}).get("value") or 0)
        stats["docs_with_stable_id"] = int((aggs.get("with_id") or {}).get("doc_count") or 0)
        stats["best_effort_count"] = int((aggs.get("best_effort") or {}).get("doc_count") or 0)
        stats["by_artifact_type"] = {str(bucket["key"]): int(bucket["doc_count"]) for bucket in (aggs.get("by_type") or {}).get("buckets") or []}
        # Exact unique and colliding stable ids, paged so memory stays flat.
        after: dict | None = None
        unique = 0
        colliding = 0
        examples: list[str] = []
        while True:
            composite: dict[str, Any] = {"size": 10000, "sources": [{"stable": {"terms": {"field": "stable_event_id"}}}]}
            if after:
                composite["after"] = after
            page = client.search(
                index=index,
                body={"size": 0, "query": scope, "aggs": {"ids": {"composite": composite}}},
                params={"ignore_unavailable": "true"},
            )
            ids = (page.get("aggregations") or {}).get("ids") or {}
            buckets = ids.get("buckets") or []
            for bucket in buckets:
                unique += 1
                if int(bucket.get("doc_count") or 0) > 1:
                    colliding += 1
                    if len(examples) < _COLLISION_EXAMPLES:
                        examples.append(str((bucket.get("key") or {}).get("stable")))
            after = ids.get("after_key")
            if not buckets or not after:
                break
        stats["events_with_stable_id"] = unique
        stats["collision_count"] = colliding
        stats["collisions"] = examples
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not compute event identity stats for evidence %s: %s", evidence_id, exc)
    return stats


def _stable_event_id_for_event(event: dict[str, Any]) -> str | None:
    value = str(event.get("stable_event_id") or event.get("event_fingerprint") or "").strip()
    if value:
        return value
    try:
        return compute_event_fingerprint(event).stable_event_id
    except Exception:  # noqa: BLE001
        return None


def _current_stable_event_id(event: dict[str, Any]) -> str | None:
    """The id the event will have once re-indexed: computed again with the
    current fingerprint, not read from the stored one, so what points to an
    event follows it across a fingerprint version change."""
    document = {key: value for key, value in event.items() if key != "id"}
    try:
        return compute_event_fingerprint(document).stable_event_id
    except Exception:  # noqa: BLE001
        return _stable_event_id_for_event(event)


def capture_reprocess_baseline(db: Session, evidence: Evidence) -> dict[str, Any]:
    """Record, before a reprocess deletes the evidence's events, the stable id
    each event the case's bookmarks, detections and findings point to will have
    once re-indexed, which bookmarks belong to this evidence, and the analyst's
    status of each detection. Only those events are read."""
    bookmarks = db.query(TimelineBookmark).filter(TimelineBookmark.case_id == evidence.case_id).all()
    detections = db.query(DetectionResult).filter(DetectionResult.case_id == evidence.case_id, DetectionResult.evidence_id == evidence.id).all()
    findings = db.query(Finding).filter(Finding.case_id == evidence.case_id).all()

    wanted: set[str] = set()
    wanted.update(str(bookmark.event_id) for bookmark in bookmarks if bookmark.event_id)
    wanted.update(str(detection.event_id) for detection in detections if detection.event_id)
    for finding in findings:
        wanted.update(str(event_id) for event_id in (finding.related_event_ids or []) if event_id)

    event_map: dict[str, str] = {}
    for event in _event_scope(evidence.case_id, evidence.id, "event_id", wanted) if wanted else []:
        stable_id = _current_stable_event_id(event)
        if not stable_id:
            continue
        for technical_id in {str(event.get("id") or "").strip(), str(event.get("event_id") or "").strip()}:
            if technical_id:
                event_map[technical_id] = stable_id

    # A case's bookmarks may point to any of its evidences: only those whose
    # event is in this one are reconciled after its reprocess.
    bookmark_ids_in_evidence: list[str] = []
    for bookmark in bookmarks:
        if bookmark.event_id in event_map:
            bookmark.stable_event_id = event_map[bookmark.event_id]
            bookmark.remap_status = "current"
            bookmark_ids_in_evidence.append(str(bookmark.id))

    detection_status_by_fingerprint: dict[str, dict[str, Any]] = {}
    for detection in detections:
        if detection.event_id and str(detection.event_id) in event_map:
            detection.matched_stable_event_id = event_map[str(detection.event_id)]
        if detection.dedup_fingerprint:
            detection_status_by_fingerprint[str(detection.dedup_fingerprint)] = {
                "status": detection.status,
                "analyst_note": detection.analyst_note,
            }

    for finding in findings:
        event_ids = [str(event_id) for event_id in (finding.related_event_ids or []) if event_id]
        if not event_ids:
            continue
        previous = [str(item) for item in (getattr(finding, "related_stable_event_ids", None) or [])]
        if previous and not any(event_id in event_map for event_id in event_ids):
            continue
        finding.related_stable_event_ids = [
            event_map.get(event_id) or (previous[index] if index < len(previous) else event_id)
            for index, event_id in enumerate(event_ids)
        ]

    db.commit()
    return {
        "looked_up_event_count": len(wanted),
        "stable_event_ids": sorted(set(event_map.values())),
        "old_event_id_to_stable_event_id": event_map,
        "bookmark_ids_in_evidence": bookmark_ids_in_evidence,
        "detection_status_by_fingerprint": detection_status_by_fingerprint,
        "bookmark_count": len(bookmarks),
    }


def reconcile_reprocessed_evidence(db: Session, evidence: Evidence) -> dict[str, Any]:
    metadata = dict(evidence.metadata_json or {})
    baseline = dict(metadata.get("reconciliation_baseline") or {})
    old_to_stable = dict(baseline.get("old_event_id_to_stable_event_id") or {})
    bookmarks = db.query(TimelineBookmark).filter(TimelineBookmark.case_id == evidence.case_id).all()
    detections = db.query(DetectionResult).filter(DetectionResult.case_id == evidence.case_id, DetectionResult.evidence_id == evidence.id).all()
    correlation_findings = db.query(Finding).filter(Finding.case_id == evidence.case_id, Finding.source == "correlation_engine").all()

    # Only the events something points to are looked up, by stable id.
    wanted: set[str] = set()
    for bookmark in bookmarks:
        stable_id = str(bookmark.stable_event_id or "").strip() or old_to_stable.get(str(bookmark.event_id))
        if stable_id:
            wanted.add(str(stable_id))
    wanted.update(str(detection.matched_stable_event_id).strip() for detection in detections if str(detection.matched_stable_event_id or "").strip())
    for finding in correlation_findings:
        wanted.update(str(item) for item in (finding.related_stable_event_ids or []) if item)

    stable_to_current: dict[str, dict[str, Any]] = {}
    for event in _event_scope(evidence.case_id, evidence.id, "stable_event_id", wanted) if wanted else []:
        stable_id = _stable_event_id_for_event(event)
        if not stable_id:
            continue
        # Oldest first: on a collision the last one wins, as before.
        stable_to_current[stable_id] = {
            "event_id": str(event.get("event_id") or event.get("id") or ""),
            "opensearch_id": str(event.get("id") or event.get("event_id") or ""),
            "timestamp": event.get("@timestamp"),
        }

    key_events_remapped = 0
    key_events_stale = 0
    bookmarks_in_evidence = {str(item) for item in (baseline.get("bookmark_ids_in_evidence") or [])}
    for bookmark in bookmarks:
        stable_id = str(bookmark.stable_event_id or "").strip() or old_to_stable.get(str(bookmark.event_id))
        if not stable_id:
            continue
        current = stable_to_current.get(stable_id)
        if current:
            bookmark.stable_event_id = stable_id
            if bookmark.event_id != current["event_id"]:
                key_events_remapped += 1
                bookmark.remap_status = "remapped"
            else:
                bookmark.remap_status = "current"
            bookmark.event_id = current["event_id"]
        elif str(bookmark.id) in bookmarks_in_evidence:
            # Its event was in this evidence and is not there any more.
            bookmark.remap_status = "stale"
            key_events_stale += 1
        # Otherwise the bookmark points to another evidence of the case: left as is.

    matched_existing = 0
    detections_created = 0
    stale_archived = 0
    detections_event_gone = 0
    baseline_status = {str(key): value for key, value in dict(baseline.get("detection_status_by_fingerprint") or {}).items()}
    active_fingerprints: Counter[str] = Counter()
    # The reprocess has just produced its own detections (still "new"); the previous run's are
    # "stale". Built-in rules run again at every ingest, so one of their old detections is current
    # only if the new run raised the same rule on the same event: then the new one carries the
    # analyst's status and note on, and the old one stays archived (no duplicate). An old built-in
    # detection with no such twin is a rule that no longer fires there, and stays archived too.
    # Detections of other engines (imported rule runs) are not re-run, so they keep coming back
    # when their event still exists.
    fresh_by_key: dict[tuple[str, str], DetectionResult] = {}
    keep_archived: set[int] = set()
    for detection in detections:
        stable_id = str(detection.matched_stable_event_id or "").strip()
        if detection.status != "stale" and stable_id and detection.deleted_at is None:
            fresh_by_key.setdefault((_detection_rule_key(detection), stable_id), detection)
    for detection in detections:
        stable_id = str(detection.matched_stable_event_id or "").strip()
        if detection.status != "stale" or not stable_id:
            continue
        twin = fresh_by_key.get((_detection_rule_key(detection), stable_id))
        if twin is not None:
            if detection.analyst_note and not twin.analyst_note:
                twin.analyst_note = detection.analyst_note
            previous = str(((baseline.get("detection_status_by_fingerprint") or {}).get(str(detection.dedup_fingerprint or "")) or {}).get("status") or "")
            if previous and previous not in {"new", "stale"}:
                twin.status = previous
            keep_archived.add(id(detection))
        elif _is_builtin_detection(detection):
            keep_archived.add(id(detection))
    for detection in detections:
        if detection.dedup_fingerprint:
            active_fingerprints[str(detection.dedup_fingerprint)] += 1
            if str(detection.dedup_fingerprint) in baseline_status:
                matched_existing += 1
                preserved = baseline_status[str(detection.dedup_fingerprint)]
                if preserved.get("status") not in {None, "", "stale"} and id(detection) not in keep_archived:
                    detection.status = str(preserved["status"])
                if preserved.get("analyst_note") and not detection.analyst_note:
                    detection.analyst_note = preserved.get("analyst_note")
        stable_id = str(detection.matched_stable_event_id or "").strip()
        if stable_id and stable_id in stable_to_current:
            current = stable_to_current[stable_id]
            detection.event_id = current["event_id"] or detection.event_id
            detection.opensearch_id = current["opensearch_id"] or detection.opensearch_id
            if detection.status == "stale" and id(detection) not in keep_archived:
                detection.status = "new"
        elif detection.status == "stale":
            stale_archived += 1
        elif stable_id and detection.deleted_at is None and detection.status not in _KEEP_STATUS_WHEN_EVENT_GONE:
            # A reprocess that does not run the rules again (core indexing)
            # keeps the previous detections; one whose event is no longer
            # indexed must not stay active with a link to a deleted event.
            detection.status = "stale_event_link"
            detections_event_gone += 1

    findings_matched_existing = 0
    findings_created = 0
    findings_stale_removed_or_archived = 0
    for finding in correlation_findings:
        stable_ids = [str(item) for item in (finding.related_stable_event_ids or []) if item]
        if stable_ids:
            findings_matched_existing += 1
            finding.related_event_ids = [stable_to_current[item]["event_id"] for item in stable_ids if item in stable_to_current]

    report = {
        "case_id": evidence.case_id,
        "evidence_id": evidence.id,
        "findings_matched_existing": findings_matched_existing,
        "findings_created": findings_created,
        "findings_stale_removed_or_archived": findings_stale_removed_or_archived,
        "detections_matched_existing": matched_existing,
        "detections_created": detections_created,
        "key_events_remapped": key_events_remapped,
        "key_events_stale": key_events_stale,
        "events_looked_up": len(wanted),
        "detections_event_gone": detections_event_gone,
        "warnings": [],
    }
    stats = _identity_stats(evidence.case_id, evidence.id)
    if stats["collision_count"]:
        report["warnings"].append("stable_event_id_collision_detected")
    identity_report = {
        "case_id": evidence.case_id,
        "evidence_id": evidence.id,
        "fingerprint_version": FINGERPRINT_VERSION,
        "event_count": stats["event_count"],
        "events_with_stable_id": stats["events_with_stable_id"],
        "events_missing_stable_id": max(stats["event_count"] - stats["docs_with_stable_id"], 0),
        "best_effort_count": stats["best_effort_count"],
        "by_artifact_type": stats["by_artifact_type"],
        "collision_count": stats["collision_count"],
        "collisions": stats["collisions"],
        "warnings": report["warnings"],
    }
    metadata["reconciliation_report"] = report
    metadata["event_identity_report"] = identity_report
    evidence.metadata_json = metadata
    db.commit()
    return {"reconciliation_report": report, "event_identity_report": identity_report}


def _detection_rule_key(detection: DetectionResult) -> str:
    return str(detection.rule_id or detection.rule_name or "")


def _is_builtin_detection(detection: DetectionResult) -> bool:
    return str(detection.engine or detection.source_engine or "").lower() == "builtin"
