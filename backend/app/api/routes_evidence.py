import json
import logging
from pathlib import Path
import re
import shutil
from typing import Any
from uuid import uuid4

logger = logging.getLogger(__name__)

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from redis import Redis
from rq import Queue
from rq.command import send_stop_job_command
from rq.exceptions import InvalidJobOperation
from rq.job import Job
from rq.registry import StartedJobRegistry
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.core.activity import log_activity
from app.core.app_settings import load_runtime_settings
from app.core.config import get_settings
from app.core.database import get_db, utc_now, utc_now_naive
from app.models.case_host import CaseHost
from app.core.evidence_paths import fingerprint_external_path, storage_capabilities, validate_external_path
from app.core.manifest import default_manifest, write_manifest
from app.core.opensearch import OpenSearchIngestBlockedError, count_documents, delete_events_by_evidence, get_events_index, get_opensearch_client, resolve_aggregatable_field, search_documents
from app.core.storage import (
    MemoryUploadError,
    build_evidence_root,
    evidence_manifest_path,
    evidence_staging_dir,
    import_existing_path,
    is_memory_upload_filename,
    reset_extracted_dir,
    reset_staging_dir,
    safe_remove,
    save_segmented_uploads,
    save_folder_uploads,
    save_memory_upload,
    save_upload,
    sha256_file,
)
from app.ingest.detector import detect_evidence_type
from app.ingest.evidence_classifier import EvidenceCategory, get_evidence_classifier
from app.ingest.velociraptor import discover_velociraptor_evidences, open_evidence_container
from app.ingest.velociraptor.zip_inventory import is_supported_archive_container
from app.models.artifact import Artifact
from app.models.case import Case
from app.models.detection_result import DetectionResult
from app.models.disk_image import DiskImage, DiskVolume, OSInstallation
from app.models.evidence import Evidence, EvidenceCustodyEvent, EvidenceCustodyEventType, EvidenceIntegrityStatus, EvidencePlatform, EvidenceStorageMode, EvidenceType, IngestStatus, detect_evidence_platform, resolve_evidence_platform
from app.models.memory import MemoryUpload
from app.models.rule_run import RuleRun, RuleRunStatus
from app.schemas.disk_image import DiskImageRead, InstallationSummary
from app.schemas.evidence import ArtifactRead, EvidenceRead, EvidenceRunQueuedResponse, EvidenceRunRead
from app.schemas.evidence import EvidenceBenchmarkQueuedResponse, EvidenceBenchmarkRead
from app.schemas.rule import DetectionRead, RuleRunRead, RulesRunRequest
from app.services.source_tables import delete_source_table_indices_for_evidence
from app.services.evidence_runs import (
    get_evidence_run,
    list_evidence_runs,
    mark_opensearch_infrastructure_block,
    merge_evidence_metadata,
    sync_ingest_run_from_metadata,
    start_ingest_run,
    upsert_ingest_run,
)
from app.services.auth_dependencies import get_optional_user
from app.services.evidence_container_prep import ContainerPrepError, prepare_upload_container
from app.services.evidence_integrity import build_evidence_integrity_payload, build_evidence_manifest, duplicate_evidence_error_detail, find_duplicate_evidence, record_evidence_event, serialize_evidence_event, verify_evidence_integrity
from app.services.processing_queue import get_evidence_processing, get_evidence_processing_run, list_case_processing
from app.services.ingest_benchmarks import (
    benchmark_mode_to_reprocess_mode,
    compare_ingest_benchmarks,
    create_ingest_benchmark,
    get_ingest_benchmark,
    get_ingest_benchmark_by_run_id,
    list_ingest_benchmarks,
    upsert_ingest_benchmark,
)
from app.services.ingest_plan import (
    append_plan_snapshot,
    build_plan,
    build_reprocess_preview,
    candidate_map_from_discovery,
    get_last_successful_plan,
    legacy_plan_from_metadata,
    persist_requested_plan,
    persist_plan,
    rebuild_ingest_plan_from_last_run,
)
from app.services.indexing_profiles import build_indexing_plan, create_indexing_plan_run, evidence_has_active_indexing, normalize_indexing_profile
from app.services.job_watchdog import _find_ingest_job, maybe_reconcile_stale_ingest, maybe_reconcile_stale_indexing_plan, redis_conn, release_stale_ingest_lock, run_benchmark_watchdog
from app.services.on_demand_modules import build_on_demand_module_registry
from app.services.parser_registry import (
    build_indexed_field_coverage_by_artifact_type,
    build_parser_coverage_matrix,
    build_parser_registry_report,
    build_searchable_contract_report,
)
from app.services.problematic_artifacts import (
    build_long_tail_artifacts_report,
    build_problematic_artifacts_report,
    problematic_artifacts_require_error_status,
    resolve_problematic_artifact_path,
    run_evtx_health_check,
)
from app.services.host_resolution import (
    HostResolution,
    assign_evidence_host as service_assign_evidence_host,
    host_display_name,
    normalize_provided_host,
    record_host_assignment_event,
    require_provided_host,
    resolve_host,
    validate_case_host_id,
)
from app.services.memory.upload_lifecycle import (
    MemoryUploadRegistrationError,
    create_memory_upload,
    mark_memory_upload_failed,
    normalize_upload_id,
    register_memory_evidence,
    update_memory_upload,
)
from app.services.usable_ingest import FULL_FORENSIC_MODE, USABLE_INGEST_MODE, ingest_mode_metadata, normalize_ingest_mode
from app.models.user import User
from app.models.assignment_history import AssignmentHistory
from datetime import UTC, datetime
from app.disk_images.service import detect_disk_image_format
from app.services.reassignment import execute_host_reassignment, backfill_evidence_documents, invalidate_host_caches
from app.services.reconciliation import capture_reprocess_baseline
from app.ingest.raw_parsers.srumecmd_backend import detect_srum_backend
from app.workers.tasks import _resolve_retry_profile, enqueue_core_ez_rebuild, enqueue_defender_evtx_index, enqueue_ingest, enqueue_mft_full_index, enqueue_mft_summary_index, enqueue_problematic_artifact_retry, enqueue_recmd_user_activity_index, enqueue_persistence_sniper_index, enqueue_registry_persistence_summary_index, enqueue_shellbags_index, enqueue_srum_index, enqueue_usn_index


router = APIRouter(tags=["evidences"])
settings = get_settings()
redis_conn = Redis.from_url(settings.redis_url)
ingest_queue = Queue("dfir-ingest", connection=redis_conn)

RAW_COLLECTION_ENTRY_PATTERNS = (
    r"(^|/)(uploads/auto/|results/)",
    r"(^|/)(windows|users|programdata|documents and settings)/",
    r"windows/system32/winevt/logs/",
    r"windows/system32/wbem/repository/",
    r"windows/inf/setupapi\.dev\.log$",
    r"programdata/microsoft/network/downloader/(qmgr0\.dat|qmgr1\.dat|qmgr\.db)$",
    r"windows/system32/config/(system|software|sam|security)$",
    r"users/[^/]+/(ntuser\.dat|appdata/local/microsoft/windows/usrclass\.dat)$",
)
MEMORY_UPLOAD_CANDIDATE_EXTENSIONS = {".raw", ".mem", ".dmp", ".dump", ".bin", ".img", ".vmem", ".lime", ".aff4"}


def _load_evidence_manifest(item: Evidence) -> dict:
    manifest_path = evidence_manifest_path(item.case_id, item.id)
    if manifest_path.exists():
        try:
            return json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return default_manifest(item)
    return default_manifest(item)


def _get_case_evidence(db: Session, case_id: str, evidence_id: str) -> Evidence:
    item = db.get(Evidence, evidence_id)
    if not item or item.case_id != case_id:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return item


def _custody_events_for_evidence(db: Session, evidence_id: str) -> list[EvidenceCustodyEvent]:
    return (
        db.query(EvidenceCustodyEvent)
        .filter(EvidenceCustodyEvent.evidence_id == evidence_id)
        .order_by(EvidenceCustodyEvent.timestamp.asc())
        .all()
    )


def _record_upload_custody_events(db: Session, evidence: Evidence, *, actor_user_id: str | None, hash_summary: str = "SHA-256 computed for uploaded evidence.") -> None:
    record_evidence_event(
        db,
        evidence,
        EvidenceCustodyEventType.uploaded,
        "Evidence uploaded and registered.",
        actor_user_id=actor_user_id,
        details={
            "original_filename": evidence.original_filename,
            "size_bytes": evidence.size_bytes,
            "evidence_type": getattr(evidence.evidence_type, "value", evidence.evidence_type),
        },
    )
    if evidence.sha256:
        record_evidence_event(
            db,
            evidence,
            EvidenceCustodyEventType.hash_computed,
            hash_summary,
            actor_user_id=actor_user_id,
            details={"sha256": evidence.sha256, "size_bytes": evidence.size_bytes},
        )


def _current_user_id(current_user: User | None) -> str | None:
    value = getattr(current_user, "id", None)
    return str(value) if value else None


def _resolve_requested_platform(value: str | None, *, filename: str | None = None, paths: list[str] | None = None, evidence_type: str | None = None) -> tuple[str, str, str]:
    provided, detected, effective = resolve_evidence_platform(
        value,
        detect_evidence_platform(filename=filename, paths=paths, evidence_type=evidence_type),
        evidence_type=evidence_type,
    )
    return provided, detected, effective


def _drop_empty_runtime_action(metadata: dict) -> dict:
    cleaned = dict(metadata)
    if cleaned.get("current_action") is None:
        cleaned.pop("current_action", None)
    return cleaned


def _actor_label(current_user: User | None, fallback: str | None = None) -> str:
    return fallback or _current_user_id(current_user) or "analyst"


def _host_display_name(db: Session, host_id: str | None) -> str | None:
    return host_display_name(db, host_id)


def _record_host_assignment_event(
    db: Session,
    evidence: Evidence,
    *,
    previous_host_id: str | None,
    new_host_id: str | None,
    actor_user_id: str | None,
    actor: str,
    reason: str | None,
    method: str,
    host_created: bool = False,
) -> None:
    record_host_assignment_event(
        db,
        evidence,
        actor_user_id=actor_user_id,
        previous_host_id=previous_host_id,
        new_host_id=new_host_id,
        actor=actor,
        reason=reason,
        method=method,
        host_created=host_created,
    )


def _set_evidence_host_assignment(
    db: Session,
    evidence: Evidence,
    *,
    host_id: str | None,
    actor_user_id: str | None,
    actor: str,
    reason: str | None = None,
    method: str = "analyst_assigned",
    confidence: str = "high",
    host_created: bool = False,
) -> Evidence:
    return service_assign_evidence_host(db, evidence, host_id=host_id, actor_user_id=actor_user_id, actor=actor, reason=reason, method=method, confidence=confidence, host_created=host_created)


def _artifact_id_lookup(artifact_rows: list[Artifact]) -> dict[tuple[str, str], str]:
    artifact_id_by_key: dict[tuple[str, str], str] = {}
    for artifact in artifact_rows:
        source_path = str(artifact.source_path or "")
        parser_name = str(artifact.parser or "")
        artifact_name = str(artifact.name or "")
        for key in (
            (source_path, parser_name),
            (source_path, ""),
            (artifact_name, parser_name),
            (artifact_name, ""),
        ):
            if key[0]:
                artifact_id_by_key[key] = artifact.id
    return artifact_id_by_key


def _problematic_artifacts_report_for_evidence(item: Evidence, db: Session) -> dict[str, Any]:
    manifest = _load_evidence_manifest(item)
    artifact_rows = db.query(Artifact).filter(Artifact.evidence_id == item.id).all()
    return build_problematic_artifacts_report(item, manifest, artifact_id_by_key=_artifact_id_lookup(artifact_rows), artifact_rows=artifact_rows)


def _build_problematic_retry_candidates(report: dict[str, Any]) -> dict[str, Any]:
    items = list(report.get("items") or [])
    candidates: list[dict[str, Any]] = []
    excluded_skipped_empty = 0
    excluded_warnings = 0
    excluded_other = 0
    affected_families: dict[str, int] = {}
    for item in items:
        effective_status = str(item.get("effective_status") or item.get("status") or "").strip().lower()
        status = str(item.get("status") or "").strip().lower()
        records_read = int(item.get("effective_records_read") or item.get("records_read") or 0)
        records_indexed = int(item.get("effective_records_indexed") or item.get("records_indexed") or 0)
        retryable = bool(item.get("retryable"))
        data_loss_expected = bool(item.get("current_data_loss_expected") if item.get("current_data_loss_expected") is not None else item.get("data_loss_expected"))
        fully_indexed_warning = effective_status in {"parsed_with_warning", "accepted_warning", "health_check_only_valid", "source_missing_but_indexed"} and records_read > 0 and records_read == records_indexed
        no_records = effective_status in {"skipped_empty", "completed_no_records", "unsupported_no_records"} or status in {"skipped_empty", "completed_no_records", "unsupported_no_records"}
        if retryable and data_loss_expected and not no_records and not fully_indexed_warning and item.get("artifact_id"):
            candidate = dict(item)
            candidates.append(candidate)
            family = str(candidate.get("artifact_type") or candidate.get("parser") or "unknown").strip() or "unknown"
            affected_families[family] = affected_families.get(family, 0) + 1
        elif no_records:
            excluded_skipped_empty += 1
        elif fully_indexed_warning:
            excluded_warnings += 1
        else:
            excluded_other += 1
    return {
        "retry_candidates": candidates,
        "retry_candidate_count": len(candidates),
        "artifact_ids": [str(item.get("artifact_id")) for item in candidates if item.get("artifact_id")],
        "affected_families": affected_families,
        "excluded": {
            "skipped_empty": excluded_skipped_empty,
            "warnings_fully_indexed": excluded_warnings,
            "other_non_retryable": excluded_other,
        },
    }


def _fetch_evidence_sample_events(item: Evidence, *, size: int = 200) -> list[dict[str, Any]]:
    index = get_events_index(item.case_id)
    query = {"term": {"evidence_id": item.id}}
    aggregation_result = search_documents(
        index,
        {
            "size": 0,
            "query": query,
            "aggs": {
                "artifact_type": {"terms": {"field": "artifact.type", "size": 12}},
            },
        },
    )
    buckets = list((((aggregation_result.get("aggregations") or {}).get("artifact_type") or {}).get("buckets") or []))
    artifact_types = [str(bucket.get("key") or "").strip().lower() for bucket in buckets if bucket.get("key")]
    if not artifact_types:
        result = search_documents(
            index,
            {
                "size": size,
                "sort": [{"@timestamp": {"order": "desc", "missing": "_last"}}],
                "query": query,
            },
        )
        hits = list((result.get("hits") or {}).get("hits") or [])
        return [dict(hit.get("_source") or {}) for hit in hits if isinstance(hit, dict)]

    per_type = max(1, min(25, size // max(len(artifact_types), 1)))
    events: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for artifact_type in artifact_types:
        result = search_documents(
            index,
            {
                "size": per_type,
                "sort": [{"@timestamp": {"order": "desc", "missing": "_last"}}],
                "query": {
                    "bool": {
                        "filter": [
                            query,
                            {"term": {"artifact.type": artifact_type}},
                        ]
                    }
                },
            },
        )
        hits = list((result.get("hits") or {}).get("hits") or [])
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            event_id = str(hit.get("_id") or "")
            if event_id and event_id in seen_ids:
                continue
            if event_id:
                seen_ids.add(event_id)
            source = dict(hit.get("_source") or {})
            if source:
                events.append(source)
        if len(events) >= size:
            break
    return events[:size]


def _build_evidence_search_summary(item: Evidence) -> dict[str, Any]:
    index = get_events_index(item.case_id)
    query = {"term": {"evidence_id": item.id}}
    total = int((count_documents(index, query).get("count") or 0))
    client = get_opensearch_client()
    source_file_field = resolve_aggregatable_field(client, index, "source_file") or "source_file.keyword"
    host_field = resolve_aggregatable_field(client, index, "host.name") or "host.name"
    user_field = resolve_aggregatable_field(client, index, "user.name") or "user.name"
    aggregation_result = search_documents(
        index,
        {
            "size": 0,
            "query": query,
            "aggs": {
                # Every family and parser: the evidence page lists them all, and a
                # collection easily has more than a dozen (a Mac UAC has 15).
                "artifact_type": {"terms": {"field": "artifact.type", "size": 500}},
                "parser": {"terms": {"field": "artifact.parser", "size": 500}},
                "source_file": {"terms": {"field": source_file_field, "size": 12}},
                "host": {"terms": {"field": host_field, "size": 12}},
                "user": {"terms": {"field": user_field, "size": 12}},
            },
        },
    )
    aggregations = dict(aggregation_result.get("aggregations") or {})

    def _bucket_map(name: str) -> dict[str, int]:
        buckets = list((aggregations.get(name) or {}).get("buckets") or [])
        values: dict[str, int] = {}
        for bucket in buckets:
            key = str(bucket.get("key") or "").strip()
            if not key:
                continue
            values[key] = int(bucket.get("doc_count") or 0)
        return values

    problematic_summary = (item.metadata_json or {}).get("problematic_artifacts_summary")
    problematic_summary = problematic_summary if isinstance(problematic_summary, dict) else {}
    warning_count = int(
        (item.metadata_json or {}).get("warning_count")
        if (item.metadata_json or {}).get("warning_count") is not None
        else problematic_summary.get("indexed_with_warning")
        if problematic_summary
        else len((item.metadata_json or {}).get("warnings") or [])
    )
    error_count = int(
        (item.metadata_json or {}).get("error_count")
        if (item.metadata_json or {}).get("error_count") is not None
        else problematic_summary.get("data_loss_expected_count")
        if problematic_summary
        else 0
    )

    return {
        "evidence_id": item.id,
        "case_id": item.case_id,
        "ingest_status": item.ingest_status.value if hasattr(item.ingest_status, "value") else str(item.ingest_status or ""),
        "display_status": str((item.metadata_json or {}).get("display_status") or "").strip() or None,
        "latest_ingest_run_id": str((item.metadata_json or {}).get("latest_ingest_run_id") or ""),
        "total_indexed_docs": total,
        "investigation_ready": bool((item.metadata_json or {}).get("investigation_ready")) or total > 0,
        "searchable_documents_count": int((item.metadata_json or {}).get("searchable_documents_count") or total),
        "status_reason": str((item.metadata_json or {}).get("status_reason") or "").strip() or None,
        "warning_count": warning_count,
        "error_count": error_count,
        "last_successful_ingest_run_id": str((item.metadata_json or {}).get("last_successful_ingest_run_id") or "").strip() or None,
        "artifact_type_counts": _bucket_map("artifact_type"),
        "parser_counts": _bucket_map("parser"),
        "source_file_counts": _bucket_map("source_file"),
        "host_counts": _bucket_map("host"),
        "user_counts": _bucket_map("user"),
    }


def _count_evidence_indexed_docs(item: Evidence) -> int:
    index = get_events_index(item.case_id)
    query = {"term": {"evidence_id": item.id}}
    return int((count_documents(index, query).get("count") or 0))


def _is_mft_candidate(entry: dict[str, Any]) -> bool:
    artifact_type = str(entry.get("artifact_type") or "").lower()
    parser = str(entry.get("parser") or entry.get("planned_parser") or "").lower()
    path_values = [
        entry.get("name"),
        entry.get("display_name"),
        entry.get("source_path"),
        entry.get("relative_path"),
        entry.get("path"),
    ]
    lowered_path = " ".join(str(value or "").lower() for value in path_values)
    if artifact_type in {"mft", "usn"} or parser in {"mftecmd", "mftecmd_csv", "mft_csv", "mft_json", "mft_jsonl", "mft_raw"}:
        return True
    return any(token in lowered_path for token in ("$mft", "$usnjrnl", "$logfile", "mftecmd", "_mft.csv", "ntfs_raw"))


def _mft_backend_available() -> bool:
    try:
        from app.ingest.raw_parsers.mftecmd_backend import detect_mftecmd_backend

        return bool(detect_mftecmd_backend().get("available"))
    except Exception:
        return False


def _mft_candidate_size(mft_candidates: list[dict[str, Any]], *tokens: str) -> int:
    lowered_tokens = [token.lower() for token in tokens if token]
    best_size = 0
    for entry in mft_candidates:
        path_blob = " ".join(
            str(entry.get(key) or "")
            for key in ("name", "display_name", "source_path", "relative_path", "path")
        ).lower()
        if all(token in path_blob for token in lowered_tokens):
            try:
                best_size = max(best_size, int(entry.get("size") or 0))
            except (TypeError, ValueError):
                continue
    return best_size


def _mft_candidate_present(mft_candidates: list[dict[str, Any]], *tokens: str) -> bool:
    lowered_tokens = [token.lower() for token in tokens if token]
    for entry in mft_candidates:
        path_blob = " ".join(
            str(entry.get(key) or "")
            for key in ("name", "display_name", "source_path", "relative_path", "path")
        ).lower()
        if all(token in path_blob for token in lowered_tokens):
            return True
    return False


def _safe_count_mft_docs(item: Evidence) -> int:
    index = get_events_index(item.case_id)
    query = {
        "bool": {
            "filter": [{"term": {"evidence_id": item.id}}],
            "should": [
                {"terms": {"artifact.type": ["mft", "usn", "ntfs_raw"]}},
                {"terms": {"artifact.parser": ["mftecmd", "mftecmd_csv", "mft_csv", "mft_json", "mft_jsonl", "mft_raw", "ntfs_raw"]}},
                {"wildcard": {"source_file": {"value": "*MFT*", "case_insensitive": True}}},
            ],
            "minimum_should_match": 1,
        }
    }
    try:
        return int((count_documents(index, query).get("count") or 0))
    except Exception:
        return 0


def build_mft_diagnostic(item: Evidence, db: Session) -> dict[str, Any]:
    metadata = dict(item.metadata_json or {})
    mft_summary = dict(metadata.get("mft_summary") or {})
    manifest = _load_evidence_manifest(item)
    manifest_artifacts = [dict(entry) for entry in (manifest.get("artifacts") or []) if isinstance(entry, dict)]
    manifest_files = [dict(entry) for entry in (manifest.get("files") or []) if isinstance(entry, dict)]
    ingest_plan = dict(metadata.get("ingest_plan") or {})
    plan_disabled = [dict(entry) for entry in (ingest_plan.get("disabled_candidates") or []) if isinstance(entry, dict)]
    plan_selected = dict(ingest_plan.get("selected_by_parser") or {})
    discovery = dict(metadata.get("velociraptor_discovery") or {})
    discovery_candidates = [dict(entry) for entry in (discovery.get("candidates") or []) if isinstance(entry, dict)]
    artifact_rows = [
        {
            "name": artifact.name,
            "source_path": artifact.source_path,
            "artifact_type": artifact.artifact_type,
            "parser": artifact.parser,
            "status": artifact.status,
            "record_count": artifact.record_count,
        }
        for artifact in db.query(Artifact).filter(Artifact.evidence_id == item.id).all()
    ]

    candidates = manifest_artifacts + manifest_files + plan_disabled + discovery_candidates + artifact_rows
    mft_candidates = [entry for entry in candidates if _is_mft_candidate(entry)]
    mft_candidates.sort(
        key=lambda entry: (
            0 if "$mft" in " ".join(str(entry.get(key) or "").lower() for key in ("name", "display_name", "source_path", "relative_path", "path")) else 1,
            str(entry.get("source_path") or entry.get("relative_path") or entry.get("name") or entry.get("display_name") or ""),
        )
    )
    selected_candidates = [
        entry
        for entry in mft_candidates
        if str(entry.get("status") or "").lower() in {"completed", "parsed", "indexed", "available", "selected"}
        or bool(entry.get("enabled"))
        or str(entry.get("parser") or "").lower() in {"mftecmd", "mftecmd_csv", "mft_csv", "mft_json", "mft_jsonl"}
    ]
    disabled_candidates = [
        entry
        for entry in mft_candidates
        if str(entry.get("status") or "").lower() in {"unsupported", "detected_not_parsed", "not_selected", "skipped", "deferred"}
        or str(entry.get("reason") or "").strip()
        or entry.get("enabled") is False
    ]
    indexed_docs = _safe_count_mft_docs(item)
    backend_available = _mft_backend_available()
    present = bool(mft_candidates)
    selected = indexed_docs > 0 or bool(selected_candidates) or any(str(key).lower() in {"mft", "mftecmd", "ntfs_raw"} for key in plan_selected)
    raw_mft_found = _mft_candidate_present(mft_candidates, "$mft")
    raw_mft_size = _mft_candidate_size(mft_candidates, "$mft")
    usn_found = _mft_candidate_present(mft_candidates, "usnjrnl", "$j") or _mft_candidate_present(mft_candidates, "usn")
    usn_size = _mft_candidate_size(mft_candidates, "usnjrnl", "$j") or _mft_candidate_size(mft_candidates, "usn")
    mftecmd_output_found = any("mftecmd" in " ".join(str(entry.get(key) or "") for key in ("name", "display_name", "source_path", "relative_path", "path", "parser")).lower() for entry in mft_candidates)

    skipped_reason = ""
    if indexed_docs > 0:
        skipped_reason = ""
    elif not present:
        skipped_reason = "not_present"
    elif backend_available:
        skipped_reason = "available_on_demand"
    elif disabled_candidates:
        first = disabled_candidates[0]
        status = str(first.get("status") or "detected_not_indexed").strip()
        reason = str(first.get("reason") or "").strip()
        parser = str(first.get("parser") or "").strip()
        skipped_reason = reason or status or (f"detected as {parser}" if parser else "detected_not_indexed")
    elif not backend_available:
        skipped_reason = "backend_missing"
    else:
        skipped_reason = "detected_not_indexed"

    if indexed_docs > 0:
        recommended_action = "Open MFT / Filesystem view."
    elif present and backend_available:
        recommended_action = "Raw $MFT is present and MFTECmd is available. Use a scoped MFT summary or full MFT indexing action; it was not indexed in the main workflow."
    elif present:
        recommended_action = "Raw NTFS artifacts are present, but MFT indexing requires an available MFTECmd backend."
    else:
        recommended_action = "No action needed unless another evidence source contains MFT output."

    full_metadata = dict(metadata.get("mft_full") or {})
    full_is_current = str(metadata.get("mft_index_mode") or "").lower() == "full"
    current_records_total = metadata.get("mft_records_total") if full_is_current else mft_summary.get("records_total")
    if not full_is_current:
        summary_totals = [
            int(mft_summary.get("records_total") or 0),
            int(metadata.get("mft_records_total") or 0),
        ]
        for previous_run in metadata.get("mft_summary_runs") or []:
            if isinstance(previous_run, dict):
                try:
                    summary_totals.append(int(previous_run.get("records_total") or 0))
                except (TypeError, ValueError):
                    pass
        current_records_total = max(summary_totals or [0])
    current_records_indexed = metadata.get("mft_records_indexed") if full_is_current else mft_summary.get("records_indexed")
    current_records_skipped = metadata.get("mft_records_skipped") if full_is_current else mft_summary.get("records_skipped")
    current_elapsed_seconds = metadata.get("mft_elapsed_seconds") if full_is_current else mft_summary.get("elapsed_seconds")
    current_phase_timings = (full_metadata.get("phase_timings") or metadata.get("mft_phase_timings")) if full_is_current else mft_summary.get("phase_timings")
    current_selection_strategy = None if full_is_current else mft_summary.get("selection_strategy")
    current_source_hits = {} if full_is_current else dict(mft_summary.get("source_hits") or {})
    current_records_selected = current_records_indexed if full_is_current else (mft_summary.get("records_selected") or mft_summary.get("records_indexed") or indexed_docs)
    mft_summary_status = dict(metadata.get("mft_summary") or {}).get("status") or None
    mft_full_status = metadata.get("mft_full_status") or (dict(metadata.get("mft_full") or {}).get("status") or "not_indexed")
    if indexed_docs > 0:
        mft_status_value = "indexed"
    elif str(mft_summary_status or "").lower() in {"queued", "running"} or str(mft_full_status or "").lower() in {"queued", "running"}:
        mft_status_value = "indexing"
    elif str(mft_summary_status or "").lower() == "failed" or str(mft_full_status or "").lower() == "failed":
        mft_status_value = "failed"
    elif not present:
        mft_status_value = "not_present"
    elif not backend_available:
        mft_status_value = "tooling_missing"
    else:
        mft_status_value = "available_on_demand"
    mft_actions = []
    if mft_status_value in {"available_on_demand", "indexed", "failed"} and backend_available:
        mft_actions = ["index_mft_summary", "index_full_mft"]

    return {
        "evidence_id": item.id,
        "case_id": item.case_id,
        "mft_status": {
            "available": bool(present and backend_available),
            "status": mft_status_value,
            "raw_mft_found": raw_mft_found,
            "raw_mft_size_bytes": raw_mft_size,
            "usn_found": usn_found,
            "usn_size_bytes": usn_size,
            "mftecmd_output_found": mftecmd_output_found,
            "indexed_docs": indexed_docs,
            "tool_available": backend_available,
            "recommended_mode": "summary" if present and backend_available and indexed_docs <= 0 else "full" if indexed_docs > 0 else "none",
            "actions": mft_actions,
        },
        "mft_present_in_evidence": present,
        "mft_detected_by_inventory": bool(mft_candidates),
        "mft_selected_for_indexing": selected,
        "mft_indexed_docs": indexed_docs,
        "mft_skipped_reason": skipped_reason,
        "mft_backend_available": backend_available,
        "mft_parser_backend": metadata.get("mft_parser_backend") or (mft_summary.get("backend") if indexed_docs > 0 else None),
        "mft_parser_backend_version": metadata.get("mft_parser_backend_version") or mft_summary.get("backend_version"),
        "mft_index_mode": metadata.get("mft_index_mode") or mft_summary.get("mode"),
        "mft_coverage_status": metadata.get("mft_coverage_status") or mft_summary.get("coverage_status"),
        "mft_records_total": int(current_records_total or metadata.get("mft_records_total") or 0),
        "mft_records_indexed": int(current_records_indexed or metadata.get("mft_records_indexed") or indexed_docs or 0),
        "mft_records_skipped": int(current_records_skipped or metadata.get("mft_records_skipped") or 0),
        "mft_elapsed_seconds": float(current_elapsed_seconds or metadata.get("mft_elapsed_seconds") or 0),
        "mft_phase_timings": dict(current_phase_timings or {}),
        "mft_selection_strategy": current_selection_strategy,
        "mft_source_hits": current_source_hits,
        "mft_records_selected": int(current_records_selected or indexed_docs or 0),
        "mft_summary_status": mft_summary_status,
        "mft_summary_records_indexed": int((dict(metadata.get("mft_summary") or {}).get("records_indexed") or 0)),
        "mft_full_status": mft_full_status,
        "mft_full_records_total": int(metadata.get("mft_full_records_total") or (dict(metadata.get("mft_full") or {}).get("records_total") or 0)),
        "mft_full_records_indexed": int(metadata.get("mft_full_records_indexed") or (dict(metadata.get("mft_full") or {}).get("records_indexed") or 0)),
        "mft_full_started_at": metadata.get("mft_full_started_at") or (dict(metadata.get("mft_full") or {}).get("started_at")),
        "mft_full_finished_at": metadata.get("mft_full_finished_at") or (dict(metadata.get("mft_full") or {}).get("finished_at")),
        "mft_full_elapsed_seconds": float(metadata.get("mft_full_elapsed_seconds") or (dict(metadata.get("mft_full") or {}).get("elapsed_seconds") or 0)),
        "mft_full_coverage_status": metadata.get("mft_full_coverage_status") or (dict(metadata.get("mft_full") or {}).get("coverage_status")),
        "mft_full_backend": metadata.get("mft_full_backend") or (dict(metadata.get("mft_full") or {}).get("backend")),
        "mft_full_limits": dict(metadata.get("mft_full_limits") or (dict(metadata.get("mft_full") or {}).get("limits") or {})),
        "recommended_action": recommended_action,
        "detected_candidates": [
            {
                "name": entry.get("name") or entry.get("display_name") or "$MFT",
                "source_path": entry.get("source_path") or entry.get("relative_path") or entry.get("path") or "",
                "artifact_type": entry.get("artifact_type") or "",
                "parser": entry.get("parser") or entry.get("planned_parser") or "",
                "status": entry.get("status") or "",
                "reason": entry.get("reason") or "",
                "size": entry.get("size"),
            }
            for entry in mft_candidates[:10]
        ],
    }


REGISTRY_HIVE_NAMES = {"software", "system", "sam", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve", "components"}


def _registry_candidate_path(entry: dict[str, Any]) -> str:
    return str(entry.get("source_path") or entry.get("relative_path") or entry.get("path") or entry.get("original_path") or entry.get("display_name") or entry.get("name") or "")


def _registry_candidate_basename(entry: dict[str, Any]) -> str:
    raw = _registry_candidate_path(entry)
    if not raw:
        return ""
    return raw.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].lower()


def _is_registry_hive_candidate(entry: dict[str, Any]) -> bool:
    return _registry_candidate_basename(entry) in REGISTRY_HIVE_NAMES


def _registry_hive_name(entry: dict[str, Any]) -> str:
    basename = _registry_candidate_basename(entry)
    if basename in REGISTRY_HIVE_NAMES:
        return basename.upper() if "." not in basename else basename
    return str(entry.get("artifact_type") or "registry_hive")


def _registry_backend_available() -> bool:
    try:
        from app.ingest.raw_parsers.registry_persistence_summary import detect_registry_persistence_backend

        return bool(detect_registry_persistence_backend().get("available"))
    except Exception:
        return False


def _safe_count_registry_docs(item: Evidence, artifact_type: str | None = None, event_codes: list[str] | None = None, provider_contains: str | None = None) -> int:
    filters: list[dict[str, Any]] = [{"term": {"evidence_id": item.id}}]
    if artifact_type:
        filters.append({"term": {"artifact.type": artifact_type}})
    if event_codes:
        numeric_codes = [int(code) for code in event_codes if str(code).isdigit()]
        filters.append(
            {
                "bool": {
                    "should": [
                        {"terms": {"event.code": event_codes}},
                        {"terms": {"windows.event_id": numeric_codes}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    if provider_contains:
        filters.append(
            {
                "bool": {
                    "should": [
                        {"wildcard": {"event.provider": {"value": f"*{provider_contains}*", "case_insensitive": True}}},
                        {"wildcard": {"windows.provider": {"value": f"*{provider_contains}*", "case_insensitive": True}}},
                        {"wildcard": {"event.channel": {"value": f"*{provider_contains}*", "case_insensitive": True}}},
                        {"wildcard": {"windows.channel": {"value": f"*{provider_contains}*", "case_insensitive": True}}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    try:
        return int((count_documents(get_events_index(item.case_id), {"bool": {"filter": filters}}).get("count") or 0))
    except Exception:
        return 0


def _safe_count_registry_command_docs(item: Evidence) -> int:
    filters: list[dict[str, Any]] = [{"term": {"evidence_id": item.id}}]
    query = {
        "bool": {
            "filter": filters,
            "must": [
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
                }
            ],
        }
    }
    try:
        return int((count_documents(get_events_index(item.case_id), query).get("count") or 0))
    except Exception:
        return 0


def _registry_user_hint(path: str) -> str | None:
    match = re.search(r"(?:^|/|\\)Users(?:/|\\)([^/\\]+)(?:/|\\)", str(path or ""), re.IGNORECASE)
    if not match:
        return None
    user = match.group(1).strip()
    if user.lower() in {"default", "public", "all users", "systemprofile", "localservice", "networkservice"}:
        return None
    return user


def build_registry_diagnostic(item: Evidence, db: Session) -> dict[str, Any]:
    metadata = dict(item.metadata_json or {})
    manifest = _load_evidence_manifest(item)
    discovery = dict(metadata.get("velociraptor_discovery") or {})
    ingest_plan = dict(metadata.get("ingest_plan") or {})
    candidates: list[dict[str, Any]] = []
    for container in (
        manifest.get("artifacts") or [],
        manifest.get("files") or [],
        discovery.get("candidates") or [],
        metadata.get("folder_entries") or [],
        ingest_plan.get("disabled_candidates") or [],
    ):
        for entry in container if isinstance(container, list) else []:
            if isinstance(entry, dict) and _is_registry_hive_candidate(entry):
                candidates.append(dict(entry))
    hive_candidates = list({str(entry.get("source_path") or entry.get("relative_path") or entry.get("path") or entry.get("original_path") or entry.get("display_name") or entry): entry for entry in candidates}.values())
    hive_names = sorted({_registry_hive_name(entry) for entry in hive_candidates})
    backend_available = _registry_backend_available()
    registry_docs = _safe_count_registry_docs(item, "registry")
    registry_persistence_docs = _safe_count_registry_docs(item, "registry_persistence")
    registry_event_docs = _safe_count_registry_docs(item, "registry_event")
    sysmon_event_12_count = _safe_count_registry_docs(item, event_codes=["12"], provider_contains="sysmon")
    sysmon_event_13_count = _safe_count_registry_docs(item, event_codes=["13"], provider_contains="sysmon")
    sysmon_event_14_count = _safe_count_registry_docs(item, event_codes=["14"], provider_contains="sysmon")
    sysmon_registry_events = sysmon_event_12_count + sysmon_event_13_count + sysmon_event_14_count
    security_registry_events = _safe_count_registry_docs(item, event_codes=["4657"])
    registry_command_evidence_count = _safe_count_registry_command_docs(item)
    service_docs = _safe_count_registry_docs(item, "service")
    user_activity_counts = metadata.get("registry_user_activity_counts") if isinstance(metadata.get("registry_user_activity_counts"), dict) else {}
    user_activity_docs = int(metadata.get("registry_user_activity_records_indexed") or (sum(int(value or 0) for value in user_activity_counts.values()) if user_activity_counts else 0))
    user_activity_status = str(metadata.get("registry_user_activity_status") or "not_indexed")
    persistence_summary_status = str(metadata.get("registry_persistence_summary_status") or "not_indexed")
    if registry_persistence_docs > 0:
        persistence_summary_status = "indexed"
    elif persistence_summary_status in {"queued", "running"}:
        persistence_summary_status = "indexing"
    elif hive_candidates and not backend_available:
        persistence_summary_status = "tooling_missing"
    elif hive_candidates:
        persistence_summary_status = "not_indexed"
    else:
        persistence_summary_status = "not_available"
    status = "indexed" if registry_persistence_docs > 0 or registry_docs > 0 else "indexing" if persistence_summary_status in {"queued", "running", "indexing"} or user_activity_status in {"queued", "running"} else "tooling_missing" if hive_candidates and not backend_available else "available_on_demand" if hive_candidates else "not_present"
    modification_status = "indexed" if registry_event_docs > 0 else "available_from_event_logs" if sysmon_registry_events or security_registry_events else "not_present"
    detected_hives = [
        {
            "name": _registry_hive_name(entry),
            "hive": _registry_hive_name(entry),
            "source_path": entry.get("source_path") or entry.get("relative_path") or entry.get("path") or entry.get("original_path") or "",
            "path": entry.get("source_path") or entry.get("relative_path") or entry.get("path") or entry.get("original_path") or "",
            "artifact_type": entry.get("artifact_type") or "",
            "parser": entry.get("parser") or "",
            "status": entry.get("status") or "",
            "reason": entry.get("reason") or "",
            "size": entry.get("size"),
            "size_bytes": entry.get("size"),
            "available": True,
            "user_hint": _registry_user_hint(entry.get("source_path") or entry.get("relative_path") or entry.get("path") or entry.get("original_path") or ""),
        }
        for entry in hive_candidates[:20]
    ]
    actions = []
    if hive_candidates and backend_available:
        actions.append("index_registry_persistence_summary")
        actions.append("index_registry_user_activity")
    return {
        "evidence_id": item.id,
        "case_id": item.case_id,
        "available": bool(hive_candidates and backend_available),
        "status": status,
        "hives_present": bool(hive_candidates),
        "hive_count": len(hive_candidates),
        "hive_names": hive_names,
        "hives_indexed": registry_docs > 0,
        "registry_docs": registry_docs,
        "registry_persistence_docs": registry_persistence_docs,
        "persistence_summary_status": persistence_summary_status,
        "registry_events_present": bool(sysmon_registry_events or security_registry_events),
        "registry_events_indexed": registry_event_docs > 0,
        "registry_event_docs": registry_event_docs,
        "sysmon_registry_events": sysmon_registry_events,
        "sysmon_event_12_count": sysmon_event_12_count,
        "sysmon_event_13_count": sysmon_event_13_count,
        "sysmon_event_14_count": sysmon_event_14_count,
        "security_4657_events": security_registry_events,
        "registry_command_evidence_count": registry_command_evidence_count,
        "registry_modification_coverage": {
            "sysmon_registry_events_present": bool(sysmon_registry_events),
            "sysmon_event_12_count": sysmon_event_12_count,
            "sysmon_event_13_count": sysmon_event_13_count,
            "sysmon_event_14_count": sysmon_event_14_count,
            "security_4657_present": bool(security_registry_events),
            "security_4657_count": security_registry_events,
            "registry_command_evidence_count": registry_command_evidence_count,
            "registry_event_docs_indexed": registry_event_docs,
            "status": modification_status,
        },
        "derived_persistence_indexed": service_docs > 0 or user_activity_docs > 0 or registry_persistence_docs > 0,
        "service_registry_docs": service_docs,
        "user_activity_docs": user_activity_docs,
        "user_activity_status": user_activity_status,
        "tool_available": backend_available,
        "recommended_mode": "persistence_summary" if hive_candidates and backend_available and not registry_persistence_docs else "none",
        "actions": actions,
        "registry_status": {
            "hives_present": bool(hive_candidates),
            "hives": detected_hives,
            "persistence_summary_status": persistence_summary_status,
            "persistence_summary_docs": registry_persistence_docs,
            "full_hive_status": "indexed" if registry_docs > 0 else "available_on_demand" if hive_candidates else "not_available",
        },
        "coverage_gaps": [
            gap
            for gap, present in {
                "registry_persistence_summary_not_indexed": bool(hive_candidates and registry_persistence_docs == 0 and persistence_summary_status not in {"queued", "running", "indexing"}),
                "full_registry_hive_artifact_view_not_indexed": bool(hive_candidates and registry_docs == 0),
                "registry_modification_events_not_present": not bool(sysmon_registry_events or security_registry_events),
                "registry_events_not_materialized_as_registry_event": bool((sysmon_registry_events or security_registry_events) and registry_event_docs == 0),
            }.items()
            if present
        ],
        "detected_hives": detected_hives,
    }


def _recompute_evidence_status(item: Evidence, db: Session) -> dict[str, Any]:
    previous_status = item.ingest_status.value if hasattr(item.ingest_status, "value") else str(item.ingest_status or "")
    indexed_docs = _count_evidence_indexed_docs(item)
    metadata = dict(item.metadata_json or {})
    warnings = list(metadata.get("warnings") or [])
    error_log = dict(metadata.get("error_log") or item.error_log or {})
    has_searchable_data = indexed_docs > 0
    fatal_type = str(error_log.get("fatal_type") or "").strip()
    problematic_report = _problematic_artifacts_report_for_evidence(item, db)
    problematic_summary = dict(problematic_report.get("summary") or {})
    has_real_parser_failures = problematic_artifacts_require_error_status(problematic_report)
    skipped_empty_count = int(problematic_summary.get("skipped_empty") or 0)
    warning_count = int(problematic_summary.get("indexed_with_warning") or 0) + len(warnings)
    has_noncritical_errors = bool(warning_count or skipped_empty_count or (error_log and not has_real_parser_failures))
    latest_run_id = str(metadata.get("latest_ingest_run_id") or "").strip() or None

    if has_searchable_data:
        has_fatal_infrastructure_error = bool(fatal_type)
        new_status = IngestStatus.completed_with_errors if has_real_parser_failures or has_fatal_infrastructure_error else IngestStatus.completed
        reason = (
            "reconciled_failed_status_with_searchable_documents"
            if previous_status == IngestStatus.failed.value
            else "recomputed_searchable_evidence_status"
        )
        item.ingest_status = new_status
        metadata["investigation_ready"] = True
        metadata["searchable_documents_count"] = indexed_docs
        metadata["status_reason"] = reason
        metadata["display_status"] = new_status.value if has_real_parser_failures or has_fatal_infrastructure_error else "completed_with_warnings" if has_noncritical_errors else new_status.value
        metadata["warning_count"] = warning_count + skipped_empty_count
        metadata["error_count"] = int(problematic_summary.get("data_loss_expected_count") or 0) if has_real_parser_failures else 1 if has_fatal_infrastructure_error else 0
        metadata["problematic_artifacts_summary"] = problematic_summary
        metadata["last_successful_ingest_run_id"] = latest_run_id or str(metadata.get("run_id") or "")
        if not has_real_parser_failures and not has_fatal_infrastructure_error:
            historical_parser_errors = list(metadata.get("parser_errors") or [])
            historical_bulk_errors = list(metadata.get("bulk_index_errors") or [])
            if historical_parser_errors:
                metadata.setdefault("historical_parser_errors", historical_parser_errors)
            if historical_bulk_errors:
                metadata.setdefault("historical_bulk_index_errors", historical_bulk_errors)
            metadata["parser_errors"] = []
            metadata["bulk_index_errors"] = []
            if isinstance(metadata.get("error_log"), dict):
                next_error_log = dict(metadata.get("error_log") or {})
                if next_error_log.get("errors"):
                    next_error_log["historical_errors"] = list(next_error_log.get("historical_errors") or next_error_log.get("errors") or [])
                next_error_log["errors"] = []
                metadata["error_log"] = next_error_log
            cleaned_runs = []
            for run in metadata.get("ingest_runs") or []:
                if not isinstance(run, dict):
                    cleaned_runs.append(run)
                    continue
                next_run = dict(run)
                if str(next_run.get("run_id") or "") == (latest_run_id or str(metadata.get("run_id") or "")):
                    next_run["status"] = "completed"
                    next_run["phase"] = metadata["display_status"]
                    next_run["progress"] = 100
                    next_run["last_error"] = None
                    next_run["artifacts_failed"] = 0
                    next_run["failed_artifacts_count"] = 0
                    next_run["recovered_count"] = int(problematic_summary.get("recovered_count") or metadata.get("retry_recovered_count") or 0)
                    next_run["still_failed_count"] = 0
                    next_run["final_message"] = "Recovered parser failures; evidence is ready with warnings." if problematic_summary.get("recovered_count") else next_run.get("final_message")
                cleaned_runs.append(next_run)
            if cleaned_runs:
                metadata["ingest_runs"] = cleaned_runs
            metadata["progress_pct"] = 100
            metadata["current_phase"] = metadata["display_status"]
            metadata["artifacts_failed"] = 0
            if metadata.get("artifacts_total"):
                metadata["artifacts_done"] = metadata.get("artifacts_total")
                metadata["artifacts_processed"] = metadata.get("artifacts_total")
            metadata["retry_recovered_count"] = int(problematic_summary.get("recovered_count") or metadata.get("retry_recovered_count") or 0)
            metadata["retry_still_failed_count"] = 0
        metadata.setdefault("status_repairs", []).append(
            {
                "repaired_at": datetime.now(UTC).isoformat(),
                "previous_status": previous_status,
                "new_status": item.ingest_status.value,
                "reason": reason,
                "indexed_documents": indexed_docs,
                "fatal_type": fatal_type or None,
                "run_id": latest_run_id,
                "real_parser_failures": has_real_parser_failures,
                "skipped_empty": skipped_empty_count,
            }
        )
        item.metadata_json = metadata
        flag_modified(item, "metadata_json")
        if not item.processed_at:
            item.processed_at = datetime.now(UTC)
    else:
        metadata["investigation_ready"] = False
        metadata["searchable_documents_count"] = 0
        metadata["status_reason"] = "no_searchable_documents_indexed"
        metadata["display_status"] = item.ingest_status.value if hasattr(item.ingest_status, "value") else str(item.ingest_status or "")
        metadata["warning_count"] = len(warnings)
        metadata["error_count"] = 1 if error_log else 0
        item.metadata_json = metadata
        flag_modified(item, "metadata_json")

    db.add(item)
    log_activity(
        db,
        activity_type="evidence_status_recomputed",
        title="Evidence status recomputed",
        message=f"Evidence {item.original_filename} status recomputed from {previous_status} to {item.ingest_status.value if hasattr(item.ingest_status, 'value') else item.ingest_status}.",
        severity="warning" if item.ingest_status == IngestStatus.completed_with_errors else "info",
        case_id=item.case_id,
        evidence_id=item.id,
        metadata={
            "previous_status": previous_status,
            "new_status": item.ingest_status.value if hasattr(item.ingest_status, "value") else str(item.ingest_status),
            "indexed_documents": indexed_docs,
            "investigation_ready": bool(metadata.get("investigation_ready")),
            "status_reason": metadata.get("status_reason"),
            "fatal_type": fatal_type or None,
            "run_id": latest_run_id,
        },
        commit=False,
    )
    db.commit()
    db.refresh(item)
    return {
        "evidence_id": item.id,
        "previous_status": previous_status,
        "new_status": item.ingest_status.value if hasattr(item.ingest_status, "value") else str(item.ingest_status),
        "indexed_documents": indexed_docs,
        "has_searchable_data": has_searchable_data,
        "investigation_ready": bool(metadata.get("investigation_ready")),
        "has_noncritical_errors": has_noncritical_errors,
        "status_reason": metadata.get("status_reason"),
        "last_successful_ingest_run_id": metadata.get("last_successful_ingest_run_id"),
    }


def _source_tool_for_detected_evidence_type(evidence_type: EvidenceType) -> str | None:
    if evidence_type == EvidenceType.evtx:
        return "windows_event_log"
    if evidence_type == EvidenceType.disk_image:
        return "disk_image"
    return None


def _build_single_file_ingest_plan(evidence: Evidence, metadata: dict) -> dict | None:
    path = Path(str(evidence.stored_path or ""))
    if not path.is_file() or evidence.evidence_type != EvidenceType.evtx:
        return None
    selected_candidates = [
        {
            "candidate_id": f"single-evtx-{evidence.id}",
            "source_path": path.name,
            "relative_path": path.name,
            "artifact_type": "windows_event",
            "parser": "evtx_raw",
            "enabled": True,
            "reason": "single_evtx_file_detected",
            "fingerprint": evidence.sha256,
            "size": evidence.size_bytes,
            "mtime": int(path.stat().st_mtime) if path.exists() else None,
            "status": "available",
            "supported": True,
            "warnings": [],
            "display_name": path.name,
            "category": "evtx",
        }
    ]
    previous = dict(metadata.get("ingest_plan") or {})
    return {
        "evidence_id": evidence.id,
        "case_id": evidence.case_id,
        "created_at": previous.get("created_at") or datetime.now(UTC).isoformat(),
        "updated_at": datetime.now(UTC).isoformat(),
        "plan_version": 1,
        "source_kind": "raw_file",
        "discovery_mode": "single_file_detected",
        "selected_candidates": selected_candidates,
        "disabled_candidates": [],
        "parser_options": dict(previous.get("parser_options") or {}),
        "original_discovery_summary": {
            "collection_root": str(path.parent),
            "hostname": None,
            "summary": {"total_candidates": 1, "supported_candidates": 1},
            "warnings": [],
            "total_files_scanned": 1,
        },
        "last_reprocess_summary": dict(previous.get("last_reprocess_summary") or {}),
        "selected_by_artifact_type": {"windows_event": 1},
        "selected_by_parser": {"evtx_raw": 1},
    }


class ValidatePathRequest(BaseModel):
    path: str
    copy_to_storage: bool = False
    evidence_intent: str | None = None
    packaging: str | None = None


class RegisterPathRequest(BaseModel):
    path: str
    name: str | None = None
    copy_to_storage: bool = False
    start_ingest: bool = True
    storage_mode: str | None = None
    artifact_selection: dict | None = None
    evidence_intent: str | None = None
    packaging: str | None = None
    ingest_mode: str | None = None
    provided_host: str | None = None
    provided_platform: str | None = None
    host_id: str | None = None
    evtx_profile: str | None = None


class ReprocessPreviewRequest(BaseModel):
    mode: str = "previous_selection"


class ReprocessEvidenceRequest(BaseModel):
    mode: str = "previous_selection"
    selected_candidate_ids: list[str] = []
    parser_options: dict | None = None
    preserve_analyst_state: bool = True
    explicit_confirm: bool = False
    ingest_mode: str | None = None
    provided_host: str | None = None
    evtx_profile: str | None = None


class BenchmarkEvidenceRequest(BaseModel):
    mode: str = "reprocess_previous_selection"
    profile: str = "current"
    label: str | None = None
    notes: str | None = None
    stop_after_overlap_observed: bool = False
    max_duration_seconds: int = 3600
    skip_detections: bool = True
    skip_rules: bool = True
    autopilot: bool = False
    max_attempts: int = 2
    max_wall_time_seconds: int = 7200
    no_progress_timeout_seconds: int = 600
    heartbeat_timeout_seconds: int = 300


class BenchmarkCompareRequest(BaseModel):
    benchmark_ids: list[str]


class ProblematicArtifactsRetryRequest(BaseModel):
    artifact_ids: list[str] = []
    mode: str = "default"
    timeout_seconds: int | None = None
    preserve_existing_events: bool = True
    replace_existing_events_for_artifact: bool = False


class MftSummaryIndexRequest(BaseModel):
    max_records: int | None = None
    force: bool = False


class MftFullIndexRequest(BaseModel):
    max_records: int | None = None
    force: bool = False


class RecmdUserActivityIndexRequest(BaseModel):
    force: bool = False


class RegistryPersistenceSummaryIndexRequest(BaseModel):
    force: bool = False


class DefenderEvtxIndexRequest(BaseModel):
    force: bool = False


class SrumIndexRequest(BaseModel):
    force: bool = False


class EvidenceIndexingPlanRunRequest(BaseModel):
    profile: str = "recommended"
    force: bool = False


class EvidenceIndexingCancelRequest(BaseModel):
    reason: str | None = None


class CoreEzRebuildRequest(BaseModel):
    force: bool = True


class EvtxHealthCheckRequest(BaseModel):
    record_timeout_seconds: int | None = None
    max_records: int | None = None


class ProblematicArtifactAcceptWarningRequest(BaseModel):
    accepted_reason: str | None = None


class LongTailDeferRequest(BaseModel):
    artifact_ids: list[str] = []
    reason: str | None = None


def _normalize_reprocess_mode(value: str | None, *, has_previous_plan: bool) -> str:
    normalized = str(value or "").strip().lower()
    if not normalized:
        return "previous_selection" if has_previous_plan else "choose_again"
    aliases = {
        "previous_selection": "previous_selection",
        "updated_discovery": "choose_again",
        "choose_again": "choose_again",
        "manual": "manual_selection",
        "manual_selection": "manual_selection",
        "full_rediscovery": "full_rediscovery",
    }
    return aliases.get(normalized, "previous_selection" if has_previous_plan else "choose_again")


def _utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


def _mark_evidence_blocked_before_ingest(
    db: Session,
    evidence: Evidence,
    *,
    exc: OpenSearchIngestBlockedError,
    run_id: str | None = None,
    benchmark_id: str | None = None,
) -> None:
    metadata = mark_opensearch_infrastructure_block(
        evidence.metadata_json or {},
        reason=str(exc),
        run_id=run_id,
        benchmark_id=benchmark_id,
        preflight=getattr(exc, "details", None),
        finished_at=_utcnow_iso(),
    )
    if run_id:
        metadata["reprocess_request"] = None
    if benchmark_id:
        metadata["benchmark_request"] = None
    evidence.ingest_status = IngestStatus.failed
    evidence.error_log = dict(metadata.get("error_log") or {})
    evidence.metadata_json = merge_evidence_metadata(evidence.metadata_json or {}, metadata)
    evidence.processed_at = datetime.now(UTC).replace(tzinfo=None)
    db.commit()
    db.refresh(evidence)


def _preserve_run_history(existing_metadata: dict, new_metadata: dict) -> dict:
    return merge_evidence_metadata(existing_metadata, new_metadata)


def _initial_metadata(extra: dict | None = None) -> dict:
    return {
        "phases": ["uploaded"],
        "current_phase": "uploaded",
        "progress_pct": 0,
        "tree": [],
        "detected_artifacts": 0,
        "processed_artifacts": 0,
        "indexed_events": 0,
        "records_processed": 0,
        "events_indexed": 0,
        "artifacts_processed": 0,
        "artifacts_total": 0,
        "raw_artifacts_detected": 0,
        "raw_artifacts_not_parsed": 0,
        **ingest_mode_metadata(FULL_FORENSIC_MODE),
        **(extra or {}),
    }


def _write_initial_manifest(evidence: Evidence) -> None:
    write_manifest(evidence_manifest_path(evidence.case_id, evidence.id), default_manifest(evidence))


def _finalize_memory_evidence_registration(db: Session, evidence: Evidence) -> Evidence:
    metadata = dict(evidence.metadata_json or {})
    metadata.update(
        {
            "current_phase": "registered_memory_metadata",
            "progress_pct": 100,
            "display_status": "completed",
            "investigation_ready": False,
            "searchable_documents_count": 0,
            "events_indexed": 0,
            "indexed_events": 0,
            "memory_analysis": {
                "status": "registered",
                "profile": "metadata_only",
                "message": "Authorized memory evidence registered. External memory analysis is disabled by default and is not executed in this build.",
            },
            "status_reason": "Memory dump registered metadata-only. It is isolated from disk Search, Timeline, Detections, Findings, Reports, and SIEM.",
        }
    )
    evidence.metadata_json = metadata
    evidence.ingest_status = IngestStatus.completed
    evidence.processed_at = datetime.now(UTC).replace(tzinfo=None)
    db.commit()
    db.refresh(evidence)
    return evidence


def _raw_collection_initial_metadata(extra: dict | None = None) -> dict:
    return {
        "phases": ["uploaded", "indexing_zip", "discovering_candidates", "waiting_selection", "extracting_selected", "parsing", "indexing_events"],
        "current_phase": "indexing_zip",
        "progress_pct": 10,
        "tree": [],
        "detected_artifacts": 0,
        "processed_artifacts": 0,
        "indexed_events": 0,
        "records_processed": 0,
        "events_indexed": 0,
        "artifacts_processed": 0,
        "artifacts_total": 0,
        "raw_artifacts_detected": 0,
        "raw_artifacts_not_parsed": 0,
        "source_type": "raw_collection",
        **ingest_mode_metadata(FULL_FORENSIC_MODE),
        **(extra or {}),
    }


def _normalize_entry_paths(entries: list[str]) -> list[str]:
    return [entry.replace("\\", "/").strip().lower() for entry in entries if entry]


def _looks_like_raw_collection_entries(entries: list[str]) -> bool:
    normalized_entries = _normalize_entry_paths(entries)
    meaningful_entries = [
        entry
        for entry in normalized_entries
        if entry
        and "__macosx/" not in entry
        and not Path(entry).name.startswith("._")
        and not entry.endswith("/.ds_store")
        and not entry.endswith("/thumbs.db")
        and not entry.endswith("/desktop.ini")
    ]
    evtx_entries = [entry for entry in meaningful_entries if entry.endswith(".evtx")]
    if len(evtx_entries) >= 3:
        return True
    for entry in meaningful_entries:
        for pattern in RAW_COLLECTION_ENTRY_PATTERNS:
            if re.search(pattern, entry, flags=re.IGNORECASE):
                return True
    return False


def _has_recognized_raw_artifacts(container) -> bool:
    """Whether discovery recognizes any artifact (parsed by the core ingest or a later step)."""
    try:
        return bool(discover_velociraptor_evidences(container).as_dict()["summary"].get("total_candidates"))
    except Exception:  # noqa: BLE001
        logger.warning("Raw collection discovery failed while routing an upload", exc_info=True)
        return True


def _is_velociraptor_uac_collection(path: Path, entries: list[str] | None) -> bool:
    """A Velociraptor collection that only ran UAC: read as an archive holding a UAC collection,
    since Velociraptor's discovery knows Windows artifacts only (app.ingest.uac.velociraptor)."""
    if not entries or not is_supported_archive_container(path):
        return False
    from app.ingest.uac.velociraptor import uac_archives_in_velociraptor_collection

    try:
        return bool(uac_archives_in_velociraptor_collection(open_evidence_container(path), entries))
    except Exception:  # noqa: BLE001 - routing falls back to discovery
        logger.warning("Could not check a Velociraptor collection for UAC output", exc_info=True)
        return False


def _should_route_to_raw_collection_discovery(path: Path, entries: list[str] | None = None) -> bool:
    evidence_type = detect_evidence_type(path, entries)
    if evidence_type == EvidenceType.velociraptor_zip:
        return not _is_velociraptor_uac_collection(path, entries)
    if entries and _looks_like_raw_collection_entries(entries):
        return True
    return False


def _sample_directory_entries(path: Path, limit: int = 5000) -> list[str]:
    entries: list[str] = []
    for candidate in path.rglob("*"):
        if not candidate.is_file():
            continue
        entries.append(str(candidate.relative_to(path)).replace("\\", "/"))
        if len(entries) >= limit:
            break
    return entries


def _ensure_browser_folder_upload_allowed(files: list[UploadFile]) -> None:
    if not settings.backend_enable_experimental_folder_upload:
        raise HTTPException(
            status_code=403,
            detail="Browser folder upload is disabled. Compress the folder into ZIP/TAR/7z or use Register server-mounted path.",
        )
    file_count = len(files)
    total_bytes = sum(int(upload.size or 0) for upload in files)
    if file_count > settings.backend_experimental_folder_upload_max_files:
        raise HTTPException(
            status_code=413,
            detail=(
                "Browser folder upload limit exceeded: "
                f"{file_count} files > {settings.backend_experimental_folder_upload_max_files}. "
                "Use ZIP/TAR/7z or Register server-mounted path for large folders."
            ),
        )
    if total_bytes > settings.backend_experimental_folder_upload_max_total_bytes:
        raise HTTPException(
            status_code=413,
            detail=(
                "Browser folder upload size limit exceeded: "
                f"{total_bytes} bytes > {settings.backend_experimental_folder_upload_max_total_bytes}. "
                "Use ZIP/TAR/7z or Register server-mounted path for large folders."
            ),
        )


def _normalize_evidence_intent(value: str | None) -> str:
    normalized = str(value or "auto").strip().lower()
    if normalized in {"raw", "parsed", "mounted", "auto"}:
        return normalized
    return "auto"


def _normalize_packaging(value: str | None, *, folder_upload: bool = False) -> str:
    normalized = str(value or "").strip().lower()
    if normalized in {"single_file", "archive", "directory", "mounted_path"}:
        return normalized
    return "directory" if folder_upload else "single_file"


def _normalize_provided_host(value: str | None) -> str | None:
    return normalize_provided_host(value)


def _require_provided_host(value: str | None) -> str:
    return require_provided_host(value)


def _resolve_indexing_hostname(db: Session, item: Evidence, metadata: dict) -> tuple[str, bool]:
    host_id = str(item.host_id or "").strip()
    if host_id:
        host = db.get(CaseHost, host_id)
        if not host:
            raise HTTPException(status_code=400, detail="Assigned host was not found for evidence indexing.")
        if host.case_id != item.case_id:
            raise HTTPException(status_code=400, detail="Assigned host does not belong to this case.")
        canonical_name = _normalize_provided_host(host.canonical_name)
        if not canonical_name:
            raise HTTPException(status_code=400, detail="Assigned host canonical name is required for evidence indexing.")
        return canonical_name, True

    requested_provided_host = _normalize_provided_host(metadata.get("provided_host")) or _normalize_provided_host((item.ingest_source or {}).get("provided_host"))
    if not requested_provided_host:
        raise HTTPException(status_code=400, detail="Host name is required for evidence indexing.")
    return requested_provided_host, False


def _validated_case_host_id(db: Session, case_id: str, host_id: str | None) -> str | None:
    return validate_case_host_id(db, case_id, host_id)


def _resolve_upload_host(
    db: Session,
    *,
    case_id: str,
    evidence_type: EvidenceType | str,
    host_id: str | None,
    provided_host: str | None,
    detected_hostname: str | None = None,
) -> HostResolution:
    return resolve_host(
        db,
        case_id=case_id,
        evidence_type=evidence_type,
        host_id=host_id,
        provided_host=provided_host,
        detected_hostname=detected_hostname,
        allow_create=True,
    )


def _evidence_intent_warnings(*, evidence_intent: str, detected_type: EvidenceType, path: Path) -> list[str]:
    warnings: list[str] = []
    suffix = path.suffix.lower()
    if evidence_intent == "raw" and detected_type in {EvidenceType.csv, EvidenceType.json, EvidenceType.jsonl}:
        warnings.append("This file looks like parsed evidence. Select Parsed evidence or continue as RAW.")
    if evidence_intent == "parsed" and suffix == ".evtx":
        warnings.append("This file looks like RAW Windows Event Log evidence and will be processed with the EVTX parser.")
    return warnings


def _finalize_raw_collection_discovery(db: Session, evidence: Evidence) -> Evidence:
    stored_path = Path(evidence.stored_path)
    container = open_evidence_container(stored_path)
    inventory_entries = container.list_entries()
    discovery = discover_velociraptor_evidences(container).as_dict()
    manifest = default_manifest(evidence)
    manifest["files"] = [
        {
            "path": entry.path,
            "size": entry.size,
            "sha256": None,
            "extension": Path(entry.path).suffix.lower(),
            "ignored": entry.ignored,
            "reason": entry.reason,
        }
        for entry in inventory_entries
    ]
    manifest["stats"]["total_files"] = len(inventory_entries)
    manifest["stats"]["processed_files"] = 0
    manifest["stats"]["ignored_files"] = sum(1 for entry in inventory_entries if entry.ignored)
    manifest["stats"]["detected_artifacts"] = discovery["summary"]["total_candidates"]
    write_manifest(evidence_manifest_path(evidence.case_id, evidence.id), manifest)

    metadata = dict(evidence.metadata_json or {})
    metadata.update(
        {
            "current_phase": "waiting_selection",
            "progress_pct": 20,
            "tree": [],
            "detected_artifacts": discovery["summary"]["total_candidates"],
            "artifacts_total": discovery["summary"]["total_candidates"],
            "velociraptor_discovery": discovery,
            "folder_entries": [{"path": entry.path, "ignored": entry.ignored, "reason": entry.reason} for entry in inventory_entries],
            "total_zip_entries": len(inventory_entries),
            "ignored_entries": sum(1 for entry in inventory_entries if entry.ignored),
            "candidate_files": discovery["summary"]["total_candidates"],
            "collection_kind": "raw_evidence_collection",
        }
    )
    recommended_ids = [str(candidate.get("id") or "") for candidate in discovery.get("candidates") or [] if candidate.get("supported")]
    metadata = persist_plan(
        metadata,
        build_plan(
            evidence,
            metadata,
            discovery_mode="updated_discovery",
            selected_candidate_ids=recommended_ids,
            disabled_candidate_ids=[],
            selected_reason="recommended",
        ),
    )
    evidence.metadata_json = metadata
    evidence.source_tool = "raw_collection"
    evidence.evidence_type = EvidenceType.velociraptor_zip
    db.commit()
    db.refresh(evidence)
    return evidence


def _storage_metadata(*, mode: EvidenceStorageMode, original_path: str | None, storage_path: str, copied: bool, allowed_root: str | None, validation: dict) -> dict:
    return {
        "storage_mode": mode.value,
        "is_external": not copied,
        "copy_to_storage": copied,
        "original_path": original_path,
        "storage_path": storage_path,
        "path_validation": validation.get("path_validation") or {},
        "ingest_source": {
            "mode": mode.value,
            "original_path": original_path,
            "storage_path": storage_path,
            "copied": copied,
            "allowed_root": allowed_root,
            "registered_at": None,
            "registered_by": "ui_or_api",
        },
    }


def _velociraptor_reprocess_metadata(existing_metadata: dict) -> dict:
    discovery = dict(existing_metadata.get("velociraptor_discovery") or {})
    candidates = discovery.get("candidates") or []
    selected_ids = list(existing_metadata.get("velociraptor_selected_candidate_ids") or [])
    if not selected_ids:
        selected_ids = [str(candidate.get("id")) for candidate in candidates if candidate.get("id")]
    selected_categories = list(existing_metadata.get("velociraptor_selected_categories") or [])
    if not selected_categories:
        selected_categories = sorted(
            {
                str(candidate.get("category"))
                for candidate in candidates
                if candidate.get("category") and str(candidate.get("id")) in set(selected_ids)
            }
        )
    metadata = {
        "phases": ["uploaded"],
        "current_phase": "uploaded",
        "progress_pct": 0,
        "tree": [],
        "detected_artifacts": len(candidates),
        "processed_artifacts": 0,
        "indexed_events": 0,
        "records_processed": 0,
        "events_indexed": 0,
        "artifacts_processed": 0,
        "artifacts_total": len(candidates),
        "raw_artifacts_detected": 0,
        "raw_artifacts_not_parsed": 0,
        "source_type": existing_metadata.get("source_type") or "raw_collection",
        "velociraptor_discovery": discovery,
        "folder_entries": existing_metadata.get("folder_entries") or [],
        "total_zip_entries": existing_metadata.get("total_zip_entries"),
        "ignored_entries": existing_metadata.get("ignored_entries"),
        "candidate_files": existing_metadata.get("candidate_files", len(candidates)),
        "velociraptor_selected_candidate_ids": selected_ids,
        "velociraptor_selected_categories": selected_categories,
        "selected_candidates": len(selected_ids),
        "selected_files_total": None,
        "selected_files_extracted": 0,
        "current_item": None,
        "collection_kind": existing_metadata.get("collection_kind") or "raw_evidence_collection",
        "reprocessed": True,
        "artifact_retry_runs": list(existing_metadata.get("artifact_retry_runs") or []),
        "ingest_runs": list(existing_metadata.get("ingest_runs") or []),
        "latest_ingest_run_id": existing_metadata.get("latest_ingest_run_id"),
    }
    return metadata


def _apply_reprocess_selection_metadata(evidence: Evidence, existing_metadata: dict, selected_candidate_ids: list[str], mode: str, parser_options: dict | None = None) -> dict:
    metadata = _velociraptor_reprocess_metadata(existing_metadata)
    discovery = dict(metadata.get("velociraptor_discovery") or {})
    candidates = list(discovery.get("candidates") or [])
    selected_ids = {str(item) for item in selected_candidate_ids if item}
    selected_categories = sorted(
        {
            str(candidate.get("category") or "")
            for candidate in candidates
            if str(candidate.get("id") or "") in selected_ids and candidate.get("category")
        }
    )
    not_selected_by_category: dict[str, int] = {}
    updated_candidates: list[dict] = []
    for candidate in candidates:
        candidate_copy = dict(candidate)
        candidate_id = str(candidate.get("id") or "")
        is_selected = candidate_id in selected_ids
        candidate_copy["selected_for_extraction"] = is_selected
        if not is_selected:
            category = str(candidate.get("category") or "other")
            not_selected_by_category[category] = not_selected_by_category.get(category, 0) + 1
        updated_candidates.append(candidate_copy)
    discovery["candidates"] = updated_candidates
    metadata["velociraptor_discovery"] = discovery
    metadata["velociraptor_selected_candidate_ids"] = sorted(selected_ids)
    metadata["velociraptor_selected_categories"] = selected_categories
    metadata["selected_artifact_types"] = selected_categories
    metadata["not_selected_candidates_count_by_category"] = not_selected_by_category
    metadata["selected_candidates"] = len(selected_ids)
    plan = build_plan(
        evidence,
        metadata,
        discovery_mode=mode,
        selected_candidate_ids=sorted(selected_ids),
        disabled_candidate_ids=[str(candidate.get("id") or "") for candidate in candidates if str(candidate.get("id") or "") not in selected_ids],
        parser_options=parser_options or {},
        selected_reason="selected_by_user" if mode in {"manual_selection", "choose_again"} else "previous_plan" if mode == "previous_selection" else "recommended",
    )
    metadata = persist_plan(metadata, plan)
    adjusted_selected_ids = {str(item.get("candidate_id") or "") for item in plan.get("selected_candidates") or [] if item.get("candidate_id")}
    adjusted_categories = sorted(
        {
            str(candidate.get("category") or "")
            for candidate in candidates
            if str(candidate.get("id") or "") in adjusted_selected_ids and candidate.get("category")
        }
    )
    adjusted_not_selected_by_category: dict[str, int] = {}
    adjusted_candidates: list[dict] = []
    for candidate in candidates:
        candidate_copy = dict(candidate)
        is_selected = str(candidate.get("id") or "") in adjusted_selected_ids
        candidate_copy["selected_for_extraction"] = is_selected
        if not is_selected:
            category = str(candidate.get("category") or "other")
            adjusted_not_selected_by_category[category] = adjusted_not_selected_by_category.get(category, 0) + 1
            if str(candidate.get("id") or "") in {str(item.get("artifact_id") or "") for item in metadata.get("evtx_deferred_files") or []}:
                candidate_copy["parser_status"] = "evtx_profile_deferred"
        adjusted_candidates.append(candidate_copy)
    discovery["candidates"] = adjusted_candidates
    metadata["velociraptor_discovery"] = discovery
    metadata["velociraptor_selected_candidate_ids"] = sorted(adjusted_selected_ids)
    metadata["velociraptor_selected_categories"] = adjusted_categories
    metadata["selected_artifact_types"] = adjusted_categories
    metadata["not_selected_candidates_count_by_category"] = adjusted_not_selected_by_category
    metadata["selected_candidates"] = len(adjusted_selected_ids)
    return metadata


def _rehydrate_raw_collection_metadata(item: Evidence, existing_metadata: dict) -> dict | None:
    stored_path = Path(item.stored_path)
    try:
        container = open_evidence_container(stored_path)
        inventory_entries = container.list_entries()
        entry_paths = [entry.path for entry in inventory_entries if not entry.is_dir]
        if not _should_route_to_raw_collection_discovery(stored_path, entry_paths):
            return None
        discovery = discover_velociraptor_evidences(container).as_dict()
    except Exception:  # noqa: BLE001
        return None
    rehydrated = dict(existing_metadata)
    rehydrated.update(
        {
            "source_type": existing_metadata.get("source_type") or "raw_collection",
            "collection_kind": existing_metadata.get("collection_kind") or "raw_evidence_collection",
            "velociraptor_discovery": discovery,
            "folder_entries": [{"path": entry.path, "ignored": entry.ignored, "reason": entry.reason} for entry in inventory_entries],
            "total_zip_entries": len(inventory_entries),
            "ignored_entries": sum(1 for entry in inventory_entries if entry.ignored),
            "candidate_files": discovery["summary"]["total_candidates"],
        }
    )
    return rehydrated


def _is_raw_collection_with_discovery(item: Evidence, existing_metadata: dict) -> bool:
    discovery = existing_metadata.get("velociraptor_discovery")
    if not discovery:
        return False
    collection_kind = str(existing_metadata.get("collection_kind") or "")
    source_type = str(existing_metadata.get("source_type") or "")
    if collection_kind == "raw_evidence_collection" or source_type == "raw_collection":
        return True
    return item.evidence_type == EvidenceType.velociraptor_zip


def _prepare_reprocess_state(item: Evidence, existing_metadata: dict) -> tuple[dict, bool]:
    if _is_raw_collection_with_discovery(item, existing_metadata):
        return _velociraptor_reprocess_metadata(existing_metadata), True
    return _initial_metadata({"reprocessed": True}), True


def _preview_selected_candidate_ids(preview: dict) -> list[str]:
    return [str(item.get("candidate_id") or "") for item in (preview.get("selected_candidates") or []) if item.get("candidate_id")]


def _recommended_supported_candidate_ids(metadata: dict) -> list[str]:
    requested_plan = metadata.get("requested_ingest_plan") if isinstance(metadata.get("requested_ingest_plan"), dict) else None
    ingest_plan = metadata.get("ingest_plan") if isinstance(metadata.get("ingest_plan"), dict) else None
    for plan in (requested_plan, ingest_plan):
        selected = [
            str(item.get("candidate_id") or item.get("id") or "")
            for item in ((plan or {}).get("selected_candidates") or [])
            if str(item.get("candidate_id") or item.get("id") or "").strip()
        ]
        if selected:
            return selected
    discovery = metadata.get("velociraptor_discovery") if isinstance(metadata.get("velociraptor_discovery"), dict) else {}
    return [
        str(candidate.get("id") or "")
        for candidate in (discovery.get("candidates") or [])
        if candidate.get("supported") and str(candidate.get("id") or "").strip()
    ]


def _persist_generic_ingest_plan(db: Session, evidence: Evidence, *, discovery_mode: str = "manual") -> Evidence:
    metadata = dict(evidence.metadata_json or {})
    plan = _build_single_file_ingest_plan(evidence, metadata)
    if not plan:
        plan = build_plan(evidence, metadata, discovery_mode=discovery_mode, selected_candidate_ids=[], disabled_candidate_ids=[])
    metadata = persist_plan(metadata, plan)
    evidence.metadata_json = metadata
    db.commit()
    db.refresh(evidence)
    return evidence


def _ensure_rebuilt_ingest_plan(db: Session, evidence: Evidence) -> Evidence:
    metadata = dict(evidence.metadata_json or {})
    current_plan = metadata.get("ingest_plan") if isinstance(metadata.get("ingest_plan"), dict) else None
    has_selected_candidates = bool((current_plan or {}).get("selected_candidates"))
    if has_selected_candidates:
        return evidence
    rebuilt = rebuild_ingest_plan_from_last_run(db, evidence, metadata, persist=True)
    if rebuilt:
        return db.get(Evidence, evidence.id) or evidence
    return evidence


def _capture_reingest_baseline(item: Evidence, existing_metadata: dict, previous_manifest: dict) -> dict:
    captured_at = getattr(item, "processed_at", None) or getattr(item, "created_at", None)
    previous_stats = dict(previous_manifest.get("stats") or {})
    baseline_events = int(
        previous_stats.get("indexed_events")
        or existing_metadata.get("events_indexed")
        or existing_metadata.get("indexed_events")
        or 0
    )
    by_parser: dict[str, int] = {}
    by_artifact_type: dict[str, int] = {}
    for artifact in previous_manifest.get("artifacts") or []:
        parser_name = str(artifact.get("parser") or artifact.get("planned_parser") or artifact.get("artifact_type") or "unknown")
        artifact_type = str(artifact.get("artifact_type") or "unknown")
        ingest_audit = dict(artifact.get("ingest_audit") or {})
        indexed = int(ingest_audit.get("events_indexed") or artifact.get("record_count") or 0)
        by_parser[parser_name] = by_parser.get(parser_name, 0) + indexed
        by_artifact_type[artifact_type] = by_artifact_type.get(artifact_type, 0) + indexed
    return {
        "captured_at": captured_at.isoformat() if captured_at else None,
        "evidence_id": item.id,
        "case_id": item.case_id,
        "expected_events_baseline": baseline_events,
        "events_indexed": baseline_events,
        "artifacts_detected": int(previous_stats.get("detected_artifacts") or 0),
        "artifacts_parsed": int(previous_stats.get("results_artifacts_parsed") or 0) + int(previous_stats.get("raw_artifacts_parsed") or 0),
        "artifacts_failed": int(previous_stats.get("failed_artifacts") or 0),
        "selected_candidates": int(existing_metadata.get("selected_candidates") or 0),
        "selected_files_total": int(existing_metadata.get("selected_files_total") or 0),
        "selected_files_extracted": int(existing_metadata.get("selected_files_extracted") or 0),
        "candidate_files": int(existing_metadata.get("candidate_files") or 0),
        "source_type": existing_metadata.get("source_type"),
        "collection_kind": existing_metadata.get("collection_kind"),
        "detected_host": item.detected_host,
        "by_parser": dict(sorted(by_parser.items())),
        "by_artifact_type": dict(sorted(by_artifact_type.items())),
    }


# ---------------------------------------------------------------------------
# Memory image probe (content-based detection)
# ---------------------------------------------------------------------------

PROBE_VERSION = "memory_probe_v1"


@router.post(
    "/api/cases/{case_id}/evidences/probe-memory-image",
    response_model=None,
)
def probe_memory_image(
    case_id: str,
    evidence_id: str = Query(...),
    db: Session = Depends(get_db),
) -> dict:
    """Run the read-only content probe on an existing memory-image
    evidence and persist the verdict on the row.

    The probe is idempotent: re-running it overwrites the previous
    verdict with the new one.  The file is not re-read in full; only
    the first 1 MiB and last 64 KiB are sampled.
    """
    if not getattr(settings, "memory_enabled", True):
        raise HTTPException(status_code=404, detail="Memory Analysis capability is not available on this server.")
    from app.services.memory.probe import probe_memory_image as _probe
    from app.core.database import utc_now_naive

    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    evidence = db.get(Evidence, evidence_id)
    if evidence is None or evidence.case_id != case_id:
        raise HTTPException(status_code=404, detail="Evidence not found for this case.")
    if not evidence.stored_path:
        raise HTTPException(status_code=400, detail="Evidence has no stored path; nothing to probe.")

    abs_path = Path(evidence.stored_path)
    if not abs_path.is_absolute():
        # Resolve relative to the data dir.
        from app.core.storage import data_dir
        abs_path = data_dir() / abs_path
    if not abs_path.exists():
        raise HTTPException(status_code=400, detail="Stored file is missing on disk.")

    result = _probe(abs_path)
    evidence.detected_format = result.detected_format
    evidence.detection_status = result.status
    evidence.detection_confidence = result.confidence
    evidence.detection_reason = result.reason
    evidence.probe_version = PROBE_VERSION
    evidence.probed_at = utc_now_naive()
    db.commit()
    db.refresh(evidence)
    return {
        "evidence_id": evidence.id,
        "case_id": evidence.case_id,
        "requested_type": "memory",
        "detected_type": result.detected_evidence_type,
        "detected_format": result.detected_format,
        "status": result.status,
        "confidence": result.confidence,
        "reason": result.reason,
        "requires_confirmation": result.requires_confirmation,
        "can_analyze": result.can_analyze,
        "probe_version": PROBE_VERSION,
        "file_size": result.file_size,
        "extension": result.extension,
        "operator_override": evidence.operator_override,
    }


def _get_original_detection_status(evidence: Evidence) -> str | None:
    """Recover the original detection status from the override reason.

    The reason may be prefixed with ``[original=probable_disk]`` so
    we can show both the original verdict and the effective status.
    """
    reason = evidence.operator_override_reason or ""
    if not reason:
        return None
    import re
    match = re.match(r"\[original=([a-z_]+)\]\s*(.*)$", reason)
    if match:
        return match.group(1)
    return evidence.detection_status


@router.post(
    "/api/cases/{case_id}/evidences/{evidence_id}/confirm-memory-type",
    response_model=None,
)
def confirm_memory_type(
    case_id: str,
    evidence_id: str,
    payload: dict | None = None,
    db: Session = Depends(get_db),
) -> dict:
    from app.core.database import utc_now_naive
    """Operator override for an ambiguous_raw verdict.

    The endpoint is only meaningful when the evidence's current
    ``detection_status`` is ``ambiguous_raw`` and the probe is at
    a recent enough version.  The override is audited via
    ``operator_override`` and ``operator_override_reason`` fields.
    """
    if not getattr(settings, "memory_enabled", True):
        raise HTTPException(status_code=404, detail={
            "error_code": "MEMORY_CAPABILITY_DISABLED",
            "message": "Memory Analysis capability is not available on this server.",
        })
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail={
            "error_code": "EVIDENCE_NOT_FOUND",
            "message": "Case not found.",
        })
    evidence = db.get(Evidence, evidence_id)
    if evidence is None or evidence.case_id != case_id:
        raise HTTPException(status_code=404, detail={
            "error_code": "EVIDENCE_NOT_FOUND",
            "message": "Evidence not found for this case.",
        })
    # Idempotent: re-confirming an already-confirmed evidence is a no-op.
    if evidence.operator_override and evidence.detection_status in (
        "ambiguous_raw_confirmed", "probable_disk_confirmed_as_memory",
    ):
        return {
            "evidence_id": evidence.id,
            "case_id": evidence.case_id,
            "status": evidence.detection_status,
            "original_detection_status": _get_original_detection_status(evidence),
            "operator_override": evidence.operator_override,
            "operator_override_reason": evidence.operator_override_reason,
            "can_analyze": True,
        }
    allowed_statuses = ("ambiguous_raw", "probable_disk")
    if evidence.detection_status not in allowed_statuses:
        raise HTTPException(
            status_code=409,
            detail={
                "error_code": "MEMORY_TYPE_CONFIRMATION_NOT_ALLOWED",
                "message": (
                    "Confirmation is only valid when the evidence has an "
                    "ambiguous_raw or probable_disk verdict. This evidence is "
                    f"'{evidence.detection_status or 'unprobed'}'."
                ),
            },
        )
    payload = payload or {}
    reason = (payload.get("reason") or "").strip()
    if not reason:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "MEMORY_TYPE_CONFIRMATION_REASON_REQUIRED",
                "message": "A non-empty reason is required for the confirmation.",
            },
        )
    evidence.operator_override = True
    evidence.operator_override_reason = reason[:512]
    evidence.operator_override_at = utc_now_naive()
    if evidence.detection_status == "ambiguous_raw":
        evidence.detection_status = "ambiguous_raw_confirmed"
    elif evidence.detection_status == "probable_disk":
        # The original verdict is preserved in operator_override_reason
        # prefix; the new status is what the UI / resolver sees.
        evidence.detection_status = "probable_disk_confirmed_as_memory"
    db.commit()
    db.refresh(evidence)
    return {
        "evidence_id": evidence.id,
        "case_id": evidence.case_id,
        "status": evidence.detection_status,
        "operator_override": evidence.operator_override,
        "operator_override_reason": evidence.operator_override_reason,
        "can_analyze": True,
    }


@router.post("/api/cases/{case_id}/evidences/upload", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def upload_evidence(
    case_id: str,
    file: UploadFile = File(...),
    folder_upload: bool = Form(False),
    folder_name: str | None = Form(None),
    evidence_intent: str | None = Form(None),
    packaging: str | None = Form(None),
    ingest_mode: str | None = Form(None),
    provided_host: str | None = Form(None),
    provided_platform: str | None = Form(None),
    host_id: str | None = Form(None),
    evtx_profile: str | None = Form(None),
    memory_authorization_acknowledged: bool = Form(False),
    memory_upload_id: str | None = Form(None),
    archive_password: str | None = Form(None),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
) -> Evidence:
    """HTTP entry point: every parameter above is exactly what a real
    multipart upload can send. ``extra_segment_paths`` (an AD1's .ad2/.ad3...
    segments) is NOT a parameter here on purpose -- it must never be
    resolvable from request data (FastAPI would otherwise expose it as a
    stray Body field on a multipart/form-data endpoint, and accepting
    arbitrary server-side paths from a client would be a path traversal
    risk). Only the internal direct call from promote_upload_session passes
    it, via _upload_evidence_impl below."""
    return _upload_evidence_impl(
        case_id,
        file,
        folder_upload=folder_upload,
        folder_name=folder_name,
        evidence_intent=evidence_intent,
        packaging=packaging,
        ingest_mode=ingest_mode,
        provided_host=provided_host,
        provided_platform=provided_platform,
        host_id=host_id,
        evtx_profile=evtx_profile,
        memory_authorization_acknowledged=memory_authorization_acknowledged,
        memory_upload_id=memory_upload_id,
        archive_password=archive_password,
        db=db,
        current_user=current_user,
    )


def _upload_evidence_impl(
    case_id: str,
    file: UploadFile,
    folder_upload: bool = False,
    folder_name: str | None = None,
    evidence_intent: str | None = None,
    packaging: str | None = None,
    ingest_mode: str | None = None,
    provided_host: str | None = None,
    provided_platform: str | None = None,
    host_id: str | None = None,
    evtx_profile: str | None = None,
    memory_authorization_acknowledged: bool = False,
    memory_upload_id: str | None = None,
    archive_password: str | None = None,
    db: Session = None,
    current_user: User | None = None,
    extra_segment_paths: list[Path] | None = None,
    extract_whole_archive: bool = False,
) -> Evidence:
    """``extract_whole_archive``: never route the archive to raw-collection discovery (which reads
    only the triage artifacts it recognizes) -- set when the analyst said it is a compressed memory
    capture, whose image must be extracted and classified."""
    if hasattr(ingest_mode, "get") and not hasattr(db, "get"):
        db = ingest_mode  # type: ignore[assignment]
        ingest_mode = None
    if not isinstance(provided_host, str):
        provided_host = None
    if not isinstance(provided_platform, str):
        provided_platform = None
    if not isinstance(host_id, str):
        host_id = None
    if not isinstance(evtx_profile, str):
        evtx_profile = None
    if not isinstance(memory_upload_id, str):
        memory_upload_id = None
    if not isinstance(archive_password, str) or not archive_password:
        archive_password = None
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    normalized_provided_host = _normalize_provided_host(provided_host)
    assigned_host_id: str | None = None
    uploaded_name = file.filename or "upload.bin"
    uploaded_suffix = Path(uploaded_name).suffix.lower()
    memory_upload = is_memory_upload_filename(uploaded_name)
    if uploaded_suffix in MEMORY_UPLOAD_CANDIDATE_EXTENSIONS and not memory_upload:
        raise HTTPException(status_code=400, detail="This memory image extension is not enabled for browser upload.")
    uploaded_sha256: str | None = None
    safe_memory_display_name: str | None = None
    normalized_intent = _normalize_evidence_intent(evidence_intent)
    normalized_packaging = _normalize_packaging(packaging, folder_upload=folder_upload)
    normalized_ingest_mode = normalize_ingest_mode(ingest_mode)
    normalized_evtx_profile = str(evtx_profile or "").strip() or None
    if memory_upload:
        if not getattr(settings, "memory_enabled", True):
            raise HTTPException(status_code=404, detail="Memory Analysis capability is not available on this server.")
        if not settings.memory_upload_enabled:
            raise HTTPException(status_code=403, detail="Memory image upload is disabled by server configuration.")
        expected_size = int(getattr(file, "size", 0) or 0)
        if expected_size <= 0:
            raise HTTPException(status_code=400, detail="Memory upload size could not be determined safely.")
        memory_host = _resolve_upload_host(
            db,
            case_id=case_id,
            evidence_type=EvidenceType.memory_dump,
            host_id=host_id,
            provided_host=provided_host,
        )
        normalized_provided_host = memory_host.provided_host or memory_host.display_name
        assigned_host_id = memory_host.host_id
        try:
            normalized_upload_id = normalize_upload_id(memory_upload_id or str(uuid4()))
            existing_upload = db.get(MemoryUpload, normalized_upload_id)
            if existing_upload is not None:
                if existing_upload.case_id != case_id or int(existing_upload.expected_bytes) != expected_size:
                    raise ValueError("Upload ID is already associated with a different request.")
                if existing_upload.status == "completed":
                    existing_evidence = db.get(Evidence, existing_upload.evidence_id)
                    if existing_evidence is not None:
                        return existing_evidence
                raise ValueError("This memory upload request already exists; use upload status or reconciliation.")
            upload_state = create_memory_upload(
                upload_id=normalized_upload_id,
                case_id=case_id,
                expected_bytes=expected_size,
                display_name=uploaded_name,
                source_host=normalized_provided_host,
                extension=uploaded_suffix,
                metadata={
                    "evidence_intent": normalized_intent,
                    "packaging": normalized_packaging,
                    "ingest_mode": normalized_ingest_mode,
                    "evtx_profile": normalized_evtx_profile,
                    "authorization_acknowledged": True,
                    "uploaded_by_user_id": _current_user_id(current_user),
                },
                db=db,
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        db.rollback()
        try:
            evidence_id, stored_path, size, uploaded_sha256, safe_memory_display_name = save_memory_upload(
                case_id,
                file,
                upload_id=upload_state.id,
                evidence_id=upload_state.evidence_id,
                state_callback=lambda upload_id, **values: update_memory_upload(upload_id, db=db, **values),
            )
        except MemoryUploadError as exc:
            retryable = exc.code in {"verification_timeout", "finalization_timeout", "canonical_validation_failed", "insufficient_storage", "upload_reservation_lost"}
            mark_memory_upload_failed(upload_state.id, exc.code, exc.message, retryable=retryable, db=db)
            code = (
                413
                if exc.code == "rejected_size"
                else 409
                if exc.code == "upload_in_progress"
                else 503
                if exc.code == "concurrency_guard_unavailable"
                else 507
                if exc.code in {"insufficient_storage", "upload_reservation_lost"}
                else 504
                if exc.code in {"verification_timeout", "finalization_timeout"}
                else status.HTTP_400_BAD_REQUEST
            )
            raise HTTPException(status_code=code, detail=exc.message) from exc
        except Exception as exc:
            mark_memory_upload_failed(upload_state.id, "storage_finalization_failed", "Kairon could not finalize the uploaded memory image.", retryable=True, db=db)
            raise HTTPException(status_code=500, detail="Kairon could not finalize the uploaded memory image.") from exc
        update_memory_upload(upload_state.id, db=db, status="finalizing", bytes_received=size, sha256=uploaded_sha256)
        try:
            evidence = register_memory_evidence(upload_state.id, db=db)
            if assigned_host_id:
                evidence = _set_evidence_host_assignment(
                    db,
                    evidence,
                    host_id=assigned_host_id,
                    actor_user_id=_current_user_id(current_user),
                    actor=_actor_label(current_user),
                    reason="Assigned during upload",
                    method="upload_assignment",
                )
            return evidence
        except MemoryUploadRegistrationError as exc:
            if exc.code == "MEMORY_EVIDENCE_DUPLICATE":
                raise HTTPException(
                    status_code=409,
                    detail={
                        "error_code": exc.code,
                        "duplicate": True,
                        "existing_evidence_id": exc.existing_evidence_id,
                        "existing_filename": exc.existing_filename,
                        "message": exc.message,
                    },
                ) from exc
            # Structured registration error: log the FULL exception
            # (no swallowing) and surface the structured code to the
            # analyst.  The canonical blob is preserved.
            logger.exception(
                "memory evidence registration failed upload_id=%s evidence_id=%s code=%s class=%s",
                upload_state.id, exc.evidence_id, exc.code, exc.exception_class,
            )
            mark_memory_upload_failed(
                upload_state.id,
                exc.code or "evidence_registration_failed",
                "Evidence registration failed; the canonical upload is preserved and the operator can retry without resending bytes.",
                retryable=True,
                db=db,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error_code": exc.code or "evidence_registration_failed",
                    "exception_class": exc.exception_class,
                    "message": "Evidence registration failed; the canonical upload is preserved.",
                    "canonical_preserved": exc.canonical_preserved,
                },
            ) from exc
        except Exception as exc:
            # Generic registration failure: log the FULL exception
            # so the operator can find the first real cause.
            logger.exception(
                "memory evidence registration failed upload_id=%s class=%s",
                upload_state.id, type(exc).__name__,
            )
            mark_memory_upload_failed(
                upload_state.id,
                "evidence_registration_failed",
                "Evidence registration failed; the canonical upload is preserved and the operator can retry without resending bytes.",
                retryable=True,
                db=db,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error_code": "evidence_registration_failed",
                    "exception_class": type(exc).__name__,
                    "message": "Evidence registration failed; the canonical upload is preserved.",
                },
            ) from exc
    else:
        upload_result = save_upload(case_id, file)
        if len(upload_result) == 3:
            evidence_id, stored_path, size = upload_result
            uploaded_sha256 = sha256_file(stored_path)
        else:
            evidence_id, stored_path, size, uploaded_sha256 = upload_result
    duplicate = find_duplicate_evidence(db, case_id=case_id, sha256=uploaded_sha256)
    if duplicate is not None:
        raise HTTPException(status_code=409, detail=duplicate_evidence_error_detail(duplicate))
    original_stored_path = stored_path
    try:
        stored_path, repacked_from = prepare_upload_container(stored_path, uploaded_sha256, archive_password=archive_password, extra_segment_paths=extra_segment_paths)
    except ContainerPrepError as exc:
        shutil.rmtree(original_stored_path.parent.parent, ignore_errors=True)
        raise HTTPException(status_code=400, detail={"error_code": exc.code, "code": exc.code, "message": exc.message}) from exc
    if repacked_from:
        original_stored_path = Path(repacked_from["path"])
    raw_collection = False
    folder_entries: list[dict] = []
    file_count: int | None = None
    detected_type = detect_evidence_type(stored_path)
    entry_paths: list[str] = []
    if is_supported_archive_container(stored_path):
        try:
            container = open_evidence_container(stored_path)
            inventory_entries = container.list_entries()
            entry_paths = [entry.path for entry in inventory_entries if not entry.is_dir]
            raw_collection = not extract_whole_archive and _should_route_to_raw_collection_discovery(stored_path, entry_paths)
            if raw_collection and not _has_recognized_raw_artifacts(container):
                # Paths that look like a triage collection (Users/..., Windows/...) but nothing the
                # discovery can parse: selecting would end in "no supported artifacts". Extract it
                # whole instead, so its files are classified (a memory image inside is found).
                raw_collection = False
            detected_type = detect_evidence_type(stored_path, entry_paths)
            if folder_upload:
                folder_entries = [{"path": entry.path, "ignored": entry.ignored, "reason": entry.reason} for entry in inventory_entries]
                file_count = sum(1 for entry in inventory_entries if not entry.is_dir and not entry.ignored)
        except Exception:  # noqa: BLE001
            raw_collection = False
            folder_entries = []
            file_count = None
    display_name = (folder_name or "").strip() or safe_memory_display_name or uploaded_name
    resolved_provided_platform, resolved_detected_platform, resolved_effective_platform = _resolve_requested_platform(
        provided_platform,
        filename=display_name,
        paths=entry_paths,
    )
    detected_warnings = _evidence_intent_warnings(evidence_intent=normalized_intent, detected_type=detected_type, path=stored_path)
    if not raw_collection and not folder_upload and detected_type == EvidenceType.memory_dump and not getattr(settings, "memory_enabled", True):
        raise HTTPException(status_code=404, detail="Memory Analysis capability is not available on this server.")
    source_tool = "raw_collection" if raw_collection else _source_tool_for_detected_evidence_type(detected_type)
    host_resolution = _resolve_upload_host(
        db,
        case_id=case_id,
        evidence_type=EvidenceType.velociraptor_zip if raw_collection else EvidenceType.parsed_folder if folder_upload else detected_type,
        host_id=host_id,
        provided_host=normalized_provided_host,
    )
    normalized_provided_host = host_resolution.provided_host or normalized_provided_host
    host_assignment = host_resolution.assignment_fields(actor=_actor_label(current_user), reason="Assigned during upload", method="upload_assignment")
    evidence = Evidence(
        id=evidence_id,
        case_id=case_id,
        original_filename=display_name,
        stored_path=str(stored_path),
        original_path=str(original_stored_path),
        storage_mode=EvidenceStorageMode.uploaded,
        is_external=False,
        copy_to_storage=True,
        evidence_type=EvidenceType.velociraptor_zip if raw_collection else EvidenceType.parsed_folder if folder_upload else detected_type,
        sha256=uploaded_sha256,
        size_bytes=size,
        mime_type=file.content_type,
        detected_type=getattr(detected_type, "value", detected_type),
        provided_platform=resolved_provided_platform,
        detected_platform=resolved_detected_platform,
        effective_platform=resolved_effective_platform,
        uploaded_by_user_id=_current_user_id(current_user),
        uploaded_at=utc_now_naive(),
        first_seen_at=utc_now_naive(),
        integrity_status=EvidenceIntegrityStatus.unknown,
        file_count=file_count,
        ingest_status=IngestStatus.pending,
        **host_assignment,
        source_tool=source_tool,
        path_validation={},
        ingest_source={
            "mode": EvidenceStorageMode.uploaded.value,
            "original_path": str(stored_path),
            "storage_path": str(stored_path),
            "copied": True,
            "evidence_intent": normalized_intent,
            "packaging": normalized_packaging,
            "ingest_mode": normalized_ingest_mode,
            "provided_host": normalized_provided_host,
            "provided_platform": resolved_provided_platform,
            "detected_platform": resolved_detected_platform,
            "effective_platform": resolved_effective_platform,
            "evtx_profile": normalized_evtx_profile,
            "upload_state": "uploaded",
            "memory_upload": bool(memory_upload),
            "memory_authorization_acknowledged": bool(memory_upload and memory_authorization_acknowledged),
            "canonical_relative_path": str(stored_path.relative_to(settings.backend_data_dir)) if memory_upload and stored_path.is_relative_to(settings.backend_data_dir) else None,
        },
        metadata_json=_raw_collection_initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), "folder_entries": folder_entries, "folder_upload": True, "warnings": detected_warnings, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform, "evtx_profile": normalized_evtx_profile})
        if raw_collection and folder_upload
        else _raw_collection_initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), "warnings": detected_warnings, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform, "evtx_profile": normalized_evtx_profile})
        if raw_collection
        else _initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), "folder_entries": folder_entries, "folder_upload": True, "warnings": detected_warnings, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform, "evtx_profile": normalized_evtx_profile})
        if folder_upload
        else _initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), "warnings": detected_warnings, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform, "evtx_profile": normalized_evtx_profile}),
        error_log={},
    )
    if repacked_from:
        evidence.metadata_json = {**(evidence.metadata_json or {}), "repacked_from": repacked_from}
    db.add(evidence)
    _record_upload_custody_events(db, evidence, actor_user_id=_current_user_id(current_user))
    if host_resolution.host_id:
        _record_host_assignment_event(
            db,
            evidence,
            previous_host_id=None,
            new_host_id=host_resolution.host_id,
            actor_user_id=_current_user_id(current_user),
            actor=_actor_label(current_user),
            reason="Assigned during upload",
            method="upload_assignment",
            host_created=host_resolution.created,
        )
    db.commit()
    db.refresh(evidence)
    evidence.ingest_source = {
        **(evidence.ingest_source or {}),
        "registered_at": evidence.created_at.isoformat() if evidence.created_at else None,
    }
    db.commit()
    db.refresh(evidence)
    _write_initial_manifest(evidence)
    if evidence.evidence_type == EvidenceType.memory_dump:
        evidence = _finalize_memory_evidence_registration(db, evidence)
        log_activity(
            db,
            activity_type="evidence_uploaded",
            title="Memory evidence registered",
            message=f"Registered authorized memory evidence {evidence.original_filename}. External memory analysis was not executed.",
            case_id=case_id,
            evidence_id=evidence.id,
            metadata={"evidence_type": evidence.evidence_type.value, "memory_profile": "metadata_only", "authorization_acknowledged": bool(memory_authorization_acknowledged), "size_bytes": evidence.size_bytes},
        )
        return evidence
    if raw_collection:
        evidence = _finalize_raw_collection_discovery(db, evidence)
        log_activity(
            db,
            activity_type="evidence_uploaded",
            title="Raw evidence collection discovered",
            message=f"Discovered raw evidences in {evidence.original_filename}",
            case_id=case_id,
            evidence_id=evidence.id,
            metadata={"source_type": "raw_collection", "evidence_intent": normalized_intent, "packaging": normalized_packaging, "ingest_mode": normalized_ingest_mode},
        )
        return evidence
    if extract_whole_archive:
        # Before the ingest is queued: the worker keeps its copy of the metadata, and registers the
        # memory images it finds when this flag is set.
        evidence.metadata_json = {**dict(evidence.metadata_json or {}), "register_bundled_memory": True}
    evidence = _persist_generic_ingest_plan(db, evidence)
    log_activity(
        db,
        activity_type="evidence_uploaded",
        title="Folder evidence uploaded" if folder_upload else "Evidence uploaded",
        message=f"Uploaded parsed folder {evidence.original_filename}" if folder_upload else f"Uploaded evidence {evidence.original_filename}",
        case_id=case_id,
        evidence_id=evidence.id,
        metadata={"evidence_type": evidence.evidence_type.value, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "ingest_mode": normalized_ingest_mode},
    )
    try:
        enqueue_ingest(evidence.id)
    except OpenSearchIngestBlockedError as exc:
        _mark_evidence_blocked_before_ingest(db, evidence, exc=exc)
    return evidence


@router.post("/api/cases/{case_id}/disk-images/upload", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def upload_disk_image(
    case_id: str,
    files: list[UploadFile] = File(...),
    ingest_mode: str | None = Form(None),
    provided_host: str | None = Form(None),
    provided_platform: str | None = Form(None),
    host_id: str | None = Form(None),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
) -> Evidence:
    if not settings.disk_image_ingest_enabled:
        raise HTTPException(status_code=403, detail="Disk image ingestion is disabled by server configuration.")
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")
    if len(files) > settings.disk_image_max_segments:
        raise HTTPException(status_code=400, detail=f"Too many segments: {len(files)} > {settings.disk_image_max_segments}")
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    normalized_provided_host = _normalize_provided_host(provided_host)
    normalized_ingest_mode = normalize_ingest_mode(ingest_mode)
    try:
        if len(files) == 1:
            evidence_id, stored_path, size_bytes, combined_sha256 = save_upload(case_id, files[0])
            storage_root = stored_path.parent
            original_name = files[0].filename or stored_path.name
            segment_entries = [{"path": stored_path.name, "ignored": False, "reason": None, "sha256": combined_sha256, "size": size_bytes}]
        else:
            evidence_id, storage_root, size_bytes, combined_sha256, segment_entries, original_name = save_segmented_uploads(case_id, files)
            stored_path = storage_root / Path(original_name).name
        disk_candidate_path = stored_path if stored_path.exists() else storage_root / Path(original_name).name
        format_probe = detect_disk_image_format(disk_candidate_path, [storage_root / entry["path"] for entry in segment_entries if not entry.get("ignored")])
        classification = get_evidence_classifier().classify(disk_candidate_path) if len(files) == 1 else None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    duplicate = find_duplicate_evidence(db, case_id=case_id, sha256=combined_sha256)
    if duplicate is not None:
        raise HTTPException(status_code=409, detail=duplicate_evidence_error_detail(duplicate))
    if not format_probe:
        raise HTTPException(status_code=400, detail={"error_code": "unknown_format", "message": "Kairon could not recognize this disk image format."})
    if classification is not None:
        if classification.category == EvidenceCategory.MEMORY_DUMP:
            raise HTTPException(status_code=400, detail={"error_code": "classification_conflict_memory", "message": f"This upload was requested as a disk image, but content detection classified it as memory evidence: {classification.reason}", "detected_kind": classification.category.value, "confidence": classification.confidence, "metadata": classification.metadata})
        if classification.category == EvidenceCategory.AUXILIARY:
            raise HTTPException(status_code=400, detail={"error_code": "classification_conflict_auxiliary", "message": f"This upload was requested as a disk image, but content detection classified it as auxiliary: {classification.reason}", "detected_kind": classification.category.value, "confidence": classification.confidence, "metadata": classification.metadata})
        if classification.category != EvidenceCategory.DISK_IMAGE and str(format_probe.get("confidence") or "") == "extension":
            raise HTTPException(status_code=400, detail={"error_code": "unknown_format", "message": "Kairon found only a raw disk-image extension, not a coherent disk structure.", "detected_kind": classification.category.value, "confidence": classification.confidence, "metadata": classification.metadata})
    if not format_probe.get("supported"):
        raise HTTPException(status_code=400, detail={"error_code": "unsupported_format", "message": f"{format_probe.get('format')} is recognized but not supported in this release."})
    resolved_provided_platform, resolved_detected_platform, resolved_effective_platform = _resolve_requested_platform(
        provided_platform,
        filename=original_name,
        evidence_type=EvidenceType.disk_image.value,
    )
    host_resolution = _resolve_upload_host(
        db,
        case_id=case_id,
        evidence_type=EvidenceType.disk_image,
        host_id=host_id,
        provided_host=normalized_provided_host,
    )
    normalized_provided_host = host_resolution.provided_host or normalized_provided_host
    host_assignment = host_resolution.assignment_fields(actor=_actor_label(current_user), reason="Assigned during upload", method="upload_assignment")
    evidence = Evidence(
        id=evidence_id,
        case_id=case_id,
        original_filename=Path(original_name).name,
        stored_path=str(stored_path if len(files) == 1 else storage_root / Path(original_name).name),
        original_path=str(storage_root),
        storage_mode=EvidenceStorageMode.uploaded,
        is_external=False,
        copy_to_storage=True,
        evidence_type=EvidenceType.disk_image,
        sha256=combined_sha256,
        size_bytes=size_bytes,
        detected_type=EvidenceType.disk_image.value,
        provided_platform=resolved_provided_platform,
        detected_platform=resolved_detected_platform,
        effective_platform=resolved_effective_platform,
        uploaded_by_user_id=_current_user_id(current_user),
        uploaded_at=utc_now_naive(),
        first_seen_at=utc_now_naive(),
        integrity_status=EvidenceIntegrityStatus.unknown,
        file_count=len(segment_entries),
        ingest_status=IngestStatus.pending,
        **host_assignment,
        source_tool="disk_image",
        path_validation={},
        ingest_source={
            "mode": EvidenceStorageMode.uploaded.value,
            "original_path": str(storage_root),
            "storage_path": str(stored_path if len(files) == 1 else storage_root),
            "copied": True,
            "provided_host": normalized_provided_host,
            "provided_platform": resolved_provided_platform,
            "detected_platform": resolved_detected_platform,
            "effective_platform": resolved_effective_platform,
            "ingest_mode": normalized_ingest_mode,
            "disk_image": True,
            "format_probe": format_probe,
            "segment_count": len(segment_entries),
        },
        metadata_json=_initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), "disk_image": {"format_probe": format_probe, "segments": segment_entries}, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform}),
        error_log={},
    )
    db.add(evidence)
    _record_upload_custody_events(db, evidence, actor_user_id=_current_user_id(current_user))
    if host_resolution.host_id:
        _record_host_assignment_event(
            db,
            evidence,
            previous_host_id=None,
            new_host_id=host_resolution.host_id,
            actor_user_id=_current_user_id(current_user),
            actor=_actor_label(current_user),
            reason="Assigned during upload",
            method="upload_assignment",
            host_created=host_resolution.created,
        )
    db.commit()
    db.refresh(evidence)
    _write_initial_manifest(evidence)
    log_activity(
        db,
        activity_type="evidence_uploaded",
        title="Disk image uploaded",
        message=f"Uploaded disk image evidence {evidence.original_filename}",
        case_id=case_id,
        evidence_id=evidence.id,
        metadata={"evidence_type": evidence.evidence_type.value, "format_probe": format_probe, "segment_count": len(segment_entries)},
    )
    try:
        enqueue_ingest(evidence.id)
    except OpenSearchIngestBlockedError as exc:
        _mark_evidence_blocked_before_ingest(db, evidence, exc=exc)
    return evidence


@router.get("/api/evidences/{evidence_id}/disk-image", response_model=DiskImageRead)
def get_evidence_disk_image(evidence_id: str, db: Session = Depends(get_db)) -> DiskImage:
    disk_image = db.query(DiskImage).filter(DiskImage.evidence_id == evidence_id).one_or_none()
    if disk_image is None:
        raise HTTPException(status_code=404, detail="Disk image details not found")
    return disk_image


@router.get("/api/cases/{case_id}/disk-image-installations", response_model=list[InstallationSummary])
def list_case_disk_image_installations(case_id: str, db: Session = Depends(get_db)) -> list[InstallationSummary]:
    rows = (
        db.query(OSInstallation, DiskVolume, DiskImage)
        .join(DiskVolume, OSInstallation.disk_volume_id == DiskVolume.id)
        .join(DiskImage, DiskVolume.disk_image_id == DiskImage.id)
        .filter(DiskImage.evidence_id.in_(db.query(Evidence.id).filter(Evidence.case_id == case_id)))
        .all()
    )
    summaries = []
    for install, volume, disk_image in rows:
        metadata = install.metadata_json or {}
        is_secondary = metadata.get("installation_root_kind") == "secondary_top_level_folder"
        summaries.append(
            InstallationSummary(
                id=install.id,
                evidence_id=disk_image.evidence_id,
                disk_volume_id=volume.id,
                platform=install.platform,
                hostname=install.hostname,
                version=install.version,
                root_path=install.root_path,
                confidence=install.confidence,
                is_secondary=is_secondary,
                note=metadata.get("note") if is_secondary else None,
            )
        )
    return summaries


@router.post("/api/cases/{case_id}/evidences/upload-folder", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def upload_evidence_folder(
    case_id: str,
    files: list[UploadFile] = File(...),
    provided_platform: str | None = Form(None),
    provided_host: str | None = Form(None),
    host_id: str | None = Form(None),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
) -> Evidence:
    _ensure_browser_folder_upload_allowed(files)
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    evidence_id, folder_path, total_size, folder_sha256, folder_entries, folder_label = save_folder_uploads(case_id, files)
    duplicate = find_duplicate_evidence(db, case_id=case_id, sha256=folder_sha256)
    if duplicate is not None:
        raise HTTPException(status_code=409, detail=duplicate_evidence_error_detail(duplicate))
    entry_paths = [str(item.get("path") or "") for item in folder_entries]
    raw_collection = _should_route_to_raw_collection_discovery(folder_path, entry_paths)
    resolved_provided_platform, resolved_detected_platform, resolved_effective_platform = _resolve_requested_platform(provided_platform, filename=folder_label, paths=entry_paths)
    normalized_provided_host = _normalize_provided_host(provided_host)
    evidence_type = EvidenceType.velociraptor_zip if raw_collection else EvidenceType.parsed_folder
    host_resolution = _resolve_upload_host(
        db,
        case_id=case_id,
        evidence_type=evidence_type,
        host_id=host_id,
        provided_host=normalized_provided_host,
    )
    normalized_provided_host = host_resolution.provided_host or normalized_provided_host
    host_assignment = host_resolution.assignment_fields(actor=_actor_label(current_user), reason="Assigned during upload", method="upload_assignment")
    evidence = Evidence(
        id=evidence_id,
        case_id=case_id,
        original_filename=folder_label,
        stored_path=str(folder_path),
        original_path=str(folder_path),
        storage_mode=EvidenceStorageMode.uploaded,
        is_external=False,
        copy_to_storage=True,
        evidence_type=evidence_type,
        sha256=folder_sha256,
        size_bytes=total_size,
        detected_type=evidence_type.value,
        provided_platform=resolved_provided_platform,
        detected_platform=resolved_detected_platform,
        effective_platform=resolved_effective_platform,
        uploaded_by_user_id=_current_user_id(current_user),
        uploaded_at=utc_now_naive(),
        first_seen_at=utc_now_naive(),
        integrity_status=EvidenceIntegrityStatus.unknown,
        file_count=len([item for item in folder_entries if not item.get("ignored")]),
        ingest_status=IngestStatus.pending,
        **host_assignment,
        source_tool="raw_collection" if raw_collection else None,
        path_validation={},
        ingest_source={"mode": EvidenceStorageMode.uploaded.value, "original_path": str(folder_path), "storage_path": str(folder_path), "copied": True, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform},
        metadata_json=_raw_collection_initial_metadata({"folder_entries": folder_entries, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform}) if raw_collection else _initial_metadata({"folder_entries": folder_entries, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform}),
        error_log={},
    )
    db.add(evidence)
    _record_upload_custody_events(db, evidence, actor_user_id=_current_user_id(current_user), hash_summary="Folder fingerprint computed for uploaded evidence.")
    if host_resolution.host_id:
        _record_host_assignment_event(
            db,
            evidence,
            previous_host_id=None,
            new_host_id=host_resolution.host_id,
            actor_user_id=_current_user_id(current_user),
            actor=_actor_label(current_user),
            reason="Assigned during upload",
            method="upload_assignment",
            host_created=host_resolution.created,
        )
    db.commit()
    db.refresh(evidence)
    _write_initial_manifest(evidence)
    if raw_collection:
        evidence = _finalize_raw_collection_discovery(db, evidence)
        log_activity(
            db,
            activity_type="evidence_uploaded",
            title="Raw evidence collection discovered",
            message=f"Discovered raw evidences in {evidence.original_filename}",
            case_id=case_id,
            evidence_id=evidence.id,
            metadata={"source_type": "raw_collection"},
        )
        return evidence
    evidence = _persist_generic_ingest_plan(db, evidence)
    log_activity(
        db,
        activity_type="evidence_uploaded",
        title="Folder evidence uploaded",
        message=f"Uploaded parsed folder {evidence.original_filename}",
        case_id=case_id,
        evidence_id=evidence.id,
        metadata={"evidence_type": evidence.evidence_type.value},
    )
    try:
        enqueue_ingest(evidence.id)
    except OpenSearchIngestBlockedError as exc:
        _mark_evidence_blocked_before_ingest(db, evidence, exc=exc)
    return evidence


@router.get("/api/storage/allowed-roots")
def get_allowed_storage_roots() -> dict:
    return storage_capabilities()


@router.post("/api/evidence/validate-path")
def validate_storage_path(payload: ValidatePathRequest, db: Session = Depends(get_db)) -> dict:
    runtime_settings = load_runtime_settings(db)
    scan_limit = max(100, int(runtime_settings.get("MOUNTED_PATH_SCAN_LIMIT", 5000)))
    result = validate_external_path(payload.path, scan_limit=scan_limit)
    result["evidence_intent"] = _normalize_evidence_intent(payload.evidence_intent)
    result["packaging"] = _normalize_packaging(payload.packaging)
    return result


@router.post("/api/cases/{case_id}/evidences/register-path", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
@router.post("/api/cases/{case_id}/evidence/register-path", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def register_evidence_path(case_id: str, payload: RegisterPathRequest, db: Session = Depends(get_db), current_user: User | None = Depends(get_optional_user)) -> Evidence:
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found")

    runtime_settings = load_runtime_settings(db)
    scan_limit = max(100, int(runtime_settings.get("MOUNTED_PATH_SCAN_LIMIT", 5000)))
    validation = validate_external_path(payload.path, scan_limit=scan_limit)
    if not validation.get("valid"):
        raise HTTPException(status_code=400, detail=validation.get("error") or "invalid_path")

    resolved_path = Path(str(validation["resolved_path"]))
    copy_to_storage = bool(payload.copy_to_storage)
    storage_mode = EvidenceStorageMode.shared_path if str(payload.storage_mode or "").strip() == "shared_path" else EvidenceStorageMode.mounted_path
    normalized_intent = _normalize_evidence_intent(payload.evidence_intent or "mounted")
    normalized_packaging = _normalize_packaging(payload.packaging or "mounted_path")
    normalized_ingest_mode = normalize_ingest_mode(payload.ingest_mode)
    normalized_provided_host = _normalize_provided_host(payload.provided_host)
    normalized_evtx_profile = str(payload.evtx_profile or "").strip() or None

    if copy_to_storage:
        evidence_id, stored_path, size_bytes = import_existing_path(case_id, resolved_path)
        sha256 = sha256_file(stored_path) if stored_path.is_file() else fingerprint_external_path(stored_path)
        is_external = False
    else:
        evidence_id = str(uuid4())
        build_evidence_root(case_id, evidence_id)
        stored_path = resolved_path
        size_bytes = int(validation.get("size_bytes") or 0)
        sha256 = sha256_file(resolved_path) if resolved_path.is_file() else fingerprint_external_path(resolved_path)
        is_external = True

    # fingerprint_external_path() is path/size/mtime-derived, not
    # content-based (it's the fallback for directories, where a single
    # content hash isn't well-defined) -- only a genuine sha256_file()
    # result is eligible for content-based duplicate detection.
    content_sha256 = sha256 if stored_path.is_file() else None
    duplicate = find_duplicate_evidence(db, case_id=case_id, sha256=content_sha256)
    if duplicate is not None:
        raise HTTPException(status_code=409, detail=duplicate_evidence_error_detail(duplicate))

    entry_paths = None
    if stored_path.is_dir():
        entry_paths = _sample_directory_entries(stored_path, limit=scan_limit)
    elif stored_path.suffix.lower() == ".zip":
        try:
            container = open_evidence_container(stored_path)
            entry_paths = [entry.path for entry in container.list_entries() if not entry.is_dir]
        except Exception:
            entry_paths = None
    raw_collection = _should_route_to_raw_collection_discovery(stored_path, entry_paths)
    detected_type = detect_evidence_type(stored_path, entry_paths)
    original_name = payload.name or resolved_path.name
    resolved_provided_platform, resolved_detected_platform, resolved_effective_platform = _resolve_requested_platform(
        payload.provided_platform,
        filename=original_name,
        paths=entry_paths or [],
    )
    detected_warnings = _evidence_intent_warnings(evidence_intent=normalized_intent, detected_type=detected_type, path=stored_path)
    if not raw_collection and detected_type == EvidenceType.memory_dump and not getattr(settings, "memory_enabled", True):
        raise HTTPException(status_code=404, detail="Memory Analysis capability is not available on this server.")
    host_resolution = _resolve_upload_host(
        db,
        case_id=case_id,
        evidence_type=EvidenceType.velociraptor_zip if raw_collection else detected_type,
        host_id=payload.host_id,
        provided_host=normalized_provided_host,
    )
    normalized_provided_host = host_resolution.provided_host or normalized_provided_host
    host_assignment = host_resolution.assignment_fields(actor=_actor_label(current_user), reason="Assigned during registration", method="upload_assignment")
    storage_meta = _storage_metadata(
        mode=storage_mode if is_external else EvidenceStorageMode.uploaded,
        original_path=str(resolved_path),
        storage_path=str(stored_path),
        copied=copy_to_storage,
        allowed_root=str(validation.get("allowed_root") or ""),
        validation=validation,
    )
    ingest_source = dict(storage_meta["ingest_source"])
    ingest_source["registered_at"] = None
    ingest_source["evidence_intent"] = normalized_intent
    ingest_source["packaging"] = normalized_packaging
    ingest_source["ingest_mode"] = normalized_ingest_mode
    ingest_source["provided_host"] = normalized_provided_host
    ingest_source["provided_platform"] = resolved_provided_platform
    ingest_source["detected_platform"] = resolved_detected_platform
    ingest_source["effective_platform"] = resolved_effective_platform
    ingest_source["evtx_profile"] = normalized_evtx_profile

    metadata = (
        _raw_collection_initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), **storage_meta, "warnings": detected_warnings, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform, "evtx_profile": normalized_evtx_profile})
        if raw_collection
        else _initial_metadata({**ingest_mode_metadata(normalized_ingest_mode), **storage_meta, "warnings": detected_warnings, "evidence_intent": normalized_intent, "packaging": normalized_packaging, "provided_host": normalized_provided_host, "provided_platform": resolved_provided_platform, "detected_platform": resolved_detected_platform, "effective_platform": resolved_effective_platform, "evtx_profile": normalized_evtx_profile})
    )
    evidence = Evidence(
        id=evidence_id,
        case_id=case_id,
        original_filename=original_name,
        stored_path=str(stored_path),
        original_path=str(resolved_path),
        storage_mode=storage_mode if is_external else EvidenceStorageMode.uploaded,
        is_external=is_external,
        copy_to_storage=copy_to_storage,
        evidence_type=EvidenceType.velociraptor_zip if raw_collection else detected_type,
        sha256=sha256,
        size_bytes=size_bytes,
        detected_type=getattr(detected_type, "value", detected_type),
        provided_platform=resolved_provided_platform,
        detected_platform=resolved_detected_platform,
        effective_platform=resolved_effective_platform,
        uploaded_by_user_id=_current_user_id(current_user),
        uploaded_at=utc_now_naive(),
        first_seen_at=utc_now_naive(),
        integrity_status=EvidenceIntegrityStatus.unknown,
        file_count=validation.get("file_count"),
        ingest_status=IngestStatus.pending,
        **host_assignment,
        source_tool="raw_collection" if raw_collection else _source_tool_for_detected_evidence_type(detected_type),
        path_validation=validation.get("path_validation") or {},
        ingest_source=ingest_source,
        metadata_json=metadata,
        error_log={},
    )
    db.add(evidence)
    _record_upload_custody_events(db, evidence, actor_user_id=_current_user_id(current_user), hash_summary="SHA-256 or directory fingerprint computed for registered evidence.")
    if host_resolution.host_id:
        _record_host_assignment_event(
            db,
            evidence,
            previous_host_id=None,
            new_host_id=host_resolution.host_id,
            actor_user_id=_current_user_id(current_user),
            actor=_actor_label(current_user),
            reason="Assigned during registration",
            method="upload_assignment",
            host_created=host_resolution.created,
        )
    db.commit()
    db.refresh(evidence)
    _write_initial_manifest(evidence)
    if evidence.evidence_type == EvidenceType.memory_dump:
        evidence = _finalize_memory_evidence_registration(db, evidence)
        log_activity(
            db,
            activity_type="evidence_registered_path",
            title="Memory evidence registered",
            message=f"Registered authorized memory evidence from {resolved_path}. External memory analysis was not executed.",
            case_id=case_id,
            evidence_id=evidence.id,
            metadata={"path": str(resolved_path), "storage_mode": evidence.storage_mode.value, "memory_profile": "metadata_only"},
        )
        return evidence
    if raw_collection:
        evidence = _finalize_raw_collection_discovery(db, evidence)
    else:
        evidence = _persist_generic_ingest_plan(db, evidence)
    log_activity(
        db,
        activity_type="evidence_registered_path",
        title="Evidence registered from server path",
        message=f"Registered evidence from {resolved_path}",
        case_id=case_id,
        evidence_id=evidence.id,
        metadata={"path": str(resolved_path), "copied": copy_to_storage, "storage_mode": evidence.storage_mode.value, "ingest_mode": normalized_ingest_mode},
    )
    if payload.start_ingest and not raw_collection:
        try:
            enqueue_ingest(evidence.id)
        except OpenSearchIngestBlockedError as exc:
            _mark_evidence_blocked_before_ingest(db, evidence, exc=exc)
    return evidence


@router.get("/api/cases/{case_id}/evidences", response_model=list[EvidenceRead])
def list_evidences(case_id: str, host_id: str | None = Query(default=None), host: str | None = Query(default=None), db: Session = Depends(get_db)) -> list[Evidence]:
    query = db.query(Evidence).filter(Evidence.case_id == case_id)
    if host_id:
        query = query.filter(Evidence.host_id == host_id)
    evidences = query.order_by(Evidence.created_at.desc()).all()
    if host and not host_id:
        from app.services.processing_queue import _matches_host_scope

        evidences = [evidence for evidence in evidences if _matches_host_scope(evidence, host=host)]
    return evidences


@router.get("/api/evidences/{evidence_id}", response_model=EvidenceRead)
def get_evidence(evidence_id: str, db: Session = Depends(get_db)) -> Evidence:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    maybe_reconcile_stale_ingest(db, item)
    # Not gated on ingest_status: an on-demand indexing-plan step (Full MFT,
    # User Activity, Defender) can still be genuinely active -- or stuck --
    # after the core ingest already reached a terminal status.
    maybe_reconcile_stale_indexing_plan(db, item)
    return _ensure_rebuilt_ingest_plan(db, item)


class EvidenceHostAssignRequest(BaseModel):
    host_id: str
    reason: str | None = None
    analyst: str | None = "analyst"


class EvidenceCaseHostPatchRequest(BaseModel):
    host_id: str | None = None
    host_name: str | None = None
    reason: str | None = None
    analyst: str | None = None


@router.patch("/api/cases/{case_id}/evidence/{evidence_id}/host", response_model=EvidenceRead)
def patch_case_evidence_host(
    case_id: str,
    evidence_id: str,
    payload: EvidenceCaseHostPatchRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
) -> Evidence:
    evidence = _get_case_evidence(db, case_id, evidence_id)
    actor = _actor_label(current_user, payload.analyst)
    actor_user_id = _current_user_id(current_user)
    if payload.host_name and payload.host_id:
        raise HTTPException(status_code=400, detail="Provide host_id or host_name, not both")
    host_created = False
    target_host_id: str | None = None
    if payload.host_name:
        resolution = resolve_host(db, case_id=case_id, evidence_type=evidence.evidence_type, provided_host=payload.host_name, allow_create=True)
        host_created = resolution.created
        target_host_id = resolution.host_id
        evidence = _get_case_evidence(db, case_id, evidence_id)
    elif payload.host_id:
        target_host_id = _validated_case_host_id(db, case_id, payload.host_id)
    return _set_evidence_host_assignment(
        db,
        evidence,
        host_id=target_host_id,
        actor_user_id=actor_user_id,
        actor=actor,
        reason=payload.reason,
        method="analyst_assigned" if target_host_id else "analyst_unassigned",
        confidence="high",
        host_created=host_created,
    )


@router.post("/api/evidences/{evidence_id}/assign-host")
def assign_evidence_host(evidence_id: str, payload: EvidenceHostAssignRequest, db: Session = Depends(get_db)):
    try:
        result = execute_host_reassignment(
            db,
            evidence_id,
            payload.host_id,
            actor=payload.analyst or "analyst",
            reason=payload.reason,
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/evidences/{evidence_id}/unassign-host")
def unassign_evidence_host(evidence_id: str, db: Session = Depends(get_db), current_user: User | None = Depends(get_optional_user)):
    evidence = db.get(Evidence, evidence_id)
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    evidence = _set_evidence_host_assignment(
        db,
        evidence,
        host_id=None,
        actor_user_id=_current_user_id(current_user),
        actor=_actor_label(current_user),
        reason="Analyst unassigned",
        method="analyst_unassigned",
    )
    return {"evidence_id": evidence.id, "status": "unassigned"}


class EvidenceReassignHostRequest(BaseModel):
    host_id: str
    reason: str | None = None
    actor: str | None = "analyst"
    confidence: str | None = "high"


@router.post("/api/evidences/{evidence_id}/reassign-host")
def reassign_evidence_host(evidence_id: str, payload: EvidenceReassignHostRequest, db: Session = Depends(get_db)):
    try:
        result = execute_host_reassignment(
            db,
            evidence_id,
            payload.host_id,
            actor=payload.actor or "analyst",
            reason=payload.reason,
            confidence=payload.confidence or "high",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    try:
        result["backfill"] = backfill_evidence_documents(db, evidence_id)
    except Exception:
        logger.exception("backfill failed for evidence %s", evidence_id)
        result["backfill"] = {"error": "backfill failed"}
    invalidate_host_caches(evidence_id, payload.host_id)
    return result


@router.get("/api/evidences/{evidence_id}/host-history")
def get_evidence_host_history(evidence_id: str, db: Session = Depends(get_db)) -> list[dict]:
    from app.models.assignment_history import AssignmentHistory

    rows = (
        db.query(AssignmentHistory)
        .filter(AssignmentHistory.evidence_id == evidence_id)
        .order_by(AssignmentHistory.created_at_str.desc())
        .all()
    )
    return [
        {
            "id": row.id,
            "evidence_id": row.evidence_id,
            "case_id": row.case_id,
            "previous_host_id": row.previous_host_id,
            "new_host_id": row.new_host_id,
            "previous_status": row.previous_status,
            "new_status": row.new_status,
            "method": row.method,
            "confidence": row.confidence,
            "actor": row.actor,
            "reason": row.reason,
            "created_at": row.created_at_str,
        }
        for row in rows
    ]


@router.post("/api/evidences/{evidence_id}/host-backfill")
def backfill_evidence_host(
    evidence_id: str,
    payload: dict = {},
    db: Session = Depends(get_db),
) -> dict:
    """Backfill OpenSearch documents for one Evidence with its host_id."""
    from app.services.host_backfill import backfill_evidence_host_id

    evidence = db.get(Evidence, evidence_id)
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    dry_run = bool(payload.get("dry_run", False))
    return backfill_evidence_host_id(db, evidence_id=evidence_id, dry_run=dry_run)


@router.post("/api/cases/{case_id}/hosts/backfill")
def backfill_case_hosts(
    case_id: str,
    payload: dict = {},
    db: Session = Depends(get_db),
) -> dict:
    """Backfill OpenSearch documents for all evidences in a case."""
    from app.models.case import Case
    from app.services.host_backfill import backfill_case_hosts as do_backfill

    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    evidence_id = str(payload.get("evidence_id") or "").strip() or None
    evidence_total = int(payload.get("evidence_total") or 0)
    evidence_offset = int(payload.get("evidence_offset") or 0)
    dry_run = bool(payload.get("dry_run", False))
    return do_backfill(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        dry_run=dry_run,
    )


@router.get("/api/cases/{case_id}/hosts/document-counts")
def get_case_host_document_counts(
    case_id: str,
    db: Session = Depends(get_db),
) -> dict:
    """Get counts of documents with/without host.evidence_host_id."""
    from app.models.case import Case
    from app.services.host_backfill import get_host_document_counts

    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return get_host_document_counts(db, case_id=case_id)


@router.get("/api/evidences/{evidence_id}/manifest")
def get_evidence_manifest(evidence_id: str, db: Session = Depends(get_db)) -> JSONResponse:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    events = _custody_events_for_evidence(db, item.id)
    return JSONResponse(build_evidence_manifest(item, events))


@router.get("/api/cases/{case_id}/evidence/{evidence_id}/integrity")
def get_case_evidence_integrity(case_id: str, evidence_id: str, db: Session = Depends(get_db)) -> dict:
    return build_evidence_integrity_payload(_get_case_evidence(db, case_id, evidence_id))


@router.post("/api/cases/{case_id}/evidence/{evidence_id}/verify-integrity")
def verify_case_evidence_integrity(case_id: str, evidence_id: str, db: Session = Depends(get_db), current_user: User | None = Depends(get_optional_user)) -> dict:
    item = _get_case_evidence(db, case_id, evidence_id)
    result = verify_evidence_integrity(db, item, actor_user_id=_current_user_id(current_user))
    db.commit()
    db.refresh(item)
    return result


@router.get("/api/cases/{case_id}/evidence/{evidence_id}/manifest")
def get_case_evidence_manifest(case_id: str, evidence_id: str, db: Session = Depends(get_db), current_user: User | None = Depends(get_optional_user)) -> JSONResponse:
    item = _get_case_evidence(db, case_id, evidence_id)
    events = _custody_events_for_evidence(db, item.id)
    record_evidence_event(db, item, EvidenceCustodyEventType.manifest_exported, "Evidence integrity manifest exported.", actor_user_id=_current_user_id(current_user), details={"format": "json"})
    db.commit()
    events = _custody_events_for_evidence(db, item.id)
    return JSONResponse(build_evidence_manifest(item, events))


@router.get("/api/cases/{case_id}/evidence/{evidence_id}/events")
def get_case_evidence_events(case_id: str, evidence_id: str, db: Session = Depends(get_db)) -> list[dict]:
    item = _get_case_evidence(db, case_id, evidence_id)
    return [serialize_evidence_event(event) for event in _custody_events_for_evidence(db, item.id)]


@router.get("/api/cases/{case_id}/processing")
def get_case_processing(case_id: str, host_id: str | None = Query(default=None), host: str | None = Query(default=None), db: Session = Depends(get_db)) -> dict:
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    return list_case_processing(db, case_id, host_id=host_id, host=host)


@router.get("/api/cases/{case_id}/evidence/{evidence_id}/processing")
def get_case_evidence_processing(case_id: str, evidence_id: str, db: Session = Depends(get_db)) -> dict:
    result = get_evidence_processing(db, case_id, evidence_id)
    if not result:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return result


@router.get("/api/cases/{case_id}/evidence/{evidence_id}/runs")
def get_case_evidence_processing_runs(case_id: str, evidence_id: str, db: Session = Depends(get_db)) -> list[dict]:
    result = get_evidence_processing(db, case_id, evidence_id)
    if not result:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return result["runs"]


@router.get("/api/cases/{case_id}/evidence/{evidence_id}/runs/{run_id}")
def get_case_evidence_processing_run(case_id: str, evidence_id: str, run_id: str, db: Session = Depends(get_db)) -> dict:
    run = get_evidence_processing_run(db, case_id, evidence_id, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return run


@router.get("/api/evidences/{evidence_id}/problematic-artifacts")
def get_problematic_artifacts(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return _problematic_artifacts_report_for_evidence(item, db)


@router.get("/api/evidences/{evidence_id}/problematic-artifacts/retry-candidates")
def get_problematic_artifact_retry_candidates(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    report = _problematic_artifacts_report_for_evidence(item, db)
    candidates = _build_problematic_retry_candidates(report)
    return {
        "evidence_id": item.id,
        "summary": report.get("summary") or {},
        **candidates,
    }


@router.get("/api/evidences/{evidence_id}/long-tail-artifacts")
def get_long_tail_artifacts(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    artifact_rows = db.query(Artifact).filter(Artifact.evidence_id == item.id).all()
    return build_long_tail_artifacts_report(item, artifact_rows=artifact_rows)


def _store_long_tail_defer_request(item: Evidence, *, artifact_ids: list[str], reason: str | None = None) -> dict[str, Any]:
    metadata = dict(item.metadata_json or {})
    requests = [dict(entry) for entry in (metadata.get("long_tail_defer_requests") or []) if isinstance(entry, dict)]
    existing_by_id = {str(entry.get("artifact_id") or ""): entry for entry in requests if str(entry.get("artifact_id") or "")}
    for artifact_id in artifact_ids:
        existing_by_id[str(artifact_id)] = {
            "artifact_id": str(artifact_id),
            "requested_at": _utcnow_iso(),
            "reason": reason or "manual_long_tail_defer_request",
            "state": "requested",
        }
    metadata["long_tail_defer_requests"] = list(existing_by_id.values())[-100:]
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    return metadata


def _apply_safe_long_tail_defer(
    item: Evidence,
    artifact_rows: list[Artifact],
    *,
    artifact_ids: list[str],
    reason: str | None = None,
) -> tuple[list[str], list[str]]:
    metadata = _store_long_tail_defer_request(item, artifact_ids=artifact_ids, reason=reason)
    running_source_paths = {
        str(entry.get("source_path") or "")
        for entry in (metadata.get("tail_current_artifacts") or [])
        if isinstance(entry, dict)
    }
    deferred_now: list[str] = []
    request_only: list[str] = []
    for artifact in artifact_rows:
        if artifact.id not in artifact_ids:
            continue
        source_path = str(artifact.source_path or "")
        if source_path and source_path in running_source_paths:
            request_only.append(artifact.id)
            continue
        if artifact.status in {"queued_parallel", "processing"}:
            artifact.status = "partial_indexed_deferred" if int(artifact.record_count or 0) > 0 else "deferred_long_tail"
            deferred_now.append(artifact.id)
        else:
            request_only.append(artifact.id)
    return deferred_now, request_only


def _find_active_ingest_job_for_evidence(evidence_id: str) -> Job | None:
    started = StartedJobRegistry(queue=ingest_queue)
    for job_id in started.get_job_ids():
        try:
            job = Job.fetch(job_id, connection=redis_conn)
        except Exception:  # noqa: BLE001
            continue
        if str(job.func_name or "") != "app.workers.tasks.ingest_evidence":
            continue
        if not job.args:
            continue
        if str(job.args[0] or "") == evidence_id:
            return job
    return None


def _finalize_long_tail_deferred_run(
    db: Session,
    *,
    evidence: Evidence,
    run_id: str,
    artifact_rows: list[Artifact],
    deferred_artifact_ids: list[str],
    reason: str,
) -> dict[str, Any]:
    manifest_path = evidence_manifest_path(evidence.case_id, evidence.id)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else default_manifest(evidence)
    manifest_artifacts = [item for item in (manifest.get("artifacts") or []) if isinstance(item, dict)]
    manifest_by_source = {str(item.get("source_path") or ""): item for item in manifest_artifacts if str(item.get("source_path") or "").strip()}
    tail_items = {
        str(item.get("source_path") or ""): dict(item)
        for item in (dict(evidence.metadata_json or {}).get("tail_current_artifacts") or [])
        if isinstance(item, dict)
    }
    errors = list(manifest.get("errors") or [])

    for artifact in artifact_rows:
        if artifact.id not in deferred_artifact_ids:
            continue
        runtime = tail_items.get(str(artifact.source_path or ""), {})
        records_read = max(int(runtime.get("records_read") or 0), int(artifact.record_count or 0))
        records_indexed = max(int(runtime.get("records_indexed") or 0), int(artifact.record_count or 0))
        artifact.record_count = records_indexed
        artifact.status = "partial_indexed_deferred" if records_indexed > 0 else "deferred_long_tail"
        manifest_artifact = manifest_by_source.get(str(artifact.source_path or ""))
        if manifest_artifact is None:
            manifest_artifact = {
                "name": artifact.name,
                "source_path": artifact.source_path,
                "artifact_type": artifact.artifact_type,
                "parser": artifact.parser,
            }
            manifest_artifacts.append(manifest_artifact)
            manifest_by_source[str(artifact.source_path or "")] = manifest_artifact
        manifest_artifact["status"] = artifact.status
        ingest_audit = dict(manifest_artifact.get("ingest_audit") or {})
        ingest_audit["records_read"] = records_read
        ingest_audit["records_indexed"] = records_indexed
        ingest_audit["events_indexed"] = records_indexed
        ingest_audit["deferred_at"] = _utcnow_iso()
        ingest_audit["deferred_reason"] = reason
        ingest_audit["last_progress_at"] = dict(evidence.metadata_json or {}).get("tail_last_progress_at")
        manifest_artifact["ingest_audit"] = ingest_audit
        if not any(str(item.get("artifact") or "") == artifact.name for item in errors if isinstance(item, dict)):
            errors.append(
                {
                    "artifact": artifact.name,
                    "error": "Artifact did not reach terminal parser completion before long-tail defer finalized the main ingest.",
                }
            )

    manifest["artifacts"] = manifest_artifacts
    manifest["errors"] = errors
    manifest["processed_at"] = _utcnow_iso()
    write_manifest(manifest_path, manifest)

    metadata = dict(evidence.metadata_json or {})
    completed_count = db.query(Artifact).filter(Artifact.evidence_id == evidence.id, Artifact.status == "completed").count()
    failed_count = db.query(Artifact).filter(
        Artifact.evidence_id == evidence.id,
        Artifact.status.in_(["failed", "failed_timeout", "failed_aborted", "partial_indexed_deferred", "deferred_long_tail"]),
    ).count()
    events_indexed = int(metadata.get("events_indexed") or 0)
    records_read = int(metadata.get("records_processed") or 0)
    finished_at = _utcnow_iso()
    metadata.update(
        {
            "current_ingest_run_id": None,
            "current_phase": "completed_with_errors",
            "current_action": "long_tail_deferred_finalized",
            "current_artifact": None,
            "current_artifact_path": None,
            "current_artifact_source": None,
            "current_artifact_records_read": 0,
            "current_artifact_records_indexed": 0,
            "tail_artifacts_total": 0,
            "tail_artifacts_running": 0,
            "tail_artifacts_queued": 0,
            "tail_artifacts_completed": completed_count,
            "tail_artifacts_failed": failed_count,
            "tail_records_read": 0,
            "tail_records_indexed": 0,
            "tail_last_progress_at": finished_at,
            "tail_records_per_sec": 0,
            "tail_current_artifacts": [],
            "tail_slowest_artifacts": [],
            "long_tail_deferred_at": finished_at,
            "long_tail_deferred_reason": reason,
        }
    )
    metadata = upsert_ingest_run(
        metadata,
        run_id,
        {
            "status": "completed_with_errors",
            "phase": "completed_with_errors",
            "finished_at": finished_at,
            "current_artifact": None,
            "artifact_progress": None,
            "artifacts_total": int(metadata.get("artifacts_total") or completed_count + failed_count),
            "artifacts_done": completed_count,
            "artifacts_failed": failed_count,
            "failed_artifacts_count": failed_count,
            "records_read": records_read,
            "records_indexed": events_indexed,
            "events_indexed": events_indexed,
            "last_error": "Main ingest finalized with deferred long-tail artifacts.",
        },
    )
    report = build_problematic_artifacts_report(evidence, manifest, artifact_rows=artifact_rows)
    metadata["problematic_artifacts_summary"] = report.get("summary") or {}
    evidence.metadata_json = merge_evidence_metadata(evidence.metadata_json or {}, metadata)
    evidence.ingest_status = IngestStatus.completed_with_errors
    evidence.processed_at = datetime.now(UTC).replace(tzinfo=None)
    flag_modified(evidence, "metadata_json")
    db.commit()
    db.refresh(evidence)
    return {
        "completed_count": completed_count,
        "failed_count": failed_count,
        "events_indexed": events_indexed,
        "records_read": records_read,
        "report": report,
    }


@router.post("/api/evidences/{evidence_id}/artifacts/{artifact_id}/defer-long-tail")
def defer_single_long_tail_artifact(
    evidence_id: str,
    artifact_id: str,
    payload: LongTailDeferRequest | None = None,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    artifact = db.get(Artifact, artifact_id)
    if not artifact or artifact.evidence_id != item.id:
        raise HTTPException(status_code=404, detail="Artifact not found")
    deferred_now, request_only = _apply_safe_long_tail_defer(item, [artifact], artifact_ids=[artifact.id], reason=(payload.reason if payload else None))
    db.commit()
    return {
        "accepted": True,
        "artifact_ids": [artifact.id],
        "reason": (payload.reason if payload else None) or "manual_long_tail_defer_request",
        "status": "deferred" if deferred_now else "defer_requested",
        "deferred_now": deferred_now,
        "request_only": request_only,
    }


@router.post("/api/evidences/{evidence_id}/long-tail/defer")
def defer_long_tail_artifacts(
    evidence_id: str,
    payload: LongTailDeferRequest,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    artifact_rows = db.query(Artifact).filter(Artifact.evidence_id == item.id).all()
    report = build_long_tail_artifacts_report(item, artifact_rows=artifact_rows)
    artifact_ids = list(dict.fromkeys([str(artifact_id) for artifact_id in payload.artifact_ids if artifact_id]))
    if not artifact_ids:
        artifact_ids = [
            str(entry.get("artifact_id"))
            for entry in report.get("items") or []
            if entry.get("artifact_id") and str(entry.get("long_tail_state") or "") in {"slow_progressing", "stalled_no_progress", "queued_tail"}
        ]
    if not artifact_ids:
        raise HTTPException(status_code=400, detail="No long-tail artifacts are eligible for defer request.")
    deferred_now, request_only = _apply_safe_long_tail_defer(item, artifact_rows, artifact_ids=artifact_ids, reason=payload.reason)
    non_terminal_artifact_ids = {
        artifact.id
        for artifact in artifact_rows
        if str(artifact.status or "").strip().lower() in {"processing", "queued_parallel"}
    }
    only_tail_remaining = non_terminal_artifact_ids and non_terminal_artifact_ids.issubset(set(artifact_ids))
    finalized = False
    if only_tail_remaining:
        active_job = _find_active_ingest_job_for_evidence(item.id)
        if active_job:
            try:
                send_stop_job_command(redis_conn, active_job.id)
            except Exception:  # noqa: BLE001
                pass
        finalization = _finalize_long_tail_deferred_run(
            db,
            evidence=item,
            run_id=str((item.metadata_json or {}).get("current_ingest_run_id") or (item.metadata_json or {}).get("latest_ingest_run_id") or ""),
            artifact_rows=artifact_rows,
            deferred_artifact_ids=artifact_ids,
            reason=payload.reason or "operator_decision_long_tail_blocks_ingest",
        )
        finalized = True
        return {
            "accepted": True,
            "artifact_ids": artifact_ids,
            "reason": payload.reason or "operator_decision_long_tail_blocks_ingest",
            "status": "finalized_with_deferred_long_tail",
            "deferred_now": artifact_ids,
            "request_only": [],
            "finalized": finalized,
            "events_indexed": finalization["events_indexed"],
            "records_read": finalization["records_read"],
        }
    db.commit()
    return {
        "accepted": True,
        "artifact_ids": artifact_ids,
        "reason": payload.reason or "manual_long_tail_defer_request",
        "status": "deferred" if deferred_now and not request_only else "defer_requested",
        "deferred_now": deferred_now,
        "request_only": request_only,
        "finalized": finalized,
    }


def _store_artifact_health_check(item: Evidence, payload: dict) -> None:
    metadata = dict(item.metadata_json or {})
    rows = list(metadata.get("artifact_health_checks") or [])
    artifact_key = str(payload.get("artifact_key") or "")
    rows = [row for row in rows if str(row.get("artifact_key") or "") != artifact_key]
    rows.append(payload)
    metadata["artifact_health_checks"] = rows[-100:]
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")


def _store_artifact_warning_acceptance(item: Evidence, *, artifact_key: str, accepted_reason: str | None = None) -> None:
    metadata = dict(item.metadata_json or {})
    rows = dict(metadata.get("artifact_warning_acceptances") or {})
    rows[str(artifact_key)] = {
        "accepted_at": _utcnow_iso(),
        "accepted_reason": accepted_reason,
    }
    metadata["artifact_warning_acceptances"] = rows
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")


@router.post("/api/evidences/{evidence_id}/artifacts/{artifact_id}/evtx-health-check")
def evtx_health_check(
    evidence_id: str,
    artifact_id: str,
    payload: EvtxHealthCheckRequest | None = None,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    artifact = db.get(Artifact, artifact_id)
    if not artifact or artifact.evidence_id != item.id:
        raise HTTPException(status_code=404, detail="Artifact not found")
    manifest_path = evidence_manifest_path(item.case_id, item.id)
    manifest = default_manifest(item)
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            manifest = default_manifest(item)
    path = resolve_problematic_artifact_path(
        item,
        source_path=str(artifact.source_path or ""),
        artifact_name=str(artifact.name or ""),
        manifest=manifest,
    )
    timeout_seconds = max(int((payload.record_timeout_seconds if payload else None) or 60), 1)
    max_records = max(int((payload.max_records if payload else None) or 200), 1)
    health = run_evtx_health_check(path or Path("__missing__"), record_timeout_seconds=timeout_seconds, max_records=max_records)
    response = {
        "artifact_id": artifact.id,
        "filename": artifact.name,
        "exists": bool(path and path.exists()),
        "resolved_path": str(path) if path else None,
        **health,
        "health_check_at": _utcnow_iso(),
        "artifact_key": artifact.id,
    }
    _store_artifact_health_check(item, response)
    db.commit()
    return response


@router.post("/api/evidences/{evidence_id}/problematic-artifacts/{artifact_id}/accept-warning")
def accept_problematic_artifact_warning(
    evidence_id: str,
    artifact_id: str,
    payload: ProblematicArtifactAcceptWarningRequest | None = None,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    artifact = db.get(Artifact, artifact_id)
    if not artifact or artifact.evidence_id != item.id:
        raise HTTPException(status_code=404, detail="Artifact not found")
    _store_artifact_warning_acceptance(
        item,
        artifact_key=artifact.id,
        accepted_reason=(payload.accepted_reason if payload else None),
    )
    db.commit()
    manifest_path = evidence_manifest_path(item.case_id, item.id)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else default_manifest(item)
    artifact_rows = db.query(Artifact).filter(Artifact.evidence_id == item.id).all()
    artifact_id_by_key: dict[tuple[str, str], str] = {}
    for row in artifact_rows:
        source_path = str(row.source_path or "")
        parser_name = str(row.parser or "")
        artifact_name = str(row.name or "")
        for key in ((source_path, parser_name), (source_path, ""), (artifact_name, parser_name), (artifact_name, "")):
            if key[0]:
                artifact_id_by_key[key] = row.id
    report = build_problematic_artifacts_report(item, manifest, artifact_id_by_key=artifact_id_by_key)
    for problem_item in report.get("items") or []:
        if str(problem_item.get("artifact_id") or "") == artifact_id:
            return problem_item
    raise HTTPException(status_code=404, detail="Problematic artifact not found")


@router.get("/api/evidences/{evidence_id}/runs", response_model=list[EvidenceRunRead])
def get_evidence_runs(evidence_id: str, db: Session = Depends(get_db)) -> list[dict]:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    metadata = dict(item.metadata_json or {})
    latest_run_id = str(metadata.get("latest_ingest_run_id") or "").strip()
    if latest_run_id:
        metadata = sync_ingest_run_from_metadata(metadata, run_id=latest_run_id, ingest_status=str(item.ingest_status or ""))
    return list_evidence_runs(metadata)


@router.get("/api/evidences/{evidence_id}/runs/{run_id}", response_model=EvidenceRunRead)
def get_evidence_run_detail(evidence_id: str, run_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    metadata = dict(item.metadata_json or {})
    latest_run_id = str(metadata.get("latest_ingest_run_id") or "").strip()
    if run_id and run_id == latest_run_id:
        metadata = sync_ingest_run_from_metadata(metadata, run_id=run_id, ingest_status=str(item.ingest_status or ""))
    run = get_evidence_run(metadata, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return run


@router.post("/api/evidences/{evidence_id}/artifacts/{artifact_id}/retry")
def retry_problematic_artifact(
    evidence_id: str,
    artifact_id: str,
    payload: ProblematicArtifactsRetryRequest,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    artifact = db.get(Artifact, artifact_id)
    if not artifact or artifact.evidence_id != item.id:
        raise HTTPException(status_code=404, detail="Artifact not found")
    if payload.replace_existing_events_for_artifact:
        raise HTTPException(status_code=400, detail="Replacing existing events for a single artifact is not supported yet.")
    run_id = enqueue_problematic_artifact_retry(
        evidence_id=item.id,
        artifact_ids=[artifact.id],
        mode=payload.mode,
        timeout_seconds=payload.timeout_seconds,
        preserve_existing_events=payload.preserve_existing_events,
        replace_existing_events_for_artifact=payload.replace_existing_events_for_artifact,
    )
    metadata = dict(item.metadata_json or {})
    retry_runs = list(metadata.get("artifact_retry_runs") or [])
    retry_runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "mode": payload.mode,
            "artifact_ids": [artifact.id],
            "started_at": None,
            "finished_at": None,
            "items": [],
            "retry_profile": _resolve_retry_profile(payload.mode, payload.timeout_seconds),
        }
    )
    metadata["artifact_retry_runs"] = retry_runs[-25:]
    item.metadata_json = metadata
    db.commit()
    return {"accepted": True, "run_id": run_id, "artifact_ids": [artifact.id], "mode": payload.mode}


@router.post("/api/evidences/{evidence_id}/problematic-artifacts/retry")
def retry_problematic_artifacts(
    evidence_id: str,
    payload: ProblematicArtifactsRetryRequest,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    if payload.replace_existing_events_for_artifact:
        raise HTTPException(status_code=400, detail="Replacing existing events for selected artifacts is not supported yet.")
    artifact_ids = list(dict.fromkeys(payload.artifact_ids))
    if not artifact_ids:
        report = _problematic_artifacts_report_for_evidence(item, db)
        artifact_ids = _build_problematic_retry_candidates(report)["artifact_ids"]
    if not artifact_ids:
        raise HTTPException(status_code=400, detail="No retryable problematic artifacts found for this evidence.")
    run_id = enqueue_problematic_artifact_retry(
        evidence_id=item.id,
        artifact_ids=artifact_ids,
        mode=payload.mode,
        timeout_seconds=payload.timeout_seconds,
        preserve_existing_events=payload.preserve_existing_events,
        replace_existing_events_for_artifact=payload.replace_existing_events_for_artifact,
    )
    metadata = dict(item.metadata_json or {})
    retry_runs = list(metadata.get("artifact_retry_runs") or [])
    retry_runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "mode": payload.mode,
            "artifact_ids": artifact_ids,
            "started_at": None,
            "finished_at": None,
            "items": [],
            "retry_profile": _resolve_retry_profile(payload.mode, payload.timeout_seconds),
        }
    )
    metadata["artifact_retry_runs"] = retry_runs[-25:]
    item.metadata_json = metadata
    db.commit()
    return {"accepted": True, "run_id": run_id, "artifact_ids": artifact_ids, "mode": payload.mode}


@router.post("/api/evidences/{evidence_id}/reprocess/preview")
def preview_reprocess_evidence(
    evidence_id: str,
    payload: ReprocessPreviewRequest,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    item = _ensure_rebuilt_ingest_plan(db, item)

    existing_metadata = dict(item.metadata_json or {})
    previous_plan = get_last_successful_plan(item, existing_metadata)
    mode = _normalize_reprocess_mode(payload.mode, has_previous_plan=previous_plan is not None)
    rehydrated_raw_collection = _rehydrate_raw_collection_metadata(item, existing_metadata)
    current_metadata = rehydrated_raw_collection or existing_metadata

    if _is_raw_collection_with_discovery(item, current_metadata):
        return build_reprocess_preview(
            item,
            metadata=existing_metadata,
            current_metadata=current_metadata,
            mode=mode,
        )

    warnings: list[str] = []
    if not previous_plan:
        warnings.append("No previous ingest plan is stored for this evidence.")
    return {
        "evidence_id": item.id,
        "previous_plan_available": previous_plan is not None,
        "mode": mode,
        "summary": {
            "previous_selected": len((previous_plan or {}).get("selected_candidates") or []),
            "available_again": len((previous_plan or {}).get("selected_candidates") or []),
            "missing": 0,
            "changed": 0,
            "new_candidates": 0,
            "unsupported": 0,
        },
        "selected_candidates": list((previous_plan or {}).get("selected_candidates") or []),
        "missing_candidates": [],
        "new_candidates": [],
        "changed_candidates": [],
        "warnings": warnings,
        "previous_plan": previous_plan,
    }


@router.post("/api/evidences/{evidence_id}/reprocess", response_model=EvidenceRunQueuedResponse)
def reprocess_evidence(
    evidence_id: str,
    payload: ReprocessEvidenceRequest,
    db: Session = Depends(get_db),
) -> Evidence:
    return _queue_reprocess_request(
        evidence_id,
        payload,
        db,
        benchmark_request=None,
    )


def _queue_reprocess_request(
    evidence_id: str,
    payload: ReprocessEvidenceRequest,
    db: Session,
    *,
    benchmark_request: dict | None,
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    item = _ensure_rebuilt_ingest_plan(db, item)
    existing_metadata = dict(item.metadata_json or {})
    existing_request = dict(existing_metadata.get("reprocess_request") or {})
    active_run_id = str(existing_metadata.get("current_ingest_run_id") or existing_request.get("run_id") or "")
    if item.ingest_status in {IngestStatus.pending, IngestStatus.processing} and active_run_id:
        if benchmark_request:
            active_benchmark = get_ingest_benchmark_by_run_id(existing_metadata, active_run_id)
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "active_ingest_exists",
                    "active_run_id": active_run_id,
                    "active_benchmark_id": (active_benchmark or {}).get("benchmark_id"),
                    "message": "An ingest/reprocess is already active for this evidence.",
                },
            )
        return {
            "accepted": True,
            "evidence_id": item.id,
            "run_id": active_run_id,
            "status": "processing" if item.ingest_status == IngestStatus.processing else "queued",
            "mode": str(existing_request.get("mode") or payload.mode or "previous_selection"),
        }
    previous_plan = get_last_successful_plan(item, existing_metadata)
    mode = _normalize_reprocess_mode(payload.mode, has_previous_plan=previous_plan is not None)
    requested_ingest_mode = normalize_ingest_mode(getattr(payload, "ingest_mode", None) or existing_metadata.get("ingest_mode"))
    requested_provided_host = _normalize_provided_host(getattr(payload, "provided_host", None)) or _normalize_provided_host(existing_metadata.get("provided_host"))
    if not requested_provided_host:
        raise HTTPException(status_code=400, detail="Host name is required for evidence reprocess.")
    requested_evtx_profile = str(getattr(payload, "evtx_profile", None) or existing_metadata.get("evtx_profile") or "").strip() or None
    if mode == "full_rediscovery" and not payload.explicit_confirm:
        raise HTTPException(status_code=400, detail="Full rediscovery requires explicit confirmation.")
    rehydrated_raw_collection = _rehydrate_raw_collection_metadata(item, existing_metadata)
    if rehydrated_raw_collection:
        existing_metadata = rehydrated_raw_collection
        item.evidence_type = EvidenceType.velociraptor_zip
        item.source_tool = "raw_collection"
    manifest_path = evidence_manifest_path(item.case_id, item.id)
    previous_manifest = default_manifest(item)
    if manifest_path.exists():
        try:
            previous_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            previous_manifest = default_manifest(item)

    is_raw_with_discovery = _is_raw_collection_with_discovery(item, existing_metadata)
    preserve_analyst_state = bool(payload.preserve_analyst_state)
    # Core indexing does not run the rules again, so the previous detections
    # are kept as they are; reconciliation then moves each one to its event's
    # new id, or marks it stale_event_link when the event is gone.
    skip_detection_cleanup_for_mode = requested_ingest_mode == USABLE_INGEST_MODE
    if preserve_analyst_state:
        existing_metadata["reconciliation_baseline_pending"] = {
            "requested_at": _utcnow_iso(),
            "preserve_analyst_state": True,
        }

    selected_candidate_ids: list[str] = []
    reprocess_preview: dict | None = None
    if is_raw_with_discovery:
        if mode in {"manual_selection", "choose_again"}:
            selected_candidate_ids = [str(item_id) for item_id in payload.selected_candidate_ids if item_id]
            if mode == "manual_selection" and not selected_candidate_ids:
                raise HTTPException(status_code=400, detail="Manual reprocess requires at least one selected candidate.")
            if mode == "choose_again" and not selected_candidate_ids:
                reprocess_preview = build_reprocess_preview(
                    item,
                    metadata=existing_metadata,
                    current_metadata=existing_metadata,
                    mode=mode,
                )
                selected_candidate_ids = _preview_selected_candidate_ids(reprocess_preview)
        else:
            reprocess_preview = build_reprocess_preview(
                item,
                metadata=existing_metadata,
                current_metadata=existing_metadata,
                mode=mode,
            )
            if mode == "previous_selection" and not reprocess_preview.get("previous_plan_available"):
                raise HTTPException(
                    status_code=400,
                    detail="No previous ingest plan is stored for this evidence. Use choose_again, full rediscovery or manual selection.",
                )
            selected_candidate_ids = _preview_selected_candidate_ids(reprocess_preview)

    run_id = f"ingest-{uuid4()}"
    benchmark_id = str((benchmark_request or {}).get("benchmark_id") or "")

    if is_raw_with_discovery:
        new_metadata = _apply_reprocess_selection_metadata(
            item,
            existing_metadata,
            selected_candidate_ids,
            mode,
            parser_options={**(payload.parser_options or {}), "ingest_mode": requested_ingest_mode, "evtx_profile": requested_evtx_profile},
        )
        new_metadata = merge_evidence_metadata(new_metadata, ingest_mode_metadata(requested_ingest_mode))
        new_metadata["evtx_profile"] = new_metadata.get("evtx_profile") or requested_evtx_profile
        requested_plan = dict(new_metadata.get("ingest_plan") or {})
        new_metadata = persist_requested_plan(new_metadata, requested_plan)
        new_metadata["ingest_plan_preview"] = reprocess_preview or {}
        new_metadata["reprocess_request"] = {
            "run_id": run_id,
            "mode": mode,
            "ingest_mode": requested_ingest_mode,
            "provided_host": requested_provided_host,
            "evtx_profile": new_metadata.get("evtx_profile"),
            "selected_candidate_ids": selected_candidate_ids,
            "requested_at": _utcnow_iso(),
        }
        if benchmark_request:
            new_metadata["benchmark_request"] = {
                **benchmark_request,
                "benchmark_id": benchmark_id,
                "run_id": run_id,
                "mode": mode,
                "requested_at": _utcnow_iso(),
            }
        skip_detection_cleanup = bool((benchmark_request or {}).get("skip_detections")) or skip_detection_cleanup_for_mode
        new_metadata["reprocess_cleanup_pending"] = {
            "delete_events": True,
            "stale_detection_statuses": [] if skip_detection_cleanup else ["new", "open", "stale"],
            "detections_cleanup_skipped": bool(skip_detection_cleanup),
            "detection_cleanup_reason": "usable_search_skip_detections" if skip_detection_cleanup_for_mode else ("benchmark_skip_detections" if skip_detection_cleanup else None),
            "delete_artifacts": True,
            "reset_extracted_dir": True,
            "reset_staging_dir": bool(mode == "full_rediscovery"),
            "preserve_staging": bool(mode != "full_rediscovery"),
            "requested_at": _utcnow_iso(),
        }
        new_metadata = _preserve_run_history(existing_metadata, new_metadata)
        new_metadata = start_ingest_run(
            new_metadata,
            run_id=run_id,
            run_type="reprocess",
            mode=mode,
            status="queued",
            selected_by_artifact_type=dict((requested_plan or {}).get("selected_by_artifact_type") or {}),
            selected_by_parser=dict((requested_plan or {}).get("selected_by_parser") or {}),
        )
        if existing_metadata.get("artifact_retry_runs"):
            new_metadata["artifact_retry_runs"] = list(existing_metadata.get("artifact_retry_runs") or [])
        if requested_provided_host:
            new_metadata["provided_host"] = requested_provided_host
        should_enqueue = True
    else:
        new_metadata = _initial_metadata({**ingest_mode_metadata(requested_ingest_mode), "reprocessed": True, "provided_host": requested_provided_host})
        requested_plan = build_plan(
            item,
            existing_metadata,
            discovery_mode=mode,
            selected_candidate_ids=[],
            disabled_candidate_ids=[],
            parser_options={**(payload.parser_options or {}), "ingest_mode": requested_ingest_mode, "evtx_profile": requested_evtx_profile},
        )
        new_metadata = persist_requested_plan(new_metadata, requested_plan)
        new_metadata["reprocess_request"] = {
            "run_id": run_id,
            "mode": mode,
            "ingest_mode": requested_ingest_mode,
            "provided_host": requested_provided_host,
            "evtx_profile": requested_plan.get("evtx_profile") or requested_evtx_profile,
            "selected_candidate_ids": [],
            "requested_at": _utcnow_iso(),
        }
        if benchmark_request:
            new_metadata["benchmark_request"] = {
                **benchmark_request,
                "benchmark_id": benchmark_id,
                "run_id": run_id,
                "mode": mode,
                "requested_at": _utcnow_iso(),
            }
        skip_detection_cleanup = bool((benchmark_request or {}).get("skip_detections")) or skip_detection_cleanup_for_mode
        new_metadata["reprocess_cleanup_pending"] = {
            "delete_events": True,
            "stale_detection_statuses": [] if skip_detection_cleanup else ["new", "open", "stale"],
            "detections_cleanup_skipped": bool(skip_detection_cleanup),
            "detection_cleanup_reason": "usable_search_skip_detections" if skip_detection_cleanup_for_mode else ("benchmark_skip_detections" if skip_detection_cleanup else None),
            "delete_artifacts": True,
            "reset_extracted_dir": True,
            "reset_staging_dir": True,
            "preserve_staging": False,
            "requested_at": _utcnow_iso(),
        }
        new_metadata = _preserve_run_history(existing_metadata, new_metadata)
        new_metadata = start_ingest_run(
            new_metadata,
            run_id=run_id,
            run_type="reprocess",
            mode=mode,
            status="queued",
            selected_by_artifact_type=dict((requested_plan or {}).get("selected_by_artifact_type") or {}),
            selected_by_parser=dict((requested_plan or {}).get("selected_by_parser") or {}),
        )
        if existing_metadata.get("artifact_retry_runs"):
            new_metadata["artifact_retry_runs"] = list(existing_metadata.get("artifact_retry_runs") or [])
        if requested_provided_host:
            new_metadata["provided_host"] = requested_provided_host
        should_enqueue = True

    if benchmark_request:
        new_metadata = create_ingest_benchmark(
            new_metadata,
            benchmark_id=benchmark_id,
            evidence_id=item.id,
            case_id=item.case_id,
            run_id=run_id,
            mode=str((benchmark_request or {}).get("mode") or "reprocess_previous_selection"),
            profile=str((benchmark_request or {}).get("profile") or "current"),
            label=(benchmark_request or {}).get("label"),
            notes=(benchmark_request or {}).get("notes"),
            status="queued",
            benchmark_options={
                "stop_after_overlap_observed": bool((benchmark_request or {}).get("stop_after_overlap_observed")),
                "max_duration_seconds": int((benchmark_request or {}).get("max_duration_seconds") or 3600),
                "skip_detections": bool((benchmark_request or {}).get("skip_detections")),
                "skip_rules": bool((benchmark_request or {}).get("skip_rules", True)),
                "autopilot": bool((benchmark_request or {}).get("autopilot")),
                "max_attempts": int((benchmark_request or {}).get("max_attempts") or 2),
                "max_wall_time_seconds": int((benchmark_request or {}).get("max_wall_time_seconds") or 7200),
                "no_progress_timeout_seconds": int((benchmark_request or {}).get("no_progress_timeout_seconds") or 600),
                "heartbeat_timeout_seconds": int((benchmark_request or {}).get("heartbeat_timeout_seconds") or 300),
            },
        )

    new_metadata = _drop_empty_runtime_action(new_metadata)
    new_metadata["reingest_baseline"] = _capture_reingest_baseline(item, existing_metadata, previous_manifest)
    item.ingest_status = IngestStatus.pending
    item.error_log = {}
    item.processed_at = None
    item.metadata_json = merge_evidence_metadata(existing_metadata, new_metadata)
    db.commit()
    db.refresh(item)
    item.metadata_json = merge_evidence_metadata(existing_metadata, item.metadata_json or {})
    db.commit()
    db.refresh(item)
    _write_initial_manifest(item)
    log_activity(
        db,
        activity_type="evidence_reprocessed",
        title="Evidence reprocessed",
        message=f"Requeued evidence {item.original_filename} with mode {payload.mode}",
        case_id=item.case_id,
        evidence_id=item.id,
        metadata={
            "reprocess_mode": mode,
            "selected_candidate_ids": selected_candidate_ids,
            "preserve_analyst_state": preserve_analyst_state,
            "ingest_mode": requested_ingest_mode,
            "provided_host": requested_provided_host,
        },
    )
    if should_enqueue:
        try:
            enqueue_ingest(item.id)
        except OpenSearchIngestBlockedError as exc:
            _mark_evidence_blocked_before_ingest(
                db,
                item,
                exc=exc,
                run_id=run_id,
                benchmark_id=benchmark_id or None,
            )
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            failure_metadata = dict(item.metadata_json or {})
            failure_ts = _utcnow_iso()
            if benchmark_request:
                failure_metadata = upsert_ingest_run(
                    failure_metadata,
                    run_id,
                    {
                        "status": "failed",
                        "phase": "failed",
                        "last_error": f"Failed to enqueue benchmark ingest: {exc}",
                        "finished_at": failure_ts,
                    },
                )
                failure_metadata = upsert_ingest_benchmark(
                    failure_metadata,
                    benchmark_id,
                    {
                        "status": "failed",
                        "run_id": run_id,
                        "error": f"Failed to enqueue benchmark ingest: {exc}",
                        "finished_at": failure_ts,
                    },
                )
                failure_metadata["benchmark_request"] = None
            failure_metadata["current_ingest_run_id"] = None
            failure_metadata["reprocess_request"] = None
            item.ingest_status = IngestStatus.failed
            item.metadata_json = merge_evidence_metadata(item.metadata_json or {}, failure_metadata)
            db.commit()
            raise HTTPException(status_code=500, detail=f"Failed to enqueue ingest run: {exc}") from exc
    return {
        "accepted": True,
        "evidence_id": item.id,
        "run_id": run_id,
        "status": "queued",
        "mode": mode,
    }


@router.get("/api/evidences/{evidence_id}/benchmarks", response_model=list[EvidenceBenchmarkRead])
def get_evidence_benchmarks(evidence_id: str, db: Session = Depends(get_db)) -> list[dict]:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    for benchmark in list_ingest_benchmarks(item.metadata_json or {}):
        if not bool(benchmark.get("autopilot_enabled")):
            continue
        if str(benchmark.get("status") or "") not in {"queued", "running"}:
            continue
        run_benchmark_watchdog(db, evidence_id, str(benchmark.get("benchmark_id") or ""))
        db.refresh(item)
    return list_ingest_benchmarks(item.metadata_json or {})


@router.get("/api/evidences/{evidence_id}/benchmarks/{benchmark_id}", response_model=EvidenceBenchmarkRead)
def get_evidence_benchmark_detail(evidence_id: str, benchmark_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    run_benchmark_watchdog(db, evidence_id, benchmark_id)
    db.refresh(item)
    benchmark = get_ingest_benchmark(item.metadata_json or {}, benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail="Benchmark not found")
    return benchmark


@router.post("/api/evidences/{evidence_id}/benchmarks/{benchmark_id}/watchdog/run", response_model=EvidenceBenchmarkRead)
def run_evidence_benchmark_watchdog(evidence_id: str, benchmark_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    benchmark = run_benchmark_watchdog(db, evidence_id, benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail="Benchmark not found")
    db.refresh(item)
    result = get_ingest_benchmark(item.metadata_json or {}, benchmark_id)
    if not result:
        raise HTTPException(status_code=404, detail="Benchmark not found")
    return result


@router.post("/api/evidences/{evidence_id}/benchmarks", response_model=EvidenceBenchmarkQueuedResponse)
def run_evidence_benchmark(
    evidence_id: str,
    payload: BenchmarkEvidenceRequest,
    db: Session = Depends(get_db),
) -> dict:
    benchmark_id = f"bench-{uuid4()}"
    profile = str(payload.profile or "current").strip().lower()
    if profile not in {"current", "safe", "balanced", "performance", "max"}:
        raise HTTPException(status_code=400, detail="profile must be current, safe, balanced, performance or max")
    benchmark_mode = str(payload.mode or "reprocess_previous_selection").strip().lower()
    reprocess_mode = benchmark_mode_to_reprocess_mode(benchmark_mode)
    result = _queue_reprocess_request(
        evidence_id,
        ReprocessEvidenceRequest(
            mode=reprocess_mode,
            selected_candidate_ids=[],
            parser_options={},
            preserve_analyst_state=not (payload.skip_detections or payload.skip_rules),
            explicit_confirm=reprocess_mode == "full_rediscovery",
        ),
        db,
        benchmark_request={
            "benchmark_id": benchmark_id,
            "mode": benchmark_mode,
            "profile": profile,
            "label": payload.label,
            "notes": payload.notes,
            "stop_after_overlap_observed": payload.stop_after_overlap_observed,
            "max_duration_seconds": payload.max_duration_seconds,
            "skip_detections": payload.skip_detections,
            "skip_rules": payload.skip_rules,
            "autopilot": payload.autopilot,
            "max_attempts": payload.max_attempts,
            "max_wall_time_seconds": payload.max_wall_time_seconds,
            "no_progress_timeout_seconds": payload.no_progress_timeout_seconds,
            "heartbeat_timeout_seconds": payload.heartbeat_timeout_seconds,
        },
    )
    return {
        "accepted": True,
        "benchmark_id": benchmark_id,
        "evidence_id": evidence_id,
        "run_id": result["run_id"],
        "status": result["status"],
        "mode": benchmark_mode,
        "profile": profile,
    }


@router.post("/api/evidences/{evidence_id}/benchmarks/compare")
def compare_evidence_benchmarks(
    evidence_id: str,
    payload: BenchmarkCompareRequest,
    db: Session = Depends(get_db),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    benchmark_ids = [str(item_id) for item_id in payload.benchmark_ids if str(item_id or "").strip()]
    if len(benchmark_ids) < 2:
        raise HTTPException(status_code=400, detail="At least two benchmark_ids are required")
    benchmarks = [get_ingest_benchmark(item.metadata_json or {}, benchmark_id) for benchmark_id in benchmark_ids]
    if any(entry is None for entry in benchmarks):
        raise HTTPException(status_code=404, detail="One or more benchmark_ids were not found")
    return compare_ingest_benchmarks(benchmarks[0], benchmarks[1])


@router.get("/api/evidences/{evidence_id}/on-demand-modules")
def get_evidence_on_demand_modules(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    report = get_problematic_artifacts(evidence_id, db)
    problematic_count = int((report.get("summary") or {}).get("problematic_count") or 0)
    indexed_docs = _count_evidence_indexed_docs(item)
    return {
        "evidence_id": item.id,
        "case_id": item.case_id,
        "core_flow": {
            "recommended_ingest_mode": normalize_ingest_mode((item.metadata_json or {}).get("ingest_mode")),
            "steps": ["evidence", "usable_search_ingest", "search_timeline"],
        },
        "modules": build_on_demand_module_registry(case_id=item.case_id, evidence_id=item.id, problematic_count=problematic_count, indexed_docs=indexed_docs),
    }


@router.post("/api/evidences/{evidence_id}/rules/run")
def run_evidence_rules(evidence_id: str, payload: RulesRunRequest, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    from app.api.routes_rules import _queue_case_rules_run

    effective_payload = payload.model_copy(update={"evidence_id": evidence_id, "scope": "evidence", "mode": payload.mode or "on_demand"})
    return _queue_case_rules_run(db, case_id=item.case_id, payload=effective_payload, requested_via="evidence_on_demand")


@router.get("/api/evidences/{evidence_id}/rules/runs", response_model=list[RuleRunRead])
def list_evidence_rule_runs(evidence_id: str, db: Session = Depends(get_db)) -> list[RuleRunRead]:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    from app.api.routes_rules import _serialize_rule_run

    items = db.query(RuleRun).filter(RuleRun.evidence_id == evidence_id).order_by(RuleRun.created_at.desc()).limit(100).all()
    return [_serialize_rule_run(entry) for entry in items]


@router.get("/api/evidences/{evidence_id}/detections", response_model=list[DetectionRead])
def list_evidence_detections(evidence_id: str, db: Session = Depends(get_db)) -> list[DetectionRead]:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    from app.api.routes_rules import _serialize_detection

    detections = db.query(DetectionResult).filter(DetectionResult.evidence_id == evidence_id).order_by(DetectionResult.created_at.desc()).limit(250).all()
    return [DetectionRead.model_validate(_serialize_detection(detection)) for detection in detections]


@router.get("/api/evidences/{evidence_id}/search-summary")
def get_evidence_search_summary(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    summary = _build_evidence_search_summary(item)
    summary["mft_diagnostic"] = build_mft_diagnostic(item, db)
    summary["registry_diagnostic"] = build_registry_diagnostic(item, db)
    return summary


@router.get("/api/evidences/{evidence_id}/mft-diagnostic")
def get_evidence_mft_diagnostic(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return build_mft_diagnostic(item, db)


@router.get("/api/evidences/{evidence_id}/registry-diagnostic")
def get_evidence_registry_diagnostic(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return build_registry_diagnostic(item, db)


@router.get("/api/evidences/{evidence_id}/indexing-plan")
def get_evidence_indexing_plan(evidence_id: str, profile: str = "recommended", db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    metadata = dict(item.metadata_json or {})
    active, active_job = evidence_has_active_indexing(metadata, item.ingest_status)
    return build_indexing_plan(
        profile=profile,
        metadata=metadata,
        mft_diagnostic=build_mft_diagnostic(item, db),
        indexed_docs=_count_evidence_indexed_docs(item),
        active=active,
        active_job=active_job,
    )


def _enqueue_indexing_plan_steps(item: Evidence, steps: list[dict[str, Any]], *, force: bool) -> list[dict[str, Any]]:
    queued: list[dict[str, Any]] = []
    previous_job = None
    timeout = max(int(settings.artifact_retry_job_timeout_seconds or settings.ingest_job_timeout_seconds or 0), 60)
    for step in steps:
        endpoint = str(step.get("endpoint") or "")
        step_id = str(step.get("id") or endpoint)
        job = None
        if endpoint == "mft-summary-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_mft_summary_for_evidence",
                item.id,
                None,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "mft-full-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_mft_full_for_evidence",
                item.id,
                None,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "recmd-user-activity-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_recmd_user_activity_for_evidence",
                item.id,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "defender-evtx-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_defender_evtx_for_evidence",
                item.id,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "srum-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_srum_for_evidence",
                item.id,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "shellbags-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_shellbags_for_evidence",
                item.id,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "usn-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_usn_for_evidence",
                item.id,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        elif endpoint == "persistence-checks-index":
            job = ingest_queue.enqueue(
                "app.workers.tasks.index_persistence_sniper_for_evidence",
                item.id,
                force,
                depends_on=previous_job,
                job_timeout=timeout,
            )
        if job is None:
            continue
        previous_job = job
        queued.append({"step_id": step_id, "run_id": job.id, "status": "queued"})
    return queued


def _queue_recommended_raw_discovery_ingest(item: Evidence, metadata: dict, *, profile: str, force: bool, db: Session) -> dict | None:
    if not _is_raw_collection_with_discovery(item, metadata):
        return None
    indexed_docs = _count_evidence_indexed_docs(item)
    current_phase = str(metadata.get("current_phase") or metadata.get("phase") or "").strip().lower()
    if indexed_docs > 0 and not force:
        return None
    selected_candidate_ids = _recommended_supported_candidate_ids(metadata)
    if not selected_candidate_ids:
        return {
            "accepted": False,
            "reason": "no_supported_artifacts",
            "selected_candidate_ids": [],
        }
    requested_ingest_mode = normalize_ingest_mode(metadata.get("ingest_mode") or USABLE_INGEST_MODE)
    requested_provided_host, indexing_host_from_assignment = _resolve_indexing_hostname(db, item, metadata)
    requested_evtx_profile = str(metadata.get("evtx_profile") or "").strip() or None
    new_metadata = _apply_reprocess_selection_metadata(
        item,
        metadata,
        selected_candidate_ids,
        "recommended_indexing" if current_phase in {"waiting_selection", "selection_pending"} else "recommended",
        parser_options={"ingest_mode": requested_ingest_mode, "evtx_profile": requested_evtx_profile},
    )
    new_metadata = merge_evidence_metadata(new_metadata, ingest_mode_metadata(requested_ingest_mode))
    new_metadata["ingest_mode"] = requested_ingest_mode
    if not indexing_host_from_assignment:
        new_metadata["provided_host"] = requested_provided_host
    new_metadata["current_phase"] = "extracting_selected"
    new_metadata["progress_pct"] = 25
    new_metadata["selected_files_extracted"] = 0
    new_metadata["current_item"] = None
    new_metadata["indexing_profile"] = profile
    new_metadata["indexing_plan_recovered_waiting_selection"] = current_phase in {"waiting_selection", "selection_pending"}
    item.metadata_json = merge_evidence_metadata(metadata, new_metadata)
    ingest_source = {
        **(item.ingest_source or {}),
        "ingest_mode": requested_ingest_mode,
        "evtx_profile": new_metadata.get("evtx_profile"),
    }
    if not indexing_host_from_assignment:
        ingest_source["provided_host"] = requested_provided_host
    item.ingest_source = ingest_source
    item.ingest_status = IngestStatus.pending
    item.error_log = {}
    item.processed_at = None
    flag_modified(item, "metadata_json")
    db.commit()
    db.refresh(item)
    try:
        run_id = enqueue_ingest(item.id)
    except OpenSearchIngestBlockedError as exc:
        _mark_evidence_blocked_before_ingest(db, item, exc=exc)
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {
        "accepted": True,
        "run_id": str(run_id or ""),
        "status": "queued",
        "selected_candidate_ids": list(new_metadata.get("velociraptor_selected_candidate_ids") or []),
        "selected_categories": list(new_metadata.get("velociraptor_selected_categories") or []),
    }


# Plan steps that read a source discovery saw in the collection, as opposed to steps that work on
# what the core ingest indexed (Defender, User Activity, Command History).
SOURCE_BACKED_PLAN_STEPS = frozenset({"srum", "shellbags", "persistence_checks", "mft_full", "mft_summary"})


def _no_supported_artifacts_reason(metadata: dict) -> str:
    """Say what the collection held when nothing in it can be read, instead of a bare failure."""
    candidates = list(((metadata.get("velociraptor_discovery") or {}).get("candidates")) or [])
    total_entries = int(metadata.get("total_zip_entries") or 0)
    if not candidates:
        files = f"{total_entries} file{'s' if total_entries != 1 else ''}" if total_entries else "no file"
        return f"Nothing Kairon reads was found in this collection ({files}, none of them a known artifact)."
    names = sorted({str(candidate.get("display_name") or Path(str(candidate.get("original_path") or "")).name or "?") for candidate in candidates})
    shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    return f"Found {len(candidates)} artifact{'s' if len(candidates) != 1 else ''} ({shown}), but none that Kairon can parse yet."


def _run_source_steps_without_core_ingest(db: Session, item: Evidence, plan: dict, *, profile: str, force: bool) -> dict:
    queued_jobs = _enqueue_indexing_plan_steps(item, list(plan.get("runnable_steps") or []), force=force)
    run = create_indexing_plan_run(plan, queued_jobs)
    metadata = dict(item.metadata_json or {})
    step_names = [str(step.get("name") or step.get("id")) for step in plan.get("runnable_steps") or [] if str(step.get("id") or "") in SOURCE_BACKED_PLAN_STEPS]
    metadata.update(
        {
            "indexing_profile": profile,
            "indexing_plan_run": run,
            "indexing_plan_steps": run["steps"],
            "current_phase": "completed",
            "progress_pct": 100,
            "current_ingest_run_id": None,
            "core_ingest_skipped": "no_supported_artifacts",
        }
    )
    # Kept apart from status_reason, which the status repair rewrites ("indexed").
    metadata["ingest_note"] = (
        "Nothing in this collection is read by the core ingest; "
        f"{' and '.join(step_names)} {'reads' if len(step_names) == 1 else 'read'} what it holds."
    )
    metadata["status_reason"] = metadata["ingest_note"]
    item.metadata_json = metadata
    item.ingest_status = IngestStatus.completed
    item.processed_at = datetime.now(UTC).replace(tzinfo=None)
    flag_modified(item, "metadata_json")
    db.commit()
    return {
        "accepted": True,
        "evidence_id": item.id,
        "profile": profile,
        "run_id": run["run_id"],
        "status": run["status"],
        "queued_jobs": queued_jobs,
        "plan": run,
        "core_ingest_skipped": "no_supported_artifacts",
    }


@router.post("/api/evidences/{evidence_id}/indexing-plan/run")
def run_evidence_indexing_plan(evidence_id: str, payload: EvidenceIndexingPlanRunRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    metadata = dict(item.metadata_json or {})
    active, active_job = evidence_has_active_indexing(metadata, item.ingest_status)
    if active:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "active_indexing_job_exists",
                "active_job": active_job,
                "message": "An indexing job is already running for this evidence. Wait for it to finish before starting another indexing profile.",
            },
        )
    profile = normalize_indexing_profile(payload.profile if payload else "recommended")
    plan = build_indexing_plan(
        profile=profile,
        metadata=metadata,
        mft_diagnostic=build_mft_diagnostic(item, db),
        indexed_docs=_count_evidence_indexed_docs(item),
        active=False,
        active_job=None,
    )
    if profile == "advanced_custom":
        raise HTTPException(status_code=400, detail="Advanced custom exposes individual actions and is not executed as a bundled plan.")
    core_ingest = _queue_recommended_raw_discovery_ingest(item, metadata, profile=profile, force=bool(payload.force if payload else False), db=db)
    if core_ingest and core_ingest.get("accepted"):
        run = create_indexing_plan_run(plan, [])
        run["status"] = "queued"
        run["queued_jobs"] = [{"step_id": "core_artifacts", "run_id": core_ingest.get("run_id") or "", "status": "queued"}]
        metadata = dict(item.metadata_json or {})
        metadata["indexing_profile"] = profile
        metadata["indexing_plan_run"] = run
        metadata["indexing_plan_steps"] = run["steps"]
        item.metadata_json = metadata
        flag_modified(item, "metadata_json")
        db.commit()
        try:
            from app.models.evidence_operation import EvidenceOperation
            from app.services.evidence_operations import transition_operation, upsert_operation_job

            operation = db.query(EvidenceOperation).filter(EvidenceOperation.evidence_id == item.id).order_by(EvidenceOperation.updated_at.desc()).first()
            if operation:
                transition_operation(operation, "queued", stage="indexing_queued", owner="worker", force=True)
                upsert_operation_job(db, operation, job_type="indexing", dedupe_key=run["run_id"], status="queued", rq_job_id=str(core_ingest.get("run_id") or ""), metadata={"profile": profile, "queued_jobs": run["queued_jobs"]}, commit=False)
                db.add(operation)
                db.commit()
        except Exception:
            logger.warning("Could not attach indexing plan to evidence operation", exc_info=True)
        return {
            "accepted": True,
            "evidence_id": item.id,
            "profile": profile,
            "run_id": run["run_id"],
            "status": "queued",
            "queued_jobs": run["queued_jobs"],
            "plan": run,
            "selected_candidate_ids": core_ingest.get("selected_candidate_ids") or [],
            "selected_categories": core_ingest.get("selected_categories") or [],
        }
    if core_ingest and core_ingest.get("reason") == "no_supported_artifacts":
        source_steps = [step for step in plan.get("runnable_steps") or [] if str(step.get("id") or "") in SOURCE_BACKED_PLAN_STEPS]
        if source_steps:
            # Nothing for the core ingest, but a later step reads what the collection holds (a
            # collection of SRUDB.dat alone). Before, the evidence was marked failed here and the
            # SRUM step was never queued, so its data could only be indexed by hand.
            return _run_source_steps_without_core_ingest(db, item, plan, profile=profile, force=bool(payload.force if payload else False))
        metadata = dict(item.metadata_json or {})
        metadata["current_phase"] = "no_supported_artifacts"
        metadata["status_reason"] = _no_supported_artifacts_reason(metadata)
        metadata["current_ingest_run_id"] = None
        item.metadata_json = metadata
        item.ingest_status = IngestStatus.failed
        item.processed_at = datetime.now(UTC).replace(tzinfo=None)
        flag_modified(item, "metadata_json")
        db.commit()
        raise HTTPException(status_code=400, detail=metadata["status_reason"])
    queued_jobs = _enqueue_indexing_plan_steps(item, list(plan.get("runnable_steps") or []), force=bool(payload.force if payload else False))
    run = create_indexing_plan_run(plan, queued_jobs)
    metadata["indexing_profile"] = profile
    metadata["indexing_plan_run"] = run
    metadata["indexing_plan_steps"] = run["steps"]
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    try:
        from app.models.evidence_operation import EvidenceOperation
        from app.services.evidence_operations import transition_operation, upsert_operation_job

        operation = db.query(EvidenceOperation).filter(EvidenceOperation.evidence_id == item.id).order_by(EvidenceOperation.updated_at.desc()).first()
        if operation:
            transition_operation(operation, "queued", stage="indexing_queued", owner="worker", force=True)
            upsert_operation_job(db, operation, job_type="indexing", dedupe_key=run["run_id"], status=run["status"], metadata={"profile": profile, "queued_jobs": queued_jobs}, commit=False)
            db.add(operation)
            db.commit()
    except Exception:
        logger.warning("Could not attach indexing plan to evidence operation", exc_info=True)
    return {
        "accepted": True,
        "evidence_id": item.id,
        "profile": profile,
        "run_id": run["run_id"],
        "status": run["status"],
        "queued_jobs": queued_jobs,
        "plan": run,
    }


@router.post("/api/evidences/{evidence_id}/indexing/cancel")
def cancel_evidence_indexing(evidence_id: str, payload: EvidenceIndexingCancelRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    reason = str((payload.reason if payload else None) or "Cancelled by analyst to recover indexing state.").strip()
    result = release_stale_ingest_lock(item, reason=reason)
    db.commit()
    db.refresh(item)
    return {
        "accepted": True,
        "evidence_id": item.id,
        "status": "cancelled",
        "previous_status": result["previous_status"],
        "previous_phase": result["previous_phase"],
        "lock_released": True,
        "retry_allowed": True,
    }


class EvidenceIndexingPauseRequest(BaseModel):
    reason: str | None = None


@router.post("/api/evidences/{evidence_id}/indexing/pause")
def pause_evidence_indexing(evidence_id: str, payload: EvidenceIndexingPauseRequest | None = None, db: Session = Depends(get_db)) -> dict:
    """Immediately stop a running ingest job so it can be resumed later.

    Unlike /indexing/cancel (which only cleans up an already-dead job), this
    actively halts a live RQ work-horse via RQ's own stop-job pubsub command
    -- the same mechanism that lets `rq` itself interrupt a running job -- so
    the analyst does not wait for the current artifact to finish. The evidence
    stays retryable: reprocess(mode=previous_selection) resumes using the
    already-discovered artifact list.
    """
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    if item.ingest_status not in (IngestStatus.pending, IngestStatus.processing):
        raise HTTPException(status_code=409, detail="Evidence is not actively indexing.")
    reason = str((payload.reason if payload else None) or "Paused by analyst.").strip()
    job_state = _find_ingest_job(evidence_id)
    stopped_live_job = False
    if job_state["exists"] and job_state["status"] == "started" and job_state["job_id"]:
        try:
            send_stop_job_command(redis_conn, job_state["job_id"])
            stopped_live_job = True
        except InvalidJobOperation:
            pass
    elif job_state["exists"] and job_state["status"] == "queued" and job_state["job_id"]:
        try:
            Job.fetch(job_state["job_id"], connection=redis_conn).cancel()
        except Exception:  # noqa: BLE001
            pass
    result = release_stale_ingest_lock(item, reason=reason, phase="paused")
    db.commit()
    db.refresh(item)
    return {
        "accepted": True,
        "evidence_id": item.id,
        "status": "paused",
        "previous_status": result["previous_status"],
        "previous_phase": result["previous_phase"],
        "stopped_live_job": stopped_live_job,
        "lock_released": True,
        "retry_allowed": True,
    }


@router.post("/api/evidences/{evidence_id}/mft-summary-index")
def index_evidence_mft_summary(evidence_id: str, payload: MftSummaryIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    diagnostic = build_mft_diagnostic(item, db)
    if not diagnostic.get("mft_present_in_evidence"):
        raise HTTPException(status_code=400, detail="No MFT artifact detected in this evidence.")
    if not diagnostic.get("mft_backend_available"):
        raise HTTPException(status_code=503, detail="MFTECmd backend is not available.")
    run_id = enqueue_mft_summary_index(
        item.id,
        max_records=(payload.max_records if payload else None),
        force=bool(payload.force if payload else False),
    )
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("mft_summary_runs") or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "backend": "mftecmd_csv",
            "mode": "summary",
            "max_records": payload.max_records if payload else None,
            "force": bool(payload.force if payload else False),
            "queued_at": _utcnow_iso(),
        }
    )
    metadata["mft_summary_runs"] = runs[-10:]
    metadata["mft_summary"] = runs[-1]
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": "mftecmd_csv", "mode": "summary"}


@router.post("/api/evidences/{evidence_id}/mft-full-index")
def index_evidence_mft_full(evidence_id: str, payload: MftFullIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    diagnostic = build_mft_diagnostic(item, db)
    if not diagnostic.get("mft_present_in_evidence"):
        raise HTTPException(status_code=400, detail="No MFT artifact detected in this evidence.")
    if not diagnostic.get("mft_backend_available"):
        raise HTTPException(status_code=503, detail="MFTECmd backend is not available.")
    run_id = enqueue_mft_full_index(
        item.id,
        max_records=(payload.max_records if payload else None),
        force=bool(payload.force if payload else False),
    )
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("mft_full_runs") or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "backend": "mftecmd_csv",
            "mode": "full",
            "max_records": payload.max_records if payload else None,
            "force": bool(payload.force if payload else False),
            "queued_at": _utcnow_iso(),
        }
    )
    metadata["mft_full_runs"] = runs[-10:]
    metadata["mft_full"] = runs[-1]
    metadata["mft_full_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": "mftecmd_csv", "mode": "full"}


@router.post("/api/evidences/{evidence_id}/recmd-user-activity-index")
def index_evidence_recmd_user_activity(evidence_id: str, payload: RecmdUserActivityIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    run_id = enqueue_recmd_user_activity_index(item.id, force=bool(payload.force if payload else False))
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("recmd_user_activity_runs") or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "backend": "recmd_csv",
            "mode": "user_activity",
            "force": bool(payload.force if payload else False),
            "queued_at": _utcnow_iso(),
        }
    )
    metadata["recmd_user_activity_runs"] = runs[-10:]
    metadata["recmd_user_activity"] = runs[-1]
    metadata["registry_user_activity_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": "recmd_csv", "mode": "user_activity"}


@router.post("/api/evidences/{evidence_id}/registry-persistence-summary-index")
def index_evidence_registry_persistence_summary(evidence_id: str, payload: RegistryPersistenceSummaryIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    diagnostic = build_registry_diagnostic(item, db)
    if not diagnostic.get("hives_present"):
        raise HTTPException(status_code=400, detail="No registry hives detected in this evidence.")
    if not diagnostic.get("tool_available"):
        raise HTTPException(status_code=503, detail="Registry persistence backend is not available.")
    run_id = enqueue_registry_persistence_summary_index(item.id, force=bool(payload.force if payload else False))
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("registry_persistence_summary_runs") or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "backend": "python-registry",
            "mode": "persistence_summary",
            "force": bool(payload.force if payload else False),
            "queued_at": _utcnow_iso(),
        }
    )
    metadata["registry_persistence_summary_runs"] = runs[-10:]
    metadata["registry_persistence_summary"] = runs[-1]
    metadata["registry_persistence_summary_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": "python-registry", "mode": "persistence_summary"}


@router.post("/api/evidences/{evidence_id}/defender-evtx-index")
def index_evidence_defender_evtx(evidence_id: str, payload: DefenderEvtxIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    run_id = enqueue_defender_evtx_index(item.id, force=bool(payload.force if payload else False))
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("defender_evtx_runs") or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "parser": "defender_evtx",
            "mode": "defender",
            "force": bool(payload.force if payload else False),
            "queued_at": _utcnow_iso(),
        }
    )
    metadata["defender_evtx_runs"] = runs[-10:]
    metadata["defender_evtx"] = runs[-1]
    metadata["defender_evtx_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "parser": "defender_evtx", "mode": "defender"}


@router.post("/api/evidences/{evidence_id}/srum-index")
def index_evidence_srum(evidence_id: str, payload: SrumIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    run_id = enqueue_srum_index(item.id, force=bool(payload.force if payload else False))
    backend = str(detect_srum_backend().get("backend") or "srumecmd_csv")
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("srum_runs") or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "backend": backend,
            "mode": "srum",
            "force": bool(payload.force if payload else False),
            "queued_at": _utcnow_iso(),
        }
    )
    metadata["srum_runs"] = runs[-10:]
    metadata["srum"] = runs[-1]
    metadata["srum_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": backend, "mode": "srum"}


@router.post("/api/evidences/{evidence_id}/shellbags-index")
def index_evidence_shellbags(evidence_id: str, payload: SrumIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    force = bool(payload.force if payload else False)
    run_id = enqueue_shellbags_index(item.id, force=force)
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("shellbags_runs") or [])
    runs.append({"run_id": run_id, "status": "queued", "backend": "sbecmd_csv", "mode": "shellbags", "force": force, "queued_at": _utcnow_iso()})
    metadata["shellbags_runs"] = runs[-10:]
    metadata["shellbags"] = runs[-1]
    metadata["shellbags_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": "sbecmd_csv", "mode": "shellbags"}


@router.get("/api/evidences/{evidence_id}/usn-journal")
def evidence_usn_journal_status(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    """What the USN journal row of the evidence page shows: whether the evidence has a raw $J and the last run."""
    from app.ingest.raw_parsers.mftecmd_backend import detect_mftecmd_backend
    from app.services.indexing_profiles import usn_journal_candidates

    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    metadata = dict(item.metadata_json or {})
    run = dict(metadata.get("usn_journal") or {})
    status = str(metadata.get("usn_journal_status") or "")
    return {
        "evidence_id": item.id,
        "source_present": bool(usn_journal_candidates(metadata)) or bool(status),
        "tool_available": bool(detect_mftecmd_backend().get("available")),
        "status": status or "not_run",
        "records_indexed": int(metadata.get("usn_journal_records_indexed") or 0),
        "sources_total": int(run.get("sources_total") or 0),
        "sources_with_mft": int(run.get("sources_with_mft") or 0),
        "finished_at": run.get("finished_at"),
        "warnings": [str(item) for item in run.get("warnings") or []],
        "error": run.get("error") if status == "failed" else None,
    }


@router.post("/api/evidences/{evidence_id}/usn-index")
def index_evidence_usn(evidence_id: str, payload: SrumIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    from app.ingest.raw_parsers.usn_backend import USN_BACKEND_CSV

    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    force = bool(payload.force if payload else False)
    run_id = enqueue_usn_index(item.id, force=force)
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("usn_journal_runs") or [])
    runs.append({"run_id": run_id, "status": "queued", "backend": USN_BACKEND_CSV, "mode": "usn_journal", "force": force, "queued_at": _utcnow_iso()})
    metadata["usn_journal_runs"] = runs[-10:]
    metadata["usn_journal"] = runs[-1]
    metadata["usn_journal_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": USN_BACKEND_CSV, "mode": "usn_journal"}


@router.get("/api/evidences/{evidence_id}/persistence-checks")
def evidence_persistence_checks_status(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    """What the Persistence checks row of the evidence page shows: whether the evidence has a
    Windows or Linux system folder, the last run, and what that run could not read."""
    from app.ingest.raw_parsers.persistence_sniper import detect_persistence_sniper_backend
    from app.services.indexing_profiles import persistence_check_sources

    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    metadata = dict(item.metadata_json or {})
    run = dict(metadata.get("persistence_sniper") or {})
    status = str(metadata.get("persistence_sniper_status") or "")
    roots = [dict(root) for root in run.get("roots") or [] if isinstance(root, dict)]
    not_read = [
        {"root": root.get("root"), "source": gap.get("source"), "outcome": gap.get("outcome"), "check_id": gap.get("check_id")}
        for root in roots
        for gap in root.get("gaps") or []
        if isinstance(gap, dict) and gap.get("kind") in {"not_read", "check_failed"}
    ]
    backend = detect_persistence_sniper_backend()
    return {
        "evidence_id": item.id,
        "source_present": bool(persistence_check_sources(metadata)) or bool(status),
        "tool_available": bool(backend.get("available")),
        "tool_version": backend.get("version") or "",
        "status": status or "not_run",
        "records_indexed": int(metadata.get("persistence_sniper_records_indexed") or 0),
        "finished_at": run.get("finished_at"),
        "roots": [{"root": root.get("root"), "os": root.get("os"), "status": root.get("status"), "findings": root.get("findings"), "error": root.get("error")} for root in roots],
        "not_read": not_read[:50],
        "error": run.get("error") if status == "failed" else None,
    }


@router.post("/api/evidences/{evidence_id}/persistence-checks-index")
def index_evidence_persistence_checks(evidence_id: str, payload: SrumIndexRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    force = bool(payload.force if payload else False)
    run_id = enqueue_persistence_sniper_index(item.id, force=force)
    metadata = dict(item.metadata_json or {})
    runs = list(metadata.get("persistence_sniper_runs") or [])
    runs.append({"run_id": run_id, "status": "queued", "backend": "pyrsistencesniper", "mode": "persistence_checks", "force": force, "queued_at": _utcnow_iso()})
    metadata["persistence_sniper_runs"] = runs[-10:]
    metadata["persistence_sniper"] = runs[-1]
    metadata["persistence_sniper_status"] = "queued"
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "backend": "pyrsistencesniper", "mode": "persistence_checks"}


@router.post("/api/evidences/{evidence_id}/core-ez-rebuild/{artifact_type}")
def rebuild_evidence_core_ez_artifact(evidence_id: str, artifact_type: str, payload: CoreEzRebuildRequest | None = None, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    normalized_type = str(artifact_type or "").strip().lower()
    if normalized_type == "appcompat":
        normalized_type = "shimcache"
    supported = {
        "lnk": ("LECmd", "lecmd_csv"),
        "jumplist": ("JLECmd", "jlecmd_csv"),
        "amcache": ("AmcacheParser", "amcacheparser_csv"),
        "shimcache": ("AppCompatCacheParser", "appcompatcacheparser_csv"),
    }
    if normalized_type == "prefetch":
        raise HTTPException(status_code=400, detail="PECmd is available, but raw Prefetch parsing on Linux requires Windows decompression support. Internal prefetch_raw remains active.")
    if normalized_type not in supported:
        raise HTTPException(status_code=400, detail="Unsupported advanced EZ rebuild artifact type.")
    tool, backend = supported[normalized_type]
    run_id = enqueue_core_ez_rebuild(item.id, normalized_type, force=bool(payload.force if payload else True))
    metadata = dict(item.metadata_json or {})
    all_runs = dict(metadata.get("core_ez_rebuilds") or {})
    runs = list(all_runs.get(normalized_type) or [])
    runs.append(
        {
            "run_id": run_id,
            "status": "queued",
            "artifact_type": normalized_type,
            "tool": tool,
            "backend": backend,
            "backend_variant": "advanced",
            "force": bool(payload.force if payload else True),
            "queued_at": _utcnow_iso(),
        }
    )
    all_runs[normalized_type] = runs[-10:]
    metadata["core_ez_rebuilds"] = all_runs
    metadata[f"{normalized_type}_ez_rebuild"] = runs[-1]
    item.metadata_json = metadata
    flag_modified(item, "metadata_json")
    db.commit()
    return {"accepted": True, "run_id": run_id, "evidence_id": item.id, "status": "queued", "artifact_type": normalized_type, "tool": tool, "backend": backend, "backend_variant": "advanced"}


@router.post("/api/evidences/{evidence_id}/recompute-status")
def recompute_evidence_status(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return _recompute_evidence_status(item, db)


@router.get("/api/parser-registry")
def get_parser_registry() -> dict:
    return build_parser_registry_report()


@router.get("/api/evidences/{evidence_id}/searchable-contract")
def get_evidence_searchable_contract(evidence_id: str, db: Session = Depends(get_db)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    manifest = _load_evidence_manifest(item)
    artifacts = [dict(entry) for entry in (manifest.get("artifacts") or []) if isinstance(entry, dict)]
    sampled_events = _fetch_evidence_sample_events(item)
    return {
        "evidence_id": item.id,
        "case_id": item.case_id,
        "latest_ingest_run_id": str((item.metadata_json or {}).get("latest_ingest_run_id") or ""),
        "parser_registry": build_parser_registry_report(
            artifact_types=sorted({str(entry.get("artifact_type") or "").strip().lower() for entry in artifacts if entry.get("artifact_type")}) or None
        ),
        "searchable_document_contract": build_searchable_contract_report(
            artifacts=artifacts,
            sampled_events=sampled_events,
        ),
        "parser_coverage_matrix": build_parser_coverage_matrix(
            artifacts=artifacts,
            sampled_events=sampled_events,
        ),
        "field_coverage": build_indexed_field_coverage_by_artifact_type(sampled_events),
    }


@router.delete("/api/evidences/{evidence_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_evidence(evidence_id: str, db: Session = Depends(get_db)) -> None:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    delete_events_by_evidence(item.id, item.case_id)
    delete_source_table_indices_for_evidence(db, item.id)
    safe_remove(evidence_manifest_path(item.case_id, item.id).parent)
    log_activity(
        db,
        activity_type="evidence_deleted",
        title="Evidence deleted",
        message=f"Deleted evidence {item.original_filename}",
        case_id=item.case_id,
        evidence_id=item.id,
    )
    case_id, evidence_id, was_memory = item.case_id, item.id, item.evidence_type == EvidenceType.memory_dump
    db.delete(item)
    db.commit()
    if was_memory:
        # Its run outputs and crash-dump copy live in the memory worker's own directory.
        from app.workers.tasks import enqueue_memory_output_cleanup

        enqueue_memory_output_cleanup(case_id, evidence_id)


@router.get("/api/cases/{case_id}/artifacts", response_model=list[ArtifactRead])
def list_artifacts(case_id: str, db: Session = Depends(get_db)) -> list[Artifact]:
    return db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.created_at.desc()).all()
