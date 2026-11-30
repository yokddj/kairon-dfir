from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, model_validator

from app.core.evidence_platforms import build_evidence_platform_profile
from app.models.evidence import EvidenceStorageMode, EvidenceType, IngestStatus, resolve_public_evidence_type
from app.schemas.disk_image import DiskImageRead


class EvidenceCompanionRead(BaseModel):
    id: str
    case_id: str
    evidence_id: str
    companion_type: str
    original_filename: str
    internal_filename: str
    sha256: str
    size_bytes: int
    source_method: str
    uploaded_by_user_id: str | None = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


def _source_available(stored_path: object) -> bool | None:
    raw = str(stored_path or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        from app.core.config import get_settings

        path = get_settings().backend_data_dir / path
    try:
        return path.exists()
    except OSError:
        return False


class EvidenceRead(BaseModel):
    id: str
    case_id: str
    original_filename: str
    stored_path: str
    original_path: str | None
    storage_mode: EvidenceStorageMode
    is_external: bool
    copy_to_storage: bool
    evidence_type: EvidenceType
    sha256: str | None
    size_bytes: int | None
    mime_type: str | None = None
    detected_type: str | None = None
    provided_platform: str = "auto"
    detected_platform: str = "unknown"
    effective_platform: str = "unknown"
    platform_profile: dict = {}
    disk_image: DiskImageRead | None = None
    uploaded_by_user_id: str | None = None
    uploaded_at: datetime | None = None
    first_seen_at: datetime | None = None
    last_processed_at: datetime | None = None
    integrity_status: str = "unknown"
    integrity_checked_at: datetime | None = None
    notes: str | None = None
    file_count: int | None
    ingest_status: IngestStatus
    display_status: str | None = None
    investigation_ready: bool = False
    searchable_documents_count: int = 0
    status_reason: str | None = None
    warning_count: int = 0
    error_count: int = 0
    last_successful_ingest_run_id: str | None = None
    provided_host: str | None = None
    detected_host: str | None
    detected_user: str | None
    host_id: str | None = None
    host_assignment_status: str | None = None
    host_assignment_method: str | None = None
    host_assignment_confidence: str | None = None
    host_assignment_reason: str | None = None
    host_assignment_updated_at: str | None = None
    host_assignment_updated_by: str | None = None
    source_tool: str | None
    path_validation: dict
    ingest_source: dict
    metadata_json: dict
    ingest_metadata: dict = {}
    parser_errors: list = []
    bulk_index_errors: list = []
    error_log: dict
    created_at: datetime
    processed_at: datetime | None
    # Whether the original file or folder is still on disk; None when there is no path to check.
    source_available: bool | None = None
    # Only on the evidence detail route, when the progress heartbeat is old: the ingest job's state in
    # RQ ("started"/"queued") and RQ's own heartbeat for it, so a long artifact is not shown as stalled.
    worker_job_status: str | None = None
    worker_heartbeat_at: str | None = None

    model_config = {"from_attributes": True}

    @model_validator(mode="before")
    @classmethod
    def _populate_ingest_helpers(cls, value):
        if isinstance(value, dict):
            data = dict(value)
        else:
            data = {field: getattr(value, field, None) for field in cls.model_fields.keys() if hasattr(value, field)}
        metadata = dict(data.get("metadata_json") or {})
        error_log = dict(data.get("error_log") or {})
        data["provided_platform"] = str(data.get("provided_platform") or metadata.get("provided_platform") or "auto").strip() or "auto"
        data["detected_platform"] = str(data.get("detected_platform") or metadata.get("detected_platform") or "unknown").strip() or "unknown"
        data["effective_platform"] = str(data.get("effective_platform") or metadata.get("effective_platform") or "unknown").strip() or "unknown"
        if data["detected_platform"] == "auto":
            data["detected_platform"] = "unknown"
        if data["effective_platform"] == "auto":
            data["effective_platform"] = data["detected_platform"] if data["detected_platform"] != "auto" else "unknown"
        data["integrity_status"] = data.get("integrity_status") or "unknown"
        data["provided_host"] = str(metadata.get("provided_host") or "").strip() or None
        data["display_status"] = str(metadata.get("display_status") or "").strip() or None
        data["investigation_ready"] = bool(metadata.get("investigation_ready"))
        data["searchable_documents_count"] = int(metadata.get("searchable_documents_count") or metadata.get("events_indexed") or 0)
        data["status_reason"] = str(metadata.get("status_reason") or "").strip() or None
        problematic_summary = metadata.get("problematic_artifacts_summary") if isinstance(metadata.get("problematic_artifacts_summary"), dict) else {}
        data["warning_count"] = int(
            metadata.get("warning_count")
            if metadata.get("warning_count") is not None
            else problematic_summary.get("indexed_with_warning")
            if problematic_summary
            else len(metadata.get("warnings") or [])
        )
        data["error_count"] = int(
            metadata.get("error_count")
            if metadata.get("error_count") is not None
            else problematic_summary.get("data_loss_expected_count")
            if problematic_summary
            else len(error_log.get("errors") or [])
        )
        data["last_successful_ingest_run_id"] = str(metadata.get("last_successful_ingest_run_id") or "").strip() or None
        data["evidence_type"] = resolve_public_evidence_type(
            data.get("evidence_type"),
            source_tool=data.get("source_tool"),
            metadata=metadata,
        )
        available_categories = []
        discovery = metadata.get("velociraptor_discovery") if isinstance(metadata.get("velociraptor_discovery"), dict) else {}
        for candidate in discovery.get("candidates") or []:
            if isinstance(candidate, dict) and candidate.get("category"):
                available_categories.append(str(candidate.get("category")))
        data["platform_profile"] = build_evidence_platform_profile(
            data.get("effective_platform"),
            evidence_type=getattr(data.get("evidence_type"), "value", data.get("evidence_type")),
            available_categories=available_categories,
        )
        disk_image = getattr(value, "disk_image", None) if not isinstance(value, dict) else data.get("disk_image")
        if disk_image is not None:
            data["disk_image"] = DiskImageRead.model_validate(disk_image)
        data["ingest_metadata"] = metadata
        data["source_available"] = _source_available(data.get("stored_path"))
        parser_errors = error_log.get("errors") if isinstance(error_log.get("errors"), list) else []
        data["parser_errors"] = parser_errors
        data["bulk_index_errors"] = [item for item in parser_errors if "bulk" in str(item).lower() or "opensearch" in str(item).lower()]
        return data


class EvidenceRunRead(BaseModel):
    run_id: str
    run_type: str
    mode: str | None = None
    status: str
    phase: str | None = None
    progress: int | float | None = None
    current_artifact: str | None = None
    current_artifact_source: str | None = None
    artifact_progress: str | None = None
    artifacts_total: int | None = None
    artifacts_done: int | None = None
    artifacts_failed: int | None = None
    records_read: int | None = None
    records_indexed: int | None = None
    events_indexed: int | None = None
    records_per_sec: float | None = None
    tail_artifacts_total: int | None = None
    tail_artifacts_running: int | None = None
    tail_artifacts_queued: int | None = None
    tail_artifacts_completed: int | None = None
    tail_artifacts_failed: int | None = None
    tail_records_read: int | None = None
    tail_records_indexed: int | None = None
    tail_last_progress_at: str | None = None
    tail_records_per_sec: float | None = None
    tail_current_artifacts: list = []
    tail_slowest_artifacts: list = []
    tail_elapsed_seconds: float | None = None
    heartbeat_at: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    elapsed_seconds: float | None = None
    last_error: str | None = None
    warnings: list = []
    selected_by_artifact_type: dict = {}
    selected_by_parser: dict = {}
    parsed_by_artifact_type: dict = {}
    failed_artifacts_count: int | None = None
    retry_candidates_count: int | None = None
    retry_of_artifact_ids: list = []
    artifact_ids: list = []
    recovered_count: int | None = None
    still_failed_count: int | None = None
    skipped_count: int | None = None
    final_message: str | None = None
    retry_profile: dict = {}
    items: list = []


class EvidenceRunQueuedResponse(BaseModel):
    accepted: bool = True
    evidence_id: str
    run_id: str
    status: str
    mode: str


class EvidenceBenchmarkRead(BaseModel):
    benchmark_id: str
    evidence_id: str
    case_id: str
    run_id: str | None = None
    label: str | None = None
    notes: str | None = None
    mode: str
    profile: str
    status: str
    requested_at: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    phase: str | None = None
    current_action: str | None = None
    current_selected_path: str | None = None
    last_progress_at: str | None = None
    last_progress_seconds_ago: float | None = None
    current_phase_stalled: bool | None = None
    stalled_phase_warning: str | None = None
    effective_parallelism: int | None = None
    effective_cpu_count: int | None = None
    memory_limit_source: str | None = None
    source_evidence_name: str | None = None
    total_duration_seconds: float | None = None
    time_to_first_artifact_ready: float | None = None
    time_to_first_parse_start: float | None = None
    time_to_first_event_indexed: float | None = None
    extracting_selected_seconds: float | None = None
    materialization_seconds: float | None = None
    parsing_seconds: float | None = None
    indexing_seconds: float | None = None
    db_seconds: float | None = None
    finalizer_seconds: float | None = None
    records_read: int | None = None
    records_indexed: int | None = None
    events_indexed: int | None = None
    artifacts_total: int | None = None
    selected_total: int | None = None
    artifacts_completed: int | None = None
    artifacts_failed: int | None = None
    artifacts_created_for_run: int | None = None
    artifacts_processed_for_run: int | None = None
    artifacts_failed_for_run: int | None = None
    problematic_count: int | None = None
    records_per_sec: float | None = None
    events_per_sec: float | None = None
    artifacts_per_sec: float | None = None
    metadata_opensearch_delta: int | None = None
    stale_data_error_seen: bool | None = None
    unique_violation_seen: bool | None = None
    timeout_count: int | None = None
    slow_artifacts_count: int | None = None
    phase_timings: list = []
    resource_samples: list = []
    by_parser: dict = {}
    bottleneck_report: dict = {}
    benchmark_options: dict = {}
    autopilot_enabled: bool | None = None
    attempts: list = []
    current_attempt: int | None = None
    watchdog_status: str | None = None
    last_watchdog_check_at: str | None = None
    watchdog_actions: list = []
    final_recommendation: str | None = None


class EvidenceBenchmarkQueuedResponse(BaseModel):
    accepted: bool = True
    benchmark_id: str
    evidence_id: str
    run_id: str
    status: str
    mode: str
    profile: str


class ArtifactRead(BaseModel):
    id: str
    case_id: str
    evidence_id: str
    name: str
    artifact_type: str
    source_path: str
    disk_image_id: str | None = None
    disk_volume_id: str | None = None
    os_installation_id: str | None = None
    original_source_path: str | None = None
    logical_source_path: str | None = None
    acquisition_method: str | None = None
    parser: str
    record_count: int
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}
