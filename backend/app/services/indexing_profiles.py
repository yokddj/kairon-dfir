from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

INDEXING_PROFILES = {"recommended", "fast", "advanced_custom"}
ACTIVE_STATUSES = {"queued", "running", "processing", "pending"}


def _discovered_source_paths(metadata: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    ingest_plan = metadata.get("ingest_plan") or {}
    for container in (
        ingest_plan.get("disabled_candidates") or [],
        # A file the core ingest selected (UsrClass.dat for RECmd, say) is still a source for these steps.
        ingest_plan.get("selected_candidates") or [],
        (metadata.get("velociraptor_discovery") or {}).get("candidates") or [],
        metadata.get("raw_artifacts") or [],
        (metadata.get("manifest") or {}).get("artifacts") or [],
        metadata.get("folder_entries") or [],
        metadata.get("tree") or [],
    ):
        for entry in container if isinstance(container, list) else []:
            value = entry if isinstance(entry, str) else ""
            if isinstance(entry, dict):
                value = str(entry.get("source_path") or entry.get("relative_path") or entry.get("original_path") or entry.get("path") or entry.get("name") or "")
            value = value.strip()
            if value:
                paths.append(value.replace("\\", "/").lower())
    return paths


def srum_source_candidates(metadata: dict[str, Any]) -> list[str]:
    """SRUDB.dat paths discovery recorded (same rule as the SRUM backend)."""
    return [path for path in _discovered_source_paths(metadata) if path.endswith("srudb.dat")]


def usn_journal_candidates(metadata: dict[str, Any]) -> list[str]:
    """Raw $UsnJrnl:$J streams discovery recorded (same names as the USN backend reads)."""
    from app.ingest.raw_parsers.usn_backend import usn_journal_sources

    return usn_journal_sources(_discovered_source_paths(metadata))


def user_hive_candidates(metadata: dict[str, Any]) -> list[str]:
    """Per-profile NTUSER.DAT / UsrClass.dat paths (same rule as the RECmd and SBECmd backends)."""
    return [
        path
        for path in _discovered_source_paths(metadata)
        if "/users/" in path
        and "/windows/serviceprofiles/" not in path
        and (path.endswith("/ntuser.dat") or path.endswith("/appdata/local/microsoft/windows/usrclass.dat"))
    ]


_WINDOWS_SYSTEM_HIVE_SUFFIXES = ("windows/system32/config/system", "windows/system32/config/software")


def persistence_check_sources(metadata: dict[str, Any]) -> list[str]:
    """Signs of a Windows or Linux system folder, what PyrsistenceSniper reads. The job itself
    finds the folder on disk and records "no_data" when the collection has none."""
    paths = _discovered_source_paths(metadata)
    found = [path for path in paths if path.endswith(_WINDOWS_SYSTEM_HIVE_SUFFIXES) or path.endswith("etc/passwd") or path.endswith("etc/crontab") or "/etc/systemd/" in f"/{path}"]
    if not found and (metadata.get("linux_inventory") or metadata.get("linux_collection_summary")):
        found = ["linux_collection"]
    return found


def normalize_indexing_profile(value: object | None) -> str:
    profile = str(value or "recommended").strip().lower()
    return profile if profile in INDEXING_PROFILES else "recommended"


def _status(metadata: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = str(metadata.get(key) or "").strip().lower()
        if value:
            return value
    return ""


def _supported_discovery_candidate_count(metadata: dict[str, Any]) -> int:
    discovery = metadata.get("velociraptor_discovery")
    if not isinstance(discovery, dict):
        return 0
    candidates = discovery.get("candidates")
    if not isinstance(candidates, list):
        return 0
    return sum(1 for candidate in candidates if isinstance(candidate, dict) and candidate.get("supported"))


def evidence_has_active_indexing(metadata: dict[str, Any] | None, ingest_status: object | None = None) -> tuple[bool, dict[str, Any] | None]:
    metadata = dict(metadata or {})
    ingest_value = str(getattr(ingest_status, "value", ingest_status) or "").strip().lower()
    if ingest_value in {"pending", "processing"}:
        run_id = str(metadata.get("current_ingest_run_id") or metadata.get("latest_ingest_run_id") or "").strip()
        phase = str(metadata.get("current_phase") or metadata.get("phase") or "").strip().lower()
        if ingest_value == "pending" and phase in {"waiting_selection", "selection_pending"} and not run_id:
            return False, None
        has_runs = any(isinstance(item, dict) for item in metadata.get("ingest_runs") or [])
        current_plan = dict(metadata.get("indexing_plan_run") or {})
        current_plan_status = str(current_plan.get("status") or "").strip().lower()
        current_plan_jobs = [item for item in current_plan.get("queued_jobs") or [] if isinstance(item, dict)]
        plan_has_active_job = current_plan_status in ACTIVE_STATUSES and any(
            str(item.get("status") or current_plan_status).strip().lower() in ACTIVE_STATUSES for item in current_plan_jobs
        )
        if ingest_value == "pending" and not run_id and not has_runs and not plan_has_active_job:
            return False, None
        return True, {
            "step": "core_ingest",
            "run_id": run_id,
            "status": ingest_value,
        }
    checks = [
        ("full_mft", _status(metadata, "mft_full_status", "mft_status")),
        ("user_activity", _status(metadata, "registry_user_activity_status")),
        ("defender", _status(metadata, "defender_evtx_status")),
        ("srum", _status(metadata, "srum_status")),
        ("usn_journal", _status(metadata, "usn_journal_status")),
    ]
    current_plan = dict(metadata.get("indexing_plan_run") or {})
    if str(current_plan.get("status") or "").lower() in ACTIVE_STATUSES:
        queued_jobs = [item for item in current_plan.get("queued_jobs") or [] if isinstance(item, dict)]
        active_jobs: list[dict[str, Any]] = []
        for queued_job in queued_jobs:
            status = str(queued_job.get("status") or current_plan.get("status") or "").strip().lower()
            step_id = str(queued_job.get("step_id") or "").strip()
            if status not in ACTIVE_STATUSES:
                continue
            if step_id == "core_artifacts" and ingest_value not in {"pending", "processing"}:
                continue
            active_jobs.append(queued_job)
        if active_jobs:
            return True, {
                "step": "indexing_plan",
                "run_id": str(current_plan.get("run_id") or ""),
                "status": str(current_plan.get("status") or ""),
            }
    for step, status in checks:
        if status in ACTIVE_STATUSES:
            return True, {"step": step, "run_id": "", "status": status}
    return False, None


def _step(
    step_id: str,
    name: str,
    *,
    category: str,
    status: str,
    reason: str = "",
    heavy: bool = False,
    endpoint: str | None = None,
) -> dict[str, Any]:
    return {
        "id": step_id,
        "name": name,
        "category": category,
        "status": status,
        "reason": reason,
        "heavy": heavy,
        "endpoint": endpoint,
    }


def build_indexing_plan(
    *,
    profile: object | None,
    metadata: dict[str, Any] | None,
    mft_diagnostic: dict[str, Any] | None = None,
    indexed_docs: int = 0,
    active: bool = False,
    active_job: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata = dict(metadata or {})
    profile_name = normalize_indexing_profile(profile)
    mft = dict(mft_diagnostic or {})
    steps: list[dict[str, Any]] = []
    excluded: list[dict[str, str]] = []

    core_status = "completed" if indexed_docs > 0 or metadata.get("investigation_ready") else "ready"
    steps.append(_step("core_artifacts", "Core artifacts", category="core", status=core_status, reason="EVTX, browser, prefetch, scheduled tasks, services, LNK/Jumplist, Amcache/Shimcache default and normalized searchable events."))
    steps.append(_step("event_logs", "Event logs", category="core", status=core_status, reason="Sysmon, Security and PowerShell are normalized during core ingest."))
    steps.append(_step("command_history", "Command History", category="derived", status="completed" if indexed_docs > 0 else "ready", reason="Derived from indexed command/process/event evidence."))

    include_full_mft = profile_name == "recommended"
    if profile_name == "fast":
        if mft.get("mft_present_in_evidence"):
            steps.append(_step("mft_summary", "MFT summary", category="filesystem", status="ready", reason="Fast indexing avoids full filesystem expansion.", heavy=False, endpoint="mft-summary-index"))
        excluded.append({"name": "Full MFT", "reason": "Fast indexing skips full filesystem expansion."})
    elif include_full_mft:
        if not mft.get("mft_present_in_evidence"):
            steps.append(_step("mft_full", "Full MFT", category="filesystem", status="skipped_not_present", reason="No MFT source detected."))
        elif not mft.get("mft_backend_available", True):
            steps.append(_step("mft_full", "Full MFT", category="filesystem", status="skipped_tooling_missing", reason="MFTECmd backend is unavailable."))
        elif int(mft.get("mft_full_records_indexed") or 0) > 0 or str(mft.get("mft_coverage_status") or "").lower() == "full":
            steps.append(_step("mft_full", "Full MFT", category="filesystem", status="completed", reason="Full MFT is already indexed."))
        else:
            steps.append(_step("mft_full", "Full MFT", category="filesystem", status="ready", reason="Indexes all MFTECmd records so any file/path can be searched.", heavy=True, endpoint="mft-full-index"))

    user_activity_status = _status(metadata, "registry_user_activity_status")
    user_activity_count = int(metadata.get("registry_user_activity_records_indexed") or 0)
    steps.append(
        _step(
            "user_activity",
            "User Activity",
            category="user_activity",
            status="completed" if user_activity_count > 0 else user_activity_status if user_activity_status in ACTIVE_STATUSES else "ready",
            reason="RECmd selected artifacts: UserAssist, RecentDocs, RunMRU and OpenSaveMRU when hives are present.",
            endpoint="recmd-user-activity-index",
        )
    )

    defender_status = _status(metadata, "defender_evtx_status")
    defender_count = int(metadata.get("defender_evtx_docs_indexed") or 0)
    steps.append(
        _step(
            "defender",
            "Defender",
            category="defender",
            status="completed" if defender_count > 0 else defender_status if defender_status in ACTIVE_STATUSES else "ready",
            reason="Defender detections, remediation and configuration changes are indexed as a dedicated artifact.",
            endpoint="defender-evtx-index",
        )
    )

    # Only offered when discovery saw the source, so a Linux or memory evidence does not list them.
    if srum_source_candidates(metadata):
        srum_status = _status(metadata, "srum_status")
        srum_count = int(metadata.get("srum_records_indexed") or 0)
        steps.append(
            _step(
                "srum",
                "SRUM",
                category="network_activity",
                status="completed" if srum_count > 0 else srum_status if srum_status in ACTIVE_STATUSES else "ready",
                reason="SRUDB.dat: per-application network usage, connections and resource use, read natively from the ESE database.",
                endpoint="srum-index",
            )
        )
    if usn_journal_candidates(metadata):
        usn_status = _status(metadata, "usn_journal_status")
        usn_count = int(metadata.get("usn_journal_records_indexed") or 0)
        steps.append(
            _step(
                "usn_journal",
                "USN Journal",
                category="filesystem",
                status="completed" if usn_count > 0 or usn_status == "no_data" else usn_status if usn_status in ACTIVE_STATUSES else "ready",
                reason="MFTECmd over the raw $UsnJrnl:$J: file creation, deletion, rename and change records, with full paths when the $MFT was collected too.",
                endpoint="usn-index",
            )
        )
    if user_hive_candidates(metadata):
        shellbags_status = _status(metadata, "shellbags_status")
        shellbags_count = int(metadata.get("shellbags_records_indexed") or 0)
        steps.append(
            _step(
                "shellbags",
                "Shellbags",
                category="user_activity",
                status="completed" if shellbags_count > 0 else shellbags_status if shellbags_status in ACTIVE_STATUSES else "ready",
                reason="SBECmd over UsrClass.dat and NTUSER.DAT: folders each user browsed, including removable and network locations.",
                endpoint="shellbags-index",
            )
        )

    if persistence_check_sources(metadata):
        checks_status = _status(metadata, "persistence_sniper_status")
        checks_count = int(metadata.get("persistence_sniper_records_indexed") or 0)
        steps.append(
            _step(
                "persistence_checks",
                "Persistence checks",
                category="persistence",
                status="completed" if checks_count > 0 or checks_status in {"completed", "no_data"} else checks_status if checks_status in ACTIVE_STATUSES else "ready",
                reason="PyrsistenceSniper over the Windows or Linux system folder: 166 persistence checks, signer of the file each one runs, change time from evidence a copy cannot rewrite.",
                endpoint="persistence-checks-index",
            )
        )

    steps.append(_step("motw", "MOTW / Zone.Identifier", category="downloaded_files", status="derived", reason="Derived from indexed MFT ADS and Sysmon Event ID 15; no separate parser run is required."))
    steps.append(_step("startup_persistence", "Startup & Persistence", category="derived", status="derived", reason="Derived view from scheduled tasks, services, registry events, Defender config and command evidence."))

    excluded.extend(
        [
            {"name": "Sigma rules", "reason": "Run selected rules or Sigma Smoke after indexing."},
            {"name": "Reports", "reason": "Generate after findings and reviewed evidence exist."},
            {"name": "EZ advanced rebuilds", "reason": "Advanced comparison backends; not default indexing."},
        ]
    )

    if profile_name == "advanced_custom":
        for item in steps:
            if item["id"] in {"mft_full", "user_activity", "defender", "srum", "shellbags", "usn_journal", "persistence_checks"}:
                item["status"] = "advanced_available" if item["status"] == "ready" else item["status"]
        excluded = [{"name": "Automatic execution", "reason": "Advanced custom exposes individual actions instead of running a bundle."}]

    runnable_steps = [item for item in steps if item.get("status") == "ready" and item.get("endpoint")]
    core_supported_candidates = _supported_discovery_candidate_count(metadata)
    core_ready = core_status == "ready" and core_supported_candidates > 0
    run_id = str(metadata.get("current_ingest_run_id") or metadata.get("latest_ingest_run_id") or "").strip()
    has_runs = any(isinstance(item, dict) for item in metadata.get("ingest_runs") or [])
    planned_not_started = (
        not active
        and indexed_docs <= 0
        and core_supported_candidates > 0
        and not run_id
        and not has_runs
    )
    return {
        "profile": profile_name,
        "label": {
            "recommended": "Recommended indexing",
            "fast": "Fast indexing",
            "advanced_custom": "Advanced custom",
        }[profile_name],
        "primary_cta": "Index evidence for investigation",
        "subcopy": "Recommended: indexes event logs, filesystem, user activity, Defender, downloaded-file evidence and core artifacts. Rules and reports are run later.",
        "steps": steps,
        "excluded": excluded,
        "runnable_steps": runnable_steps,
        "active": active,
        "active_job": active_job,
        "state": "planned_not_started" if planned_not_started else "active" if active else "ready",
        "status_reason": "Indexing plan prepared; no parser run has been started." if planned_not_started else "",
        "requires_user_action": bool(
            not active
            and str(metadata.get("current_phase") or metadata.get("phase") or "").strip().lower() in {"waiting_selection", "selection_pending"}
            and core_supported_candidates > 0
        ),
        "supported_candidate_count": core_supported_candidates,
        "can_run": not active and profile_name != "advanced_custom" and (bool(runnable_steps) or core_ready),
    }


def close_indexing_plan_job(metadata: dict[str, Any], *, step_id: str, status: str) -> dict[str, Any]:
    """Mark a queued on-demand indexing-plan step (mft_full, mft_summary,
    user_activity, defender) terminal inside metadata["indexing_plan_run"],
    and close the whole plan run once every step it queued is terminal.

    evidence_has_active_indexing() checks indexing_plan_run.status/queued_jobs
    BEFORE it falls back to the individual per-step status fields (mft_full_status,
    etc.) -- so without this, a plan run that queued an on-demand step stays
    "queued" forever once that step finishes, and the evidence looks stuck
    "Processing" no matter what Evidence.ingest_status says. Each on-demand
    task's own metadata-update helper calls this alongside its own status
    write so both close together, in the same merge/commit.

    step_id/run_id in queued_jobs come from the RQ enqueue call
    (_enqueue_indexing_plan_steps), not from the run_id the task itself
    generates internally -- those are different id namespaces, so this
    matches on step_id only.
    """
    plan_run = dict(metadata.get("indexing_plan_run") or {})
    if not plan_run:
        return metadata
    queued_jobs = [dict(item) for item in (plan_run.get("queued_jobs") or []) if isinstance(item, dict)]
    matched = False
    for job in queued_jobs:
        if str(job.get("step_id") or "") == step_id:
            job["status"] = status
            matched = True
    if not matched:
        return metadata
    plan_run["queued_jobs"] = queued_jobs
    still_active = any(str(job.get("status") or "").strip().lower() in ACTIVE_STATUSES for job in queued_jobs)
    if not still_active:
        any_failed = any(str(job.get("status") or "").strip().lower() in {"failed", "timed_out", "timeout"} for job in queued_jobs)
        plan_run["status"] = "completed_with_errors" if any_failed else "completed"
        plan_run["updated_at"] = datetime.now(UTC).isoformat()
    metadata["indexing_plan_run"] = plan_run
    return metadata


def create_indexing_plan_run(plan: dict[str, Any], queued_jobs: list[dict[str, Any]]) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    run_id = str(uuid4())
    queued_by_step = {str(item.get("step_id")): item for item in queued_jobs}
    steps: list[dict[str, Any]] = []
    for step in list(plan.get("steps") or []):
        item = dict(step)
        queued = queued_by_step.get(str(item.get("id")))
        if queued:
            item["status"] = "queued"
            item["run_id"] = queued.get("run_id")
        steps.append(item)
    terminal = not queued_jobs
    return {
        "run_id": run_id,
        "profile": plan.get("profile"),
        "status": "completed" if terminal else "queued",
        "created_at": now,
        "updated_at": now,
        "steps": steps,
        "excluded": list(plan.get("excluded") or []),
        "queued_jobs": queued_jobs,
    }


def _evtx_sources(metadata: dict[str, Any]) -> list[str]:
    return [path for path in _discovered_source_paths(metadata) if path.endswith(".evtx")]


# Each follow-up step and whether the evidence holds what it reads: a step
# with nothing to read is not started for it.
_FOLLOW_UP_SOURCES = {
    "user_activity": user_hive_candidates,
    "shellbags": user_hive_candidates,
    "srum": srum_source_candidates,
    "usn_journal": usn_journal_candidates,
    "defender": _evtx_sources,
    "persistence_checks": persistence_check_sources,
}


def automatic_follow_up_steps(metadata: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Recommended steps started on their own once the core ingest of an
    evidence is done: the light ones (user activity from the hives,
    Shellbags, SRUM, Defender) whose sources the evidence holds and that
    have not run yet. Heavy steps (Full MFT) stay on demand, and so does
    everything in usable-search mode, which is chosen to get results fast."""
    from app.services.usable_ingest import USABLE_INGEST_MODE, normalize_ingest_mode

    metadata = dict(metadata or {})
    if normalize_ingest_mode(metadata.get("ingest_mode")) == USABLE_INGEST_MODE:
        return []
    plan = build_indexing_plan(profile="recommended", metadata=metadata, indexed_docs=1)
    steps: list[dict[str, Any]] = []
    for step in plan["runnable_steps"]:
        has_source = _FOLLOW_UP_SOURCES.get(str(step.get("id")))
        if step.get("heavy") or has_source is None or not has_source(metadata):
            continue
        steps.append(step)
    return steps

