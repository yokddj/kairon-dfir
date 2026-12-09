"""Evidence that used to end with 0 records or stuck, with no word why.

A disk image with no operating system (a data disk) read nothing at all, and a collection holding
only SRUDB.dat was marked failed by recommended indexing before its SRUM step was queued.
"""
from __future__ import annotations

from types import SimpleNamespace

from app.api import routes_evidence
from app.disk_images.service import disk_image_without_os_note
from app.models.evidence import IngestStatus


def _volume(fs: str, readable: bool = True) -> SimpleNamespace:
    return SimpleNamespace(filesystem_type=fs, readable=readable)


def test_no_note_when_an_operating_system_was_found() -> None:
    assert disk_image_without_os_note([_volume("ntfs")], [SimpleNamespace(platform="windows")]) is None


def test_notes_for_images_without_an_operating_system() -> None:
    assert "No partition or file system" in disk_image_without_os_note([], [])
    assert "could be read" in disk_image_without_os_note([_volume("ntfs", readable=False)], [])
    data_disk = disk_image_without_os_note([_volume("ntfs")], [])
    assert "data disk" in data_disk and "$MFT" in data_disk and "Index the MFT" in data_disk
    other = disk_image_without_os_note([_volume("ext4"), _volume("fat32")], [])
    assert "are not NTFS" in other and "ext4" in other and "fat32" in other


def test_reason_names_what_the_collection_held() -> None:
    metadata = {"velociraptor_discovery": {"candidates": [{"display_name": "SRUDB.dat"}, {"display_name": "capture.pcap"}]}}
    assert routes_evidence._no_supported_artifacts_reason(metadata) == "Found 2 artifacts (SRUDB.dat, capture.pcap), but none that Kairon can parse yet."
    assert "3 files" in routes_evidence._no_supported_artifacts_reason({"total_zip_entries": 3})


def test_srum_only_collection_runs_its_steps_instead_of_failing(monkeypatch) -> None:
    queued_steps: list[str] = []

    def fake_enqueue(item, steps, *, force):
        queued_steps.extend(str(step["id"]) for step in steps)
        return [{"step_id": str(step["id"]), "run_id": f"run-{step['id']}", "status": "queued"} for step in steps]

    monkeypatch.setattr(routes_evidence, "_enqueue_indexing_plan_steps", fake_enqueue)
    monkeypatch.setattr(routes_evidence, "flag_modified", lambda *args, **kwargs: None)
    plan = {
        "profile": "recommended",
        "steps": [],
        "runnable_steps": [
            {"id": "defender", "name": "Defender", "status": "ready", "endpoint": "defender-evtx-index"},
            {"id": "srum", "name": "SRUM", "status": "ready", "endpoint": "srum-index"},
        ],
    }
    item = SimpleNamespace(id="ev-1", metadata_json={"current_phase": "waiting_selection"}, ingest_status=IngestStatus.pending, processed_at=None)
    db = SimpleNamespace(commit=lambda: None)
    result = routes_evidence._run_source_steps_without_core_ingest(db, item, plan, profile="recommended", force=False)
    assert result["accepted"] is True and result["core_ingest_skipped"] == "no_supported_artifacts"
    assert queued_steps == ["defender", "srum"]
    assert item.ingest_status == IngestStatus.completed
    assert item.metadata_json["current_phase"] == "completed"
    assert item.metadata_json["ingest_note"] == "Nothing in this collection is read by the core ingest; SRUM reads what it holds."
    assert "srum" in routes_evidence.SOURCE_BACKED_PLAN_STEPS and "defender" not in routes_evidence.SOURCE_BACKED_PLAN_STEPS
