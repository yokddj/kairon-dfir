"""What a reader of the Timeline, Search and Detections sees: launchd's job state machine stays off
the Timeline, a browser visit names its address, a detection on a program's log line names the
program and why. Synthetic data only."""
from __future__ import annotations

from app.ingest.artifact_normalizers import normalize_macos_row
from app.ingest.normalizer import base_document


def _launchd(message: str, severity: str | None = None) -> dict:
    row = {
        "artifact_family": "macos_logs", "artifact_type": "launchd_log", "event_action": "launchd_log_entry",
        "source_file": "[root]/private/var/log/com.apple.xpc.launchd/launchd.log", "timestamp": "2026-01-02T03:04:05Z",
        "message": message, "severity": severity,
    }
    base = base_document("c", "e", "a", row, {"artifact_type": "macos_logs"})
    return normalize_macos_row(base, row, source_path=row["source_file"], artifact_type="macos_logs")


def test_launchd_state_machine_lines_stay_off_the_timeline() -> None:
    for message in [
        "(gui/501/com.example.agent [812]) <Notice>: internal event: WILL_SPAWN, code = 0",
        "(gui/501/com.example.agent [812]) <Notice>: service state: running",
        "(pid/812 [Example Helper]) <Notice>: uncorking exec source upfront",
        "(gui/501/com.example.agent [812]) <Notice>: exited due to exit(0), ran for 12ms",
        "(gui/501/com.example.agent) <Notice>: xpcproxy spawned with pid 812",
        "(pid/812 [Example Helper]) <Notice>: created  [repeated 4 times until 03:04:09 UTC]",
    ]:
        assert _launchd(message)["event"]["timeline_include"] is False, message


def test_what_launchd_started_and_abnormal_exits_stay_on_it() -> None:
    for message in [
        "(gui/501 [100005]) <Notice>: Successfully spawned ExampleHelper[812] because ipc (mach)",
        "(gui/501/com.example.agent [812]) <Notice>: exited due to SIGKILL | sent by launchd[1], ran for 3ms",
        "(gui/501/com.example.agent [812]) <Notice>: exited due to exit(78), ran for 3ms",
    ]:
        assert _launchd(message)["event"].get("timeline_include") is not False, message
    # A warning or an error is never chatter.
    assert _launchd("(system/com.example [1]) <Error>: service state: running", "error")["event"].get("timeline_include") is not False


def test_search_summary_prefers_a_readable_message_to_the_column_dump() -> None:
    from app.services.search_service import _format_event_result

    hit = {"_id": "x", "_source": {
        "event": {"message": "Browser visit: https://example.org/page - Example page", "type": "browser_visit"},
        "raw_summary": "Browser=Safari | Profile=Default | URL=https://example.org/page | Title=Example page",
        "artifact": {"type": "browser"},
    }}
    assert _format_event_result(hit)["summary"] == "Browser visit: https://example.org/page - Example page"
    # A row whose column dump is all it has keeps it.
    hit["_source"]["event"] = {"type": "browser_visit"}
    assert _format_event_result(hit)["summary"].startswith("Browser=Safari")


def test_browser_visit_message_names_the_address() -> None:
    from app.ingest.browser.normalizer import _visit_message

    assert _visit_message({"full": "https://example.org/a?b=1", "domain": "example.org"}, "Example") == "Browser visit: https://example.org/a?b=1 - Example"
    assert _visit_message({"full": "https://example.org/", "domain": "example.org"}, None) == "Browser visit: https://example.org/"


def test_detection_on_a_program_log_line_names_the_program_and_why(monkeypatch) -> None:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core.database import Base
    from app.models.case import Case
    from app.models.detection_result import DetectionResult
    from app.models.evidence import Evidence, EvidenceType
    from app.workers import tasks

    monkeypatch.setattr(tasks.settings, "auto_create_heuristic_detections", True)
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine, expire_on_commit=False, future=True)()
    db.add(Case(id="00000000-0000-4000-8000-0000000000c1", name="Case"))
    db.add(Evidence(id="00000000-0000-4000-8000-0000000000e1", case_id="00000000-0000-4000-8000-0000000000c1", original_filename="s.zip", stored_path="/tmp/s.zip", sha256="00", size_bytes=1, evidence_type=EvidenceType.unknown, metadata_json={}))
    db.commit()
    document = {
        "event_id": "00000000-0000-4000-8000-000000000001", "stable_event_id": "s-1", "@timestamp": "2026-01-02T03:04:05Z",
        "event": {"type": "unified_log_entry", "severity": "high", "message": "Using rules location: /var/x"},
        "tags": ["hidden_program", "suspicious_path"], "file": {}, "process": {"path": "/private/tmp/.a1b2c3", "name": ".a1b2c3"},
        "suspicious_reasons": ["Program run from a hidden file in a temporary folder: /private/tmp/.a1b2c3"],
        "host": {"name": "Example-Mac.local"},
    }
    assert tasks._create_builtin_detections_for_ids(db, case_id="00000000-0000-4000-8000-0000000000c1", evidence_id="00000000-0000-4000-8000-0000000000e1", artifact_id=None, documents=[document]) == 1
    detection = db.query(DetectionResult).one()
    assert detection.target_path == "/private/tmp/.a1b2c3"
    assert detection.raw["match_reason"] == "Program run from a hidden file in a temporary folder: /private/tmp/.a1b2c3"


def test_lazily_normalized_rows_are_new_documents_at_every_read() -> None:
    """Why the ingest creates detections from the batch it indexed when an artifact's documents
    are normalized lazily (Unified Logs): a second read is a different document with another id."""
    import uuid

    from app.ingest.normalizer import NormalizedRows

    documents = NormalizedRows([{"m": 1}], lambda row: {"event_id": str(uuid.uuid4()), **row})
    assert documents[0:1][0]["event_id"] != documents[0:1][0]["event_id"]


def test_spawns_of_one_helper_fold_whatever_their_instance_uuid() -> None:
    from app.ingest.macos.logs import collapse_repeats

    rows = [
        {"timestamp": f"2026-01-02T03:04:{second:02d}Z", "message": f"(system/com.example.Helper.{uuid} [{500 + second}]) <Notice>: Successfully spawned Helper[{500 + second}] because ipc (mach)"}
        for second, uuid in enumerate(["35BC2E2D-D74D-47C1-B72E-57E5CBDD03E7", "328BC02C-9C6B-42FE-A454-5EF6A209A1B8", "c1cb145f-a4a5-4068-bb08-cf5baa2b7e4f"])
    ]
    folded = collapse_repeats(rows)
    assert len(folded) == 1 and folded[0]["repeat_count"] == 3
