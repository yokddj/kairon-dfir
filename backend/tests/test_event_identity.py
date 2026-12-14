from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.detections import create_detection_if_missing
from app.ingest.fingerprints import apply_event_fingerprint, compute_event_fingerprint
from app.models.case import Case
from app.models.detection_result import DetectionResult
from app.models.evidence import Evidence, EvidenceType
from app.models.timeline_bookmark import TimelineBookmark
from app.services import reconciliation


CASE_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
EVIDENCE_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
RULE_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


def _session():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)
    return Session()


def _evtx_event(event_id: str = "evt-1", record_id: int = 101, *, risk_score: int = 80, source_file: str = "/srv/app/evidence/case-1/ev-1/extracted/Windows/System32/winevt/Logs/Security.evtx") -> dict:
    return {
        "event_id": event_id,
        "case_id": CASE_ID,
        "evidence_id": EVIDENCE_ID,
        "source_file": source_file,
        "@timestamp": "2026-05-20T08:00:00Z",
        "risk_score": risk_score,
        "artifact": {"type": "evtx_raw", "parser": "native_evtx"},
        "event": {"type": "process_start"},
        "windows": {
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "event_id": 4688,
            "event_record_id": record_id,
        },
        "process": {"name": "powershell.exe", "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"},
    }


def _fake_scope(events: list[dict]):
    """Stands in for reconciliation._event_scope: the given events of the
    evidence whose `field` is one of `values`."""
    calls: list[tuple[str, list[str]]] = []

    def scope(case_id, evidence_id, field, values):
        wanted = {str(value) for value in values}
        calls.append((field, sorted(wanted)))
        return [event for event in events if str(event.get(field) or "") in wanted]

    scope.calls = calls  # type: ignore[attr-defined]
    return scope


def _patch_lookups(monkeypatch, events: list[dict]):
    scope = _fake_scope(events)
    monkeypatch.setattr(reconciliation, "_event_scope", scope)
    monkeypatch.setattr(
        reconciliation,
        "_identity_stats",
        lambda case_id, evidence_id: {"event_count": len(events), "events_with_stable_id": len(events), "docs_with_stable_id": len(events), "best_effort_count": 0, "by_artifact_type": {}, "collision_count": 0, "collisions": []},
    )
    return scope


def test_stable_event_id_is_deterministic_across_event_id_and_risk_changes() -> None:
    first = _evtx_event(event_id="evt-1", risk_score=20, source_file="/mnt/one/case-1/ev-1/extracted/Security.evtx")
    second = _evtx_event(event_id="evt-2", risk_score=95, source_file="/mnt/two/case-1/ev-1/extracted/Security.evtx")

    first_fp = compute_event_fingerprint(first)
    second_fp = compute_event_fingerprint(second)

    assert first_fp.stable_event_id == second_fp.stable_event_id
    assert first_fp.best_effort is False


def test_stable_event_id_changes_when_record_locator_changes() -> None:
    first = compute_event_fingerprint(_evtx_event(record_id=101))
    second = compute_event_fingerprint(_evtx_event(record_id=102))

    assert first.stable_event_id != second.stable_event_id


def test_best_effort_fingerprint_marks_data_quality() -> None:
    document = {
        "event_id": "evt-1",
        "case_id": "case-1",
        "evidence_id": "ev-1",
        "artifact": {"type": "generic", "parser": "csv"},
        "event": {"type": "observed"},
        "@timestamp": "2026-05-20T08:00:00Z",
        "raw_summary": "generic row",
    }
    apply_event_fingerprint(document)

    assert document["stable_event_id"]
    assert "fingerprint_best_effort" in document["data_quality"]


def test_reconciliation_remaps_bookmark_and_revives_stale_detection(monkeypatch) -> None:
    db = _session()
    case = Case(id=CASE_ID, name="Case")
    evidence = Evidence(
        id=EVIDENCE_ID,
        case_id=CASE_ID,
        original_filename="sample.zip",
        stored_path="/tmp/sample.zip",
        sha256="00",
        size_bytes=1,
        evidence_type=EvidenceType.unknown,
        metadata_json={},
    )
    db.add(case)
    db.add(evidence)
    db.commit()

    old_event = apply_event_fingerprint(_evtx_event(event_id="old-evt"))
    stable_id = old_event["stable_event_id"]
    bookmark = TimelineBookmark(
        case_id=CASE_ID,
        event_id="old-evt",
        stable_event_id=stable_id,
        title="Key event",
        timestamp=datetime(2026, 5, 20, 8, 0, tzinfo=UTC),
        remap_status="current",
    )
    db.add(bookmark)
    detection, created = create_detection_if_missing(
        db,
        case_id=CASE_ID,
        evidence_id=EVIDENCE_ID,
        artifact_id=None,
        rule_id=RULE_ID,
        rule_set_id=None,
        engine="sigma",
        source_engine="sigma",
        rule_name="Encoded PowerShell",
        severity="high",
        confidence=0.9,
        event_id="old-evt",
        event_index="idx",
        opensearch_id="old-evt",
        target_type="event",
        target_path=r"C:\Users\user01\Downloads\payload.exe",
        message="match",
        matched_at="2026-05-20T08:00:00Z",
        matched_stable_event_id=stable_id,
        dedup_fingerprint="fp-1",
        commit=True,
    )
    assert created is True
    detection.status = "stale"
    evidence.metadata_json = {"reconciliation_baseline": {"detection_status_by_fingerprint": {"fp-1": {"status": "dismissed", "analyst_note": "keep"}}}}
    db.commit()

    new_event = apply_event_fingerprint(_evtx_event(event_id="new-evt"))
    assert new_event["stable_event_id"] == stable_id

    _patch_lookups(monkeypatch, [{"id": "new-evt", **new_event}])
    result = reconciliation.reconcile_reprocessed_evidence(db, evidence)

    db.refresh(bookmark)
    db.refresh(detection)
    assert bookmark.event_id == "new-evt"
    assert bookmark.remap_status in {"remapped", "current"}
    assert detection.event_id == "new-evt"
    assert detection.status == "dismissed"
    assert result["reconciliation_report"]["detections_matched_existing"] >= 1


def _builtin(db, *, rule: str, event_id: str, stable_id: str, fingerprint: str, status: str) -> DetectionResult:
    detection, _created = create_detection_if_missing(
        db, case_id=CASE_ID, evidence_id=EVIDENCE_ID, artifact_id=None, rule_id=None, rule_set_id=None,
        engine="builtin", source_engine="builtin", rule_name=rule, severity="info", confidence=0.5,
        event_id=event_id, event_index="idx", opensearch_id=event_id, target_type="event", target_path=None,
        message="match", matched_at="2026-05-20T08:00:00Z", matched_stable_event_id=stable_id,
        dedup_fingerprint=fingerprint, commit=True,
    )
    detection.status = status
    db.commit()
    return detection


def test_reprocess_does_not_revive_builtin_detections_the_new_run_replaced_or_dropped(monkeypatch) -> None:
    """Built-in rules run again at every ingest: an old detection is never brought back next to its
    new twin (which inherits the analyst's status), nor for a rule that no longer fires."""
    db = _session()
    db.add(Case(id=CASE_ID, name="Case"))
    evidence = Evidence(id=EVIDENCE_ID, case_id=CASE_ID, original_filename="s.zip", stored_path="/tmp/s.zip", sha256="00", size_bytes=1, evidence_type=EvidenceType.unknown, metadata_json={})
    db.add(evidence)
    db.commit()
    kept = apply_event_fingerprint(_evtx_event(event_id="old-1", record_id=1))
    dropped = apply_event_fingerprint(_evtx_event(event_id="old-2", record_id=2))
    old_kept = _builtin(db, rule="Built-in: Executable Downloaded", event_id="old-1", stable_id=kept["stable_event_id"], fingerprint="old-fp-1", status="stale")
    old_dropped = _builtin(db, rule="Built-in: Download To Suspicious Path", event_id="old-2", stable_id=dropped["stable_event_id"], fingerprint="old-fp-2", status="stale")
    twin = _builtin(db, rule="Built-in: Executable Downloaded", event_id="new-1", stable_id=kept["stable_event_id"], fingerprint="new-fp-1", status="new")
    evidence.metadata_json = {"reconciliation_baseline": {"detection_status_by_fingerprint": {"old-fp-1": {"status": "dismissed"}, "old-fp-2": {"status": "new"}}}}
    db.commit()

    _patch_lookups(monkeypatch, [{"id": "new-1", **kept}, {"id": "new-2", **dropped}])
    reconciliation.reconcile_reprocessed_evidence(db, evidence)

    for row in (old_kept, old_dropped, twin):
        db.refresh(row)
    assert old_kept.status == "stale"
    assert old_dropped.status == "stale"
    assert twin.status == "dismissed"


def test_reprocess_revival_of_builtin_detection_is_saved(monkeypatch) -> None:
    """A rule matching again an event whose detection a reprocess archived brings that detection
    back in place, and that must be committed even when nothing new was created."""
    from app.workers import tasks

    monkeypatch.setattr(tasks.settings, "auto_create_heuristic_detections", True)
    db = _session()
    db.add(Case(id=CASE_ID, name="Case"))
    db.add(Evidence(id=EVIDENCE_ID, case_id=CASE_ID, original_filename="s.zip", stored_path="/tmp/s.zip", sha256="00", size_bytes=1, evidence_type=EvidenceType.unknown, metadata_json={}))
    db.commit()
    document = {
        "event_id": "evt-1", "stable_event_id": "stable-1", "@timestamp": "2026-01-01T00:00:00Z",
        "event": {"type": "shell_history", "severity": "high"}, "tags": ["suspicious_command", "command_tradecraft", "encoded_command", "obfuscation"],
        "suspicious_reasons": ["An encoded payload is decoded and piped into an interpreter"], "file": {}, "host": {"name": "h"},
    }
    assert tasks._create_builtin_detections_for_ids(db, case_id=CASE_ID, evidence_id=EVIDENCE_ID, artifact_id="a", documents=[document]) == 1
    detection = db.query(DetectionResult).one()
    detection.status = "stale"
    db.commit()

    assert tasks._create_builtin_detections_for_ids(db, case_id=CASE_ID, evidence_id=EVIDENCE_ID, artifact_id="a", documents=[document]) == 0
    db.rollback()
    db.refresh(detection)
    assert detection.status == "new"


def _evidence_session():
    db = _session()
    db.add(Case(id=CASE_ID, name="Case"))
    evidence = Evidence(id=EVIDENCE_ID, case_id=CASE_ID, original_filename="s.zip", stored_path="/tmp/s.zip", sha256="00", size_bytes=1, evidence_type=EvidenceType.unknown, metadata_json={})
    db.add(evidence)
    db.commit()
    return db, evidence


def test_reindex_without_rules_moves_kept_detections_to_the_new_event_ids(monkeypatch) -> None:
    """Usable search re-indexes without running the rules again: the previous
    detections are not archived, and each must follow its event to its new id."""
    db, evidence = _evidence_session()
    old_event = apply_event_fingerprint(_evtx_event(event_id="old-evt"))
    detection = _builtin(db, rule="Built-in: Encoded Payload Executed", event_id="old-evt", stable_id=old_event["stable_event_id"], fingerprint="fp-1", status="new")
    new_event = apply_event_fingerprint(_evtx_event(event_id="new-evt"))

    _patch_lookups(monkeypatch, [{"id": "new-evt", **new_event}])
    result = reconciliation.reconcile_reprocessed_evidence(db, evidence)

    db.refresh(detection)
    assert detection.status == "new"
    assert detection.event_id == "new-evt"
    assert detection.opensearch_id == "new-evt"
    assert result["reconciliation_report"]["detections_event_gone"] == 0


def test_reindex_marks_a_kept_detection_whose_event_is_gone(monkeypatch) -> None:
    db, evidence = _evidence_session()
    gone = apply_event_fingerprint(_evtx_event(event_id="old-1", record_id=1))
    promoted_event = apply_event_fingerprint(_evtx_event(event_id="old-2", record_id=2))
    detection = _builtin(db, rule="Built-in: Hidden Program In Staging Folder", event_id="old-1", stable_id=gone["stable_event_id"], fingerprint="fp-1", status="new")
    promoted = _builtin(db, rule="Built-in: Suspicious Persistence Entry", event_id="old-2", stable_id=promoted_event["stable_event_id"], fingerprint="fp-2", status="promoted_to_finding")

    _patch_lookups(monkeypatch, [])
    result = reconciliation.reconcile_reprocessed_evidence(db, evidence)

    db.refresh(detection)
    db.refresh(promoted)
    assert detection.status == "stale_event_link"
    assert detection.opensearch_id == "old-1"
    assert promoted.status == "promoted_to_finding"
    assert result["reconciliation_report"]["detections_event_gone"] == 1


def test_reconciliation_looks_up_only_the_events_something_points_to(monkeypatch) -> None:
    """The whole evidence is never read (it was capped at 100,000 events, so
    later events were never relinked): only the stable ids in use are queried."""
    db, evidence = _evidence_session()
    pointed = apply_event_fingerprint(_evtx_event(event_id="old-1", record_id=1))
    _builtin(db, rule="Built-in: Executable Downloaded", event_id="old-1", stable_id=pointed["stable_event_id"], fingerprint="fp-1", status="new")
    others = [{"id": f"e-{n}", **apply_event_fingerprint(_evtx_event(event_id=f"e-{n}", record_id=1000 + n))} for n in range(5)]

    scope = _patch_lookups(monkeypatch, [{"id": "new-1", **apply_event_fingerprint(_evtx_event(event_id="new-1", record_id=1))}, *others])
    reconciliation.reconcile_reprocessed_evidence(db, evidence)

    assert scope.calls == [("stable_event_id", [pointed["stable_event_id"]])]


def test_baseline_maps_old_event_ids_before_the_events_are_deleted(monkeypatch) -> None:
    db, evidence = _evidence_session()
    event = apply_event_fingerprint(_evtx_event(event_id="old-1"))
    db.add(TimelineBookmark(case_id=CASE_ID, event_id="old-1", stable_event_id=None, title="Key", timestamp=datetime(2026, 5, 20, 8, 0, tzinfo=UTC), remap_status="current"))
    detection = _builtin(db, rule="Built-in: Executable Downloaded", event_id="old-1", stable_id="", fingerprint="fp-1", status="new")
    detection.matched_stable_event_id = None
    db.commit()

    scope = _patch_lookups(monkeypatch, [{"id": "old-1", **event}])
    baseline = reconciliation.capture_reprocess_baseline(db, evidence)

    db.refresh(detection)
    assert scope.calls == [("event_id", ["old-1"])]
    assert baseline["old_event_id_to_stable_event_id"] == {"old-1": event["stable_event_id"]}
    assert detection.matched_stable_event_id == event["stable_event_id"]


def test_event_scope_queries_in_batches_without_a_cap(monkeypatch) -> None:
    queries: list[tuple[dict, int]] = []

    def fake_iter(case_id, query=None, batch_size=1000, max_docs=100000):
        queries.append((query, max_docs))
        return iter([])

    monkeypatch.setattr(reconciliation, "iter_case_events", fake_iter)
    reconciliation._event_scope(CASE_ID, EVIDENCE_ID, "stable_event_id", [f"s-{n}" for n in range(1200)])

    assert len(queries) == 3
    assert all(max_docs > 10_000_000 for _query, max_docs in queries)
    first_filter = queries[0][0]["bool"]["filter"]
    assert first_filter[0] == {"term": {"evidence_id": EVIDENCE_ID}}
    assert len(first_filter[1]["terms"]["stable_event_id"]) == 500


def _log_line(line_number: int | None, message: str, *, second: str = "2026-11-19T15:50:35+00:00") -> dict:
    event = {
        "event_id": f"evt-{line_number}-{abs(hash(message)) % 10_000}",
        "case_id": CASE_ID,
        "evidence_id": EVIDENCE_ID,
        "source_file": "[root]/private/var/log/install.log",
        "@timestamp": second,
        "artifact": {"type": "macos_logs", "parser": "macos_text_logs"},
        "event": {"type": "log_entry"},
        "message": message,
    }
    if line_number is not None:
        event["raw"] = {"line_number": line_number}
    return event


def test_log_lines_of_the_same_second_get_different_ids() -> None:
    """v1 gave every line of one log with the same second, type and host the
    same id: detections on two of them were deduplicated into one."""
    first = compute_event_fingerprint(_log_line(88345, "./postinstall: 'Info: Getting installed application locale'"))
    second = compute_event_fingerprint(_log_line(88346, "./postinstall: 'Info: The installed app language obtained [MUI].'"))
    assert first.stable_event_id != second.stable_event_id
    assert first.components["locator_type"] == "file_line"
    assert first.best_effort is False


def test_lines_without_a_line_number_are_told_apart_by_their_text() -> None:
    first = compute_event_fingerprint(_log_line(None, "sshd: Failed password for root"))
    second = compute_event_fingerprint(_log_line(None, "sshd: Failed password for admin"))
    again = compute_event_fingerprint(_log_line(None, "sshd: Failed password for root"))
    assert first.best_effort is True
    assert first.stable_event_id != second.stable_event_id
    assert first.stable_event_id == again.stable_event_id


def test_events_with_a_record_of_their_own_keep_their_id() -> None:
    """Only events with no locator change id in v2; an EVTX record does not."""
    result = compute_event_fingerprint(_evtx_event(event_id="evt-1"))
    assert result.components["locator_type"] == "evtx_record"
    assert "message_digest" not in result.components


def test_baseline_moves_links_to_the_id_the_event_will_have_once_reindexed(monkeypatch) -> None:
    """An event indexed with an older fingerprint gets a new stable id when
    re-indexed: the baseline computes it from the old event, so detections and
    bookmarks follow it instead of losing their link."""
    db, evidence = _evidence_session()
    event = _log_line(12, "zsh: echo payload | base64 -D | zsh")
    event["stable_event_id"] = "old-v1-id"  # as stored by the previous version
    detection = _builtin(db, rule="Built-in: Encoded Payload Executed", event_id=event["event_id"], stable_id="old-v1-id", fingerprint="fp-1", status="new")
    bookmark = TimelineBookmark(case_id=CASE_ID, event_id=event["event_id"], stable_event_id="old-v1-id", title="Key", timestamp=datetime(2026, 11, 19, 15, 50, tzinfo=UTC), remap_status="current")
    db.add(bookmark)
    db.commit()

    _patch_lookups(monkeypatch, [{"id": event["event_id"], **event}])
    baseline = reconciliation.capture_reprocess_baseline(db, evidence)

    expected = compute_event_fingerprint({key: value for key, value in event.items() if key != "stable_event_id"}).stable_event_id
    db.refresh(detection)
    db.refresh(bookmark)
    assert detection.matched_stable_event_id == expected
    assert bookmark.stable_event_id == expected
    assert baseline["bookmark_ids_in_evidence"] == [str(bookmark.id)]


def test_reprocessing_one_evidence_leaves_other_evidences_bookmarks_alone(monkeypatch) -> None:
    db, evidence = _evidence_session()
    own = apply_event_fingerprint(_evtx_event(event_id="own-old", record_id=1))
    own_bookmark = TimelineBookmark(case_id=CASE_ID, event_id="own-old", stable_event_id=own["stable_event_id"], title="Own", timestamp=datetime(2026, 5, 20, 8, 0, tzinfo=UTC), remap_status="current")
    gone_bookmark = TimelineBookmark(case_id=CASE_ID, event_id="gone-old", stable_event_id="gone-stable", title="Gone", timestamp=datetime(2026, 5, 20, 8, 0, tzinfo=UTC), remap_status="current")
    other_bookmark = TimelineBookmark(case_id=CASE_ID, event_id="other-evidence-evt", stable_event_id="other-stable", title="Other", timestamp=datetime(2026, 5, 20, 8, 0, tzinfo=UTC), remap_status="current")
    db.add_all([own_bookmark, gone_bookmark, other_bookmark])
    db.commit()
    evidence.metadata_json = {"reconciliation_baseline": {"bookmark_ids_in_evidence": [str(own_bookmark.id), str(gone_bookmark.id)]}}
    db.commit()

    new_own = apply_event_fingerprint(_evtx_event(event_id="own-new", record_id=1))
    _patch_lookups(monkeypatch, [{"id": "own-new", **new_own}])
    reconciliation.reconcile_reprocessed_evidence(db, evidence)

    for row in (own_bookmark, gone_bookmark, other_bookmark):
        db.refresh(row)
    assert own_bookmark.event_id == "own-new"
    assert own_bookmark.remap_status == "remapped"
    assert gone_bookmark.remap_status == "stale"
    assert other_bookmark.remap_status == "current"
    assert other_bookmark.event_id == "other-evidence-evt"


def test_evtxecmd_records_are_located_by_their_record_number() -> None:
    """EvtxECmd keeps the record number in windows.record_number; v1 missed it
    and fell back to a process locator shared by records of the same second."""
    def record(number: str) -> dict:
        return {
            "case_id": CASE_ID, "evidence_id": EVIDENCE_ID, "source_file": "many-events-system.evtx",
            "@timestamp": "2016-08-18T16:56:48.190328Z",
            "artifact": {"type": "windows_event", "parser": "evtxecmd_csv"},
            "event": {"type": "event_id_19"},
            "windows": {"event_id": 19, "channel": "System", "record_number": number},
            "process": {"entity_id": "security:a75962df"},
        }
    first, second = compute_event_fingerprint(record("1")), compute_event_fingerprint(record("2"))
    assert first.components["locator_type"] == "evtx_record"
    assert first.stable_event_id != second.stable_event_id


def test_log_messages_of_one_process_in_the_same_instant_get_different_ids() -> None:
    def message(text: str) -> dict:
        return {
            "case_id": CASE_ID, "evidence_id": EVIDENCE_ID, "source_file": "logdata.LiveData.tracev3",
            "@timestamp": "2026-11-28T08:27:01.044827Z",
            "artifact": {"type": "macos_ul_sessions", "parser": "unifiedlog_iterator"},
            "event": {"type": "log_entry"},
            "process": {"path": "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow", "pid": 421},
            "raw": {"message": text},
            "message": text,
        }
    first = compute_event_fingerprint(message("-[PersistentAppsSupport persistentAppTriggerStart] | enter"))
    second = compute_event_fingerprint(message("-[ApplicationManager continueLoginAfterDesktopReadyIsRegistered] | exiting"))
    assert first.components["locator_type"] == "process_start"
    assert first.stable_event_id != second.stable_event_id


def test_the_same_command_on_two_history_lines_gets_two_ids() -> None:
    def line(number: int) -> dict:
        return {
            "case_id": CASE_ID, "evidence_id": EVIDENCE_ID, "source_file": "[root]/Users/a/.zsh_history",
            "@timestamp": "2025-04-15T14:39:25Z",
            "artifact": {"type": "linux_shell_history", "parser": "shell_history"},
            "event": {"type": "command"},
            "process": {"command_line": "ls"},
            "raw": {"line_number": number, "command": "ls"},
            "message": "ls",
        }
    assert compute_event_fingerprint(line(1)).stable_event_id != compute_event_fingerprint(line(3)).stable_event_id
    assert compute_event_fingerprint(line(1)).stable_event_id == compute_event_fingerprint(line(1)).stable_event_id


def test_records_with_the_same_url_and_time_are_told_apart_by_position_or_visit() -> None:
    def media(line: int) -> dict:
        return {
            "case_id": CASE_ID, "evidence_id": EVIDENCE_ID, "source_file": "knowledgeC.db",
            "@timestamp": "2026-11-06T13:28:16Z",
            "artifact": {"type": "macos_knowledgec", "parser": "knowledgec"},
            "event": {"type": "media_usage"},
            "url": {"full": "https://www.youtube.com/watch?v=x"},
            "raw": {"line_number": line},
        }

    def visit(visit_id: int) -> dict:
        return {
            "case_id": CASE_ID, "evidence_id": EVIDENCE_ID, "source_file": "History",
            "@timestamp": "2026-08-03T20:02:19Z",
            "artifact": {"type": "browser", "parser": "sqlite_chromium"},
            "event": {"type": "visit"},
            "browser": {"url": "https://example.test/"},
            "raw": {"raw_visit_id": visit_id},
        }

    assert compute_event_fingerprint(media(235504)).stable_event_id != compute_event_fingerprint(media(235505)).stable_event_id
    assert compute_event_fingerprint(visit(53353)).components["locator_type"] == "url_time"
    assert compute_event_fingerprint(visit(53353)).stable_event_id != compute_event_fingerprint(visit(53354)).stable_event_id
