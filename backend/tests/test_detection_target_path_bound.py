"""A target_path longer than the column no longer makes the detection insert fail.

A service ImagePath holding an encoded PowerShell payload is easily longer than 2,048 characters.
PostgreSQL then rejected the INSERT and the whole batch of detections for that artifact or rule was
lost (seen on the hayabusa sample many-events-system.evtx)."""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.detections import TARGET_PATH_MAX_LENGTH, bounded_target_path, create_detection_if_missing, create_detections_bulk_if_missing
from app.models.case import Case
from app.models.detection_result import DetectionResult

CASE_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
LONG_PATH = "%COMSPEC% /b /c start /b /min powershell -nop -w hidden -encodedcommand " + "A" * 5000


def _session():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)()
    db.add(Case(id=CASE_ID, name="Case"))
    db.commit()
    return db


def _payload(fingerprint: str, target_path: str) -> dict:
    return {
        "case_id": CASE_ID,
        "engine": "sigma",
        "rule_name": "Suspicious Service Installation",
        "target_type": "event",
        "target_path": target_path,
        "dedup_fingerprint": fingerprint,
        "raw": {"source": "test"},
    }


def test_short_values_are_left_alone() -> None:
    assert bounded_target_path("C:\\Windows\\PSEXESVC.exe", {"a": 1}) == ("C:\\Windows\\PSEXESVC.exe", {"a": 1})
    assert bounded_target_path(None, None) == (None, None)


def test_bulk_insert_keeps_the_column_bounded_and_the_full_value_in_raw() -> None:
    db = _session()
    result = create_detections_bulk_if_missing(db, case_id=CASE_ID, detection_payloads=[_payload("fp-long", LONG_PATH), _payload("fp-short", "C:\\x.exe")])
    assert result["created_count"] == 2
    long_row = db.query(DetectionResult).filter(DetectionResult.dedup_fingerprint == "fp-long").one()
    assert long_row.target_path == LONG_PATH[:TARGET_PATH_MAX_LENGTH]
    assert long_row.raw["target_path_full"] == LONG_PATH and long_row.raw["target_path_truncated"] is True
    assert long_row.raw["source"] == "test"
    assert db.query(DetectionResult).filter(DetectionResult.dedup_fingerprint == "fp-short").one().raw == {"source": "test"}


def test_single_insert_is_bounded_and_still_deduplicates_on_the_stored_value() -> None:
    db = _session()
    kwargs = dict(
        case_id=CASE_ID, evidence_id=None, artifact_id=None, rule_id=None, rule_set_id=None, engine="builtin", source_engine=None,
        rule_name="Service ImagePath in suspicious path", severity="medium", confidence=None, event_id=None, event_index=None,
        opensearch_id=None, target_type="file", target_path=LONG_PATH, message="m", raw=None,
    )
    first, created = create_detection_if_missing(db, **kwargs)
    assert created and first.target_path == LONG_PATH[:TARGET_PATH_MAX_LENGTH] and first.raw["target_path_full"] == LONG_PATH
    again, created_again = create_detection_if_missing(db, **kwargs)
    assert not created_again and again.id == first.id
