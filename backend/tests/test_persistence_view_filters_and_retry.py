"""Startup & Persistence honours Search's evidence, parser and risk filters; single-artifact retries
are offered only for parsers the retry worker runs; long delete-by-query responses are readable."""

from __future__ import annotations

import http.client

from app.models.artifact import Artifact
from app.models.evidence import Evidence, EvidenceType, IngestStatus
from app.services import startup_persistence
from app.services.problematic_artifacts import build_problematic_artifacts_report


class _Db:
    pass


def _check_row(evidence_id: str, name: str, severity: str = "HIGH") -> dict:
    return {
        "id": f"{evidence_id}-{name}",
        "@timestamp": "2024-03-22T11:00:00Z",
        "evidence_id": evidence_id,
        "host": {"name": "HOSTA"},
        "artifact": {"type": "persistence_sniper", "parser": "pyrsistencesniper"},
        "event": {"message": name},
        "persistence": {
            "name": name,
            "command": rf"C:\Users\Public\{name}.exe",
            "path": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            "detail": {"check_id": "run_keys", "severity": severity},
        },
    }


def _install(monkeypatch, rows: list[dict], seen: list[dict]) -> None:
    def fake_search(_case_id, params, **_kwargs):
        seen.append(params)
        wanted = params.get("evidence_id")
        kept = [row for row in rows if "persistence_sniper" in (params.get("artifact_type") or []) and (not wanted or row["evidence_id"] == wanted)]
        return len(kept), kept, [], {}

    monkeypatch.setattr(startup_persistence, "search_events_v2", fake_search)
    monkeypatch.setattr(
        startup_persistence,
        "get_command_history",
        lambda *_args, **_kwargs: {"items": [{"command": "schtasks /create /tn Other /tr C:\\x.exe", "evidence_id": "ev-other", "host": "HOSTA"}]},
    )
    monkeypatch.setattr(startup_persistence, "_memory_inventory_items", lambda *_args, **_kwargs: [])


def test_evidence_filter_reaches_the_search_and_drops_other_evidence(monkeypatch):
    seen: list[dict] = []
    _install(monkeypatch, [_check_row("ev-1", "alpha"), _check_row("ev-2", "beta")], seen)

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"evidence_id": ["ev-1"], "q": "schtasks"})

    assert {item["evidence_id"] for item in result["items"]} == {"ev-1"}
    assert all(params.get("evidence_id") == "ev-1" for params in seen)


def test_parser_filter_is_passed_on_and_excludes_non_parser_sources(monkeypatch):
    seen: list[dict] = []
    _install(monkeypatch, [_check_row("ev-1", "alpha")], seen)

    result = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"parser": ["pyrsistencesniper"], "q": "schtasks"})

    assert all(params.get("parser") == ["pyrsistencesniper"] for params in seen)
    # Command history is not parser output, so the parser filter leaves it out.
    assert all(item["source_artifact"] != "command_history" for item in result["items"])


def test_risk_max_bounds_the_listed_items(monkeypatch):
    seen: list[dict] = []
    _install(monkeypatch, [_check_row("ev-1", "alpha", "HIGH")], seen)

    unbounded = startup_persistence.list_startup_persistence_items(_Db(), "case-1", {})
    score = unbounded["items"][0]["risk_score"]

    assert startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"risk_max": score})["items"]
    assert startup_persistence.list_startup_persistence_items(_Db(), "case-1", {"risk_max": score - 1})["items"] == []


def test_route_accepts_evidence_parser_and_risk_max(monkeypatch):
    from fastapi.testclient import TestClient

    from app.api import routes_persistence
    from app.main import app

    captured: dict = {}

    def fake_list(_db, case_id, params):
        captured.update(params)
        return {"case_id": case_id, "total": 0, "page": 1, "page_size": 50, "total_pages": 0, "items": [], "summary": {}, "warnings": [], "wmi_status": "not_present"}

    monkeypatch.setattr(routes_persistence, "list_startup_persistence_items", fake_list)
    response = TestClient(app).get("/api/cases/case-1/startup-persistence?evidence_id=ev-1&parser=pyrsistencesniper&risk_min=30&risk_max=49")

    assert response.status_code == 200
    assert captured["evidence_id"] == ["ev-1"]
    assert captured["parser"] == ["pyrsistencesniper"]
    assert captured["risk_min"] == 30
    assert captured["risk_max"] == 49


def _failed_row(parser: str, artifact_type: str, source_path: str) -> Artifact:
    return Artifact(
        id=f"artifact-{parser}",
        evidence_id="evidence-1",
        case_id="case-1",
        name=source_path.rsplit("/", 1)[-1],
        source_path=source_path,
        artifact_type=artifact_type,
        parser=parser,
        status="failed",
        record_count=0,
    )


def test_failed_artifacts_are_retryable_only_for_parsers_the_retry_runs():
    evidence = Evidence(
        id="evidence-1",
        case_id="case-1",
        original_filename="collection.zip",
        stored_path="/tmp/collection.zip",
        evidence_type=EvidenceType.velociraptor_zip,
        sha256="00",
        size_bytes=1,
        ingest_status=IngestStatus.completed_with_errors,
        metadata_json={},
        error_log={},
    )
    rows = [
        _failed_row("evtx_raw", "windows_event", "Windows/System32/winevt/Logs/Application.evtx"),
        _failed_row("velociraptor_json", "velociraptor_result", "results/Generic.Example.json"),
    ]

    report = build_problematic_artifacts_report(evidence, {"artifacts": [], "errors": []}, artifact_id_by_key={}, artifact_rows=rows)
    retryable = {item["parser"]: item["retryable"] for item in report["items"]}

    assert retryable == {"evtx_raw": True, "velociraptor_json": False}


def test_responses_with_many_headers_are_accepted():
    import app.core.opensearch as opensearch_module

    # One TASK_RESOURCE_USAGE header per 1,000 documents: a delete of a few million must still parse.
    assert http.client._MAXHEADERS >= opensearch_module.MAX_RESPONSE_HEADERS >= 10_000  # noqa: SLF001
