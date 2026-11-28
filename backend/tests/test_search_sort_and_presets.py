"""Search sorts by any exact-value column, and predefined searches say what the case can answer."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.services import search_presets, search_service


def test_column_sort_goes_to_opensearch_with_missing_last() -> None:
    sort = search_service._event_sort("process.name:asc", has_query=False)
    assert sort[0] == {"process.name": {"order": "asc", "missing": "_last", "unmapped_type": "keyword"}}
    assert search_service._event_sort("risk_desc", has_query=False) == search_service.EVENT_SORTS["risk_desc"]


@pytest.mark.parametrize("sort", ["event.message:asc", "process.command_line:desc", "nonsense:asc"])
def test_free_text_and_unknown_columns_are_refused(sort: str) -> None:
    with pytest.raises(HTTPException) as error:
        search_service.search_case_v2(None, "case-1", search_service.build_search_v2_params(scope="events", sort=sort, page_size=10))
    assert error.value.status_code == 400


def test_mixed_rows_sort_by_column_and_keep_rows_without_it_last() -> None:
    rows = [
        {"id": "b", "timestamp": "2026-01-02", "raw": {"process": {"name": "b.exe"}}},
        {"id": "none", "timestamp": "2026-01-03", "raw": {}},
        {"id": "a", "timestamp": "2026-01-01", "raw": {"process": {"name": "A.exe"}}},
    ]
    assert [row["id"] for row in search_service._sort_mixed_items(rows, "process.name:asc")] == ["a", "b", "none"]
    assert [row["id"] for row in search_service._sort_mixed_items(rows, "process.name:desc")] == ["b", "a", "none"]
    numbers = [{"id": str(value), "raw": {"windows": {"event_id": value}}} for value in (4625, 104, 4688)]
    assert [row["id"] for row in search_service._sort_mixed_items(numbers, "windows.event_id:asc")] == ["104", "4625", "4688"]


class _FakeQuery:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, *args, **kwargs):
        return self

    def all(self):
        return self.rows


class _FakeDb:
    def __init__(self, evidences):
        self.evidences = evidences

    def query(self, model):
        return _FakeQuery(self.evidences)


def _presets(monkeypatch: pytest.MonkeyPatch, *, artifact_types: set[str], event_types: set[str] = frozenset(), memory: set[str] = frozenset(), evidences=()):
    def fake_terms(client, index, fields, size=500, include=None):
        if fields == ["artifact.type"]:
            return dict.fromkeys(artifact_types, 1)
        if fields == ["event.type"]:
            return dict.fromkeys(event_types, 1)
        return {}

    monkeypatch.setattr(search_presets, "get_opensearch_client", lambda: object())
    monkeypatch.setattr(search_presets, "_terms", fake_terms)
    monkeypatch.setattr(search_presets, "_memory_families", lambda client, case_id: dict.fromkeys(memory, 3))
    result = search_presets.case_presets(_FakeDb(list(evidences)), "case-1")
    return result, {item["id"]: item for item in result["items"]}


def test_presets_follow_what_the_case_collected(monkeypatch: pytest.MonkeyPatch) -> None:
    disk = SimpleNamespace(effective_platform="linux", evidence_type="uac_collection")
    result, items = _presets(monkeypatch, artifact_types={"linux_auth", "linux_shell_history"}, event_types={"login_success"}, evidences=[disk])
    assert result["platforms"] == ["linux"] and result["sources"] == ["disk"]
    assert items["shell_history"]["available"] and items["linux_logins"]["available"]
    assert items["services"] == items["services"] | {"available": False, "reason": "Not collected in this case"}
    assert items["mem_processes"]["reason"] == "Needs a memory image in this case"


def test_memory_presets_search_memory_and_need_the_family(monkeypatch: pytest.MonkeyPatch) -> None:
    image = SimpleNamespace(effective_platform="windows", evidence_type="memory_dump")
    result, items = _presets(monkeypatch, artifact_types=set(), memory={"processes"}, evidences=[image])
    assert result["sources"] == ["memory"] and result["memory_families"] == {"processes": 3}
    assert items["mem_processes"]["available"]
    assert items["mem_processes"]["params"] == {"scope": "all", "source_category": "Memory", "artifact_type": ["processes"]}
    assert items["mem_network"]["reason"] == "Not extracted from the memory image yet"
    assert items["browser_history"]["reason"] == "Needs disk evidence"


def test_every_preset_is_well_formed() -> None:
    ids = [preset["id"] for preset in search_presets.PRESETS]
    assert len(ids) == len(set(ids))
    for preset in search_presets.PRESETS:
        assert preset["os"] and set(preset["os"]) <= {"windows", "linux", "macos"}
        assert preset["source"] in {"disk", "memory"}
        assert preset["params"].get("scope") in {"events", "findings", "all"}
        if preset["source"] == "memory":
            assert set(preset["needs"]["memory_family"]) <= set(search_presets.FAMILY_SPECS)


def test_rare_values_are_asked_for_by_name() -> None:
    """A type with one record must count even when the case has hundreds of commoner ones."""
    calls = []

    class Client:
        def search(self, index, body, ignore_unavailable):
            calls.append(body["aggs"]["values"]["terms"])
            return {"aggregations": {"values": {"buckets": [{"key": "file_downloaded", "doc_count": 1}]}}}

    assert search_presets._terms(Client(), "idx", ["event.type"], include=["file_downloaded", "logon_success"]) == {"file_downloaded": 1}
    assert calls == [{"field": "event.type", "size": 2, "include": ["file_downloaded", "logon_success"]}]
