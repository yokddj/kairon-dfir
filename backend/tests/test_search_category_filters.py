"""A category or type filter returns only its records: user-activity subtypes and findings."""

from app.services import search_service
from app.services.search_service import _artifact_type_clause


def test_subtype_matches_recmd_user_activity_of_its_parser_only():
    clause = _artifact_type_clause(["userassist"])
    should = clause["bool"]["should"]
    assert {"terms": {"artifact.type": ["userassist"]}} in should
    recmd = next(item for item in should if "bool" in item)["bool"]["filter"]
    assert {"term": {"artifact.type": "user_activity"}} in recmd
    assert {"terms": {"artifact.parser": ["userassist_registry"]}} in recmd


def test_umbrella_type_keeps_every_user_activity_record():
    clause = _artifact_type_clause(["user_activity"])
    assert "user_activity" in clause["terms"]["artifact.type"]
    assert "userassist" in clause["terms"]["artifact.type"]


def test_plain_types_stay_a_terms_filter():
    assert _artifact_type_clause(["prefetch", "amcache"]) == {"terms": {"artifact.type": ["amcache", "prefetch"]}}
    assert _artifact_type_clause([]) is None


def test_event_filters_use_the_clause():
    filters = search_service._build_event_filters("case-1", {"artifact_type": ["prefetch", "userassist"]})
    assert any("bool" in item and "should" in item["bool"] for item in filters)
    assert not any(item.get("terms", {}).get("artifact.type") and "user_activity" in item["terms"]["artifact.type"] for item in filters)


class _Enum:
    def __init__(self, value):
        self.value = value


class _Finding:
    evidence_id = None
    severity = _Enum("high")
    status = _Enum("open")
    confidence = "high"
    finding_type = "manual"
    risk_score = 50
    time_start = None
    created_at = None


def test_findings_stay_out_of_a_typed_search():
    matched, _ = search_service._match_finding(_Finding(), {"artifact_type": ["prefetch"]}, "", case_id="case-1")
    assert matched is False


def test_memory_timelines_are_labelled_memory():
    def result(artifact_type):
        hit = {"_id": "x", "_source": {"artifact": {"type": artifact_type}, "event": {"message": "m"}, "host": {"name": "h"}}}
        return search_service._format_event_result(hit)

    assert result("memprocfs_ntfs")["source_category"] == "Memory"
    assert result("memory_process")["source_category"] == "Memory"
    assert "source_category" not in result("prefetch")
