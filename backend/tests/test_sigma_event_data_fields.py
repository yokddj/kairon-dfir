"""Windows Sigma fields read from the event's own EventData values.

About 330 SigmaHQ Windows rules name a field Kairon has no field of its own for (LogonType,
PipeName, TargetImage, RelativeTargetName...). The EVTX parsers keep those values under
windows.event_data with the same names, which is not indexed field by field but is in every
record read back: the in-memory test reads it there, and the candidate query reaches the short
ones through search_text.
"""

from __future__ import annotations

from app.ingest.normalization.event_data_search import EVENT_DATA_MAX_VALUE_CHARS, EVENT_DATA_PLACEHOLDERS, windows_event_data_search_values
from app.rules_engine.sigma import (
    EVENT_DATA_SHORT_FIELDS,
    EVENT_DATA_UNSEARCHED_VALUES,
    SEARCH_TEXT_SUBSTRING_FIELD,
    SEARCH_TEXT_TRUNCATED_FLAG,
    _search_text_form,
    build_sigma_query_from_compiled,
    build_sigma_rule_prefilter,
    compile_sigma_rule,
    evaluate_compiled_sigma_rule,
    evaluate_sigma_rule,
    preflight_compiled_sigma_rule,
)

SHARE_RULE = {
    "title": "Transferring Files with Credential Data via Network Shares",
    "logsource": {"product": "windows", "service": "security"},
    "detection": {
        "selection": {
            "EventID": 5145,
            "RelativeTargetName|contains": ["\\mimidrv", "\\lsass", "\\windows\\minidump\\"],
        },
        "condition": "selection",
    },
}

LSASS_RULE = {
    "title": "LSASS access with unknown call trace",
    "logsource": {"product": "windows", "category": "process_access"},
    "detection": {
        "selection": {"TargetImage|endswith": "\\lsass.exe", "CallTrace|contains": "UNKNOWN"},
        "condition": "selection",
    },
}


def _share_event(relative_target: str) -> dict:
    return {
        "artifact": {"type": "windows_event", "parser": "evtxecmd_csv"},
        "windows": {
            "event_id": 5145,
            "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing",
            "event_data": {"ShareName": "\\\\*\\C$", "RelativeTargetName": relative_target, "AccessMask": "0x1"},
        },
    }


def _content_clauses(query: dict) -> list[dict]:
    return list(((query.get("query") or {}).get("bool") or {}).get("should") or [])


def test_the_rule_matches_on_the_event_data_value() -> None:
    hit = _share_event("Windows\\Temp\\lsass.dmp")
    miss = _share_event("Users\\bob\\Documents\\report.docx")

    assert evaluate_sigma_rule(SHARE_RULE, hit)["matched"] is True
    assert evaluate_sigma_rule(SHARE_RULE, miss)["matched"] is False
    compiled = compile_sigma_rule(SHARE_RULE)
    assert compiled["compile_status"] == "compiled"
    assert compiled["sigma_field_mappings"]["RelativeTargetName"] == ["windows.event_data.RelativeTargetName"]
    assert evaluate_compiled_sigma_rule(compiled, hit)["matched"] is True
    assert evaluate_compiled_sigma_rule(compiled, miss)["matched"] is False


def test_the_comparison_ignores_case_like_every_other_field() -> None:
    assert evaluate_sigma_rule(SHARE_RULE, _share_event("WINDOWS\\TEMP\\LSASS.DMP"))["matched"] is True


def test_a_short_field_is_reached_through_search_text() -> None:
    query = build_sigma_query_from_compiled(compile_sigma_rule(SHARE_RULE), field_exact={"windows.event_id": True})
    clauses = _content_clauses(query)
    patterns = [clause["wildcard"][SEARCH_TEXT_SUBSTRING_FIELD]["value"] for clause in clauses if SEARCH_TEXT_SUBSTRING_FIELD in clause.get("wildcard", {})]

    assert patterns == ["*\\\\mimidrv*", "*\\\\lsass*", "*\\\\windows\\\\minidump\\\\*"]
    # Events whose search_text was cut, or that predate the substring field, stay candidates.
    assert {"term": {"data_quality": SEARCH_TEXT_TRUNCATED_FLAG}} in clauses
    assert {"bool": {"must_not": [{"exists": {"field": SEARCH_TEXT_SUBSTRING_FIELD}}]}} in clauses


def test_the_same_clauses_are_built_without_the_index_mapping() -> None:
    """A run that could not read the mapping must not query the unindexed field directly."""
    clauses = _content_clauses(build_sigma_query_from_compiled(compile_sigma_rule(SHARE_RULE)))

    assert clauses
    assert not any("windows.event_data" in str(clause) for clause in clauses)


def test_a_field_that_can_hold_long_values_leaves_the_rule_to_its_log_source() -> None:
    """CallTrace runs past the 512 characters the ingest copies into search_text (11 of 17
    process-access records measured), so a clause on it would drop real matches."""
    assert "CallTrace" not in EVENT_DATA_SHORT_FIELDS
    assert _content_clauses(build_sigma_query_from_compiled(compile_sigma_rule(LSASS_RULE), field_exact={"windows.event_id": True})) == []


def test_a_value_the_ingest_leaves_out_of_search_text_drops_the_clauses() -> None:
    rule = {
        "title": "t",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"selection": {"EventID": 4625, "Status": "0x0"}, "condition": "selection"},
    }
    assert _content_clauses(build_sigma_query_from_compiled(compile_sigma_rule(rule), field_exact={"windows.event_id": True})) == []


def test_a_number_is_searched_as_its_text() -> None:
    rule = {
        "title": "t",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"selection": {"EventID": 4624, "LogonType": 10}, "condition": "selection"},
    }
    clauses = _content_clauses(build_sigma_query_from_compiled(compile_sigma_rule(rule), field_exact={"windows.event_id": True}))

    assert {"wildcard": {SEARCH_TEXT_SUBSTRING_FIELD: {"value": "*10*"}}} in clauses
    event = _share_event("x")
    event["windows"]["event_id"] = 4624
    event["windows"]["event_data"] = {"LogonType": "10"}
    assert evaluate_sigma_rule(rule, event)["matched"] is True


def test_granted_access_is_no_longer_ignored_by_the_candidate_query() -> None:
    """GrantedAccess was mapped to process.granted_access and to EventData; the EventData target
    was skipped as "not in the index", so a Sysmon 10 record carrying it only there was never a
    candidate."""
    rule = {
        "title": "t",
        "logsource": {"product": "windows", "category": "process_access"},
        "detection": {"selection": {"GrantedAccess": "0x1010"}, "condition": "selection"},
    }
    clauses = _content_clauses(build_sigma_query_from_compiled(compile_sigma_rule(rule), field_exact={"process.granted_access": True}))

    assert {"wildcard": {SEARCH_TEXT_SUBSTRING_FIELD: {"value": "*0x1010*"}}} in clauses
    assert {"term": {"process.granted_access": {"value": "0x1010", "case_insensitive": True}}} in clauses


def test_the_prefilter_never_asks_for_an_unindexed_field() -> None:
    """An exists query on EventData matches nothing; and an event matched through EventData may
    carry none of the rule's indexed fields, so asking for one would drop it."""
    profile = {"channels_present": {"Microsoft-Windows-Sysmon/Operational": 10}, "artifact_types_present": {"windows_event": 10}, "event_ids_present": {"10": 5}}
    prefilter = build_sigma_rule_prefilter(LSASS_RULE, profile)

    assert prefilter["field_exists"] == []
    assert prefilter["event_ids"] == [10]


def test_the_rule_runs_on_a_case_with_windows_event_records() -> None:
    compiled = compile_sigma_rule(SHARE_RULE)
    profile = {
        "available_fields": ["windows.event_id", "windows.channel", "windows.event_data"],
        "source_products": ["windows"],
        "channels_present": {"Security": 100},
        "artifact_types_present": {"windows_event": 100},
        "event_ids_present": {"5145": 3},
    }
    assert preflight_compiled_sigma_rule(compiled, profile)["status"] == "runnable"

    no_windows = {**profile, "available_fields": ["linux.command"]}
    assert preflight_compiled_sigma_rule(compiled, no_windows)["status"] == "skipped_missing_fields"


def test_a_process_access_rule_does_not_match_a_remote_thread_record() -> None:
    """TargetImage is in Sysmon 8 and 10 alike; the category decides which one the rule reads."""
    record = {
        "artifact": {"type": "windows_event"},
        "windows": {
            "event_id": 8,
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "event_data": {"TargetImage": "C:\\Windows\\System32\\lsass.exe", "CallTrace": "UNKNOWN(00000000)"},
        },
    }
    assert evaluate_sigma_rule(LSASS_RULE, record)["matched"] is False
    record["windows"]["event_id"] = 10
    assert evaluate_sigma_rule(LSASS_RULE, record)["matched"] is True


def test_rules_for_other_products_do_not_read_event_data() -> None:
    rule = {"title": "t", "logsource": {"product": "linux"}, "detection": {"selection": {"PipeName": "x"}, "condition": "selection"}}
    assert compile_sigma_rule(rule)["compile_status"] != "compiled"


def test_the_unsearched_values_cover_every_placeholder_the_ingest_drops() -> None:
    assert set(EVENT_DATA_PLACEHOLDERS) <= set(EVENT_DATA_UNSEARCHED_VALUES)


def test_short_event_data_values_are_copied_into_search_text() -> None:
    """The ingest side of the guarantee the candidate query relies on."""
    event_data = {
        "RelativeTargetName": "Windows\\Temp\\lsass.dmp",
        "LogonType": "10",
        "PipeName": "\\PSEXESVC",
        "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|" * 40,
    }
    values = windows_event_data_search_values({"windows": {"event_data": event_data}})
    search_text = _search_text_form(" ".join(values))

    for key in ("RelativeTargetName", "LogonType", "PipeName"):
        assert _search_text_form(event_data[key]) in search_text, key
    assert len(event_data["CallTrace"]) > EVENT_DATA_MAX_VALUE_CHARS
    assert _search_text_form(event_data["CallTrace"]) not in search_text
