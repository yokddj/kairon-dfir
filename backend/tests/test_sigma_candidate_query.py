"""The candidate query of a Sigma run is a superset of what the rule matches, inside the run's scope.

Two faults made Windows rules miss events they match:
- the compiled candidate query kept only the first value of each list (a list is an OR), and ran
  wildcards on text fields, where *sekurlsa::* can never match a token;
- the run replaced the whole search query with those clauses, which dropped the evidence, host and
  time window of the run, so a run scoped to one evidence read the whole case.
On the dfir-lab samples the Mimikatz rule found 0 of its 20 events."""

from __future__ import annotations

from types import SimpleNamespace

from app.rules_engine.sigma import (
    MAX_CANDIDATE_CLAUSES,
    SEARCH_TEXT_COVERED_TEXT_FIELDS,
    SEARCH_TEXT_SUBSTRING_FIELD,
    SEARCH_TEXT_TRUNCATED_FLAG,
    build_sigma_query_from_compiled,
    compile_sigma_rule,
    parse_sigma_rule,
)
from app.workers import tasks

MIMIKATZ = r"""
title: HackTool - Mimikatz Execution
logsource: {category: process_creation, product: windows}
detection:
  selection_tools_name:
    CommandLine|contains: [DumpCreds, mimikatz]
  selection_function_names:
    CommandLine|contains: ['::aes256', 'sekurlsa::']
  selection_image:
    Image|endswith: \mimikatz.exe
  condition: 1 of selection_*
"""

EXACT_FIELDS = {"process.name": True, "process.path": True, "process.executable": True, "process.command_line": False, "search_text": False}


def _compiled(text: str) -> dict:
    return compile_sigma_rule(parse_sigma_rule(text)[0])


def _should(text: str, field_exact: dict | None) -> list[dict]:
    return build_sigma_query_from_compiled(_compiled(text), field_exact=field_exact)["query"]["bool"].get("should") or []


def test_every_value_of_a_list_becomes_a_case_insensitive_clause() -> None:
    rule = r"""
title: Image names
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: [\vssadmin.exe, \wbadmin.exe, \wmic.exe]
  condition: selection
"""
    should = _should(rule, EXACT_FIELDS)
    patterns = {clause["wildcard"]["process.path"]["value"] for clause in should if "wildcard" in clause and "process.path" in clause["wildcard"]}
    assert patterns == {"*\\\\vssadmin.exe", "*\\\\wbadmin.exe", "*\\\\wmic.exe"}
    assert all(next(iter(clause.values()))[next(iter(next(iter(clause.values()))))]["case_insensitive"] for clause in should)


def test_command_line_values_are_searched_in_search_text() -> None:
    # process.command_line is a text field (a wildcard there misses substrings such as
    # *sekurlsa::*); its whole value is in search_text, whose substring subfield finds them all.
    should = _should(MIMIKATZ, EXACT_FIELDS)
    substrings = {clause["wildcard"][SEARCH_TEXT_SUBSTRING_FIELD]["value"] for clause in should if SEARCH_TEXT_SUBSTRING_FIELD in clause.get("wildcard", {})}
    assert substrings == {"*dumpcreds*", "*mimikatz*", "*::aes256*", "*sekurlsa::*"}
    # Events whose search_text was cut, or lacks the subfield, stay candidates.
    assert {"term": {"data_quality": SEARCH_TEXT_TRUNCATED_FLAG}} in should
    assert {"bool": {"must_not": [{"exists": {"field": SEARCH_TEXT_SUBSTRING_FIELD}}]}} in should
    assert any("process.path" in clause.get("wildcard", {}) for clause in should)


def test_command_line_values_are_normalised_like_search_text() -> None:
    rule = r"""
title: Spaced
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains: 'vssadmin  Delete	Shadows'
  condition: selection
"""
    should = _should(rule, EXACT_FIELDS)
    assert {"wildcard": {SEARCH_TEXT_SUBSTRING_FIELD: {"value": "*vssadmin delete shadows*"}}} in should


def test_a_rule_needing_another_text_field_falls_back_to_the_log_source_filters() -> None:
    # Script blocks are not copied whole into search_text: no clause finds every match, so the
    # rule's clauses are left out entirely; an OR without them would lose events.
    rule = r"""
title: Script block
logsource: {product: windows, category: ps_script}
detection:
  selection:
    ScriptBlockText|contains: Invoke-Mimikatz
  condition: selection
"""
    assert _should(rule, {**EXACT_FIELDS, "powershell.script_block_text": False}) == []


def test_search_text_constants_match_the_index_and_the_ingest() -> None:
    from app.core import opensearch
    from app.ingest.normalizer import build_search_text

    assert SEARCH_TEXT_SUBSTRING_FIELD == opensearch.SEARCH_TEXT_SUBSTRING_FIELD
    assert opensearch.sanitize_search_text("x" * (opensearch.SEARCH_TEXT_MAX_CHARS + 1))[1] == [SEARCH_TEXT_TRUNCATED_FLAG]
    for field in SEARCH_TEXT_COVERED_TEXT_FIELDS:
        block, name = field.split(".")
        assert "Zq9-marker" in build_search_text({block: {name: "run Zq9-marker now"}})


def test_regular_expressions_and_empty_values_fall_back_too() -> None:
    regex_rule = r"""
title: Regex
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|re: '.*\\ma[a-z]+\.exe'
  condition: selection
"""
    empty_rule = r"""
title: Empty
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: \x.exe
    OriginalFileName: ''
  condition: selection
"""
    assert _should(regex_rule, EXACT_FIELDS) == []
    assert _should(empty_rule, {**EXACT_FIELDS, "process.original_file_name": True}) == []


def test_fields_missing_from_the_index_are_skipped_without_dropping_the_rest() -> None:
    rule = r"""
title: Image names
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: \vssadmin.exe
  condition: selection
"""
    should = _should(rule, {"process.path": True})
    windows_fields = {next(iter(clause["wildcard"])) for clause in should if "wildcard" in clause} - {"linux.process"}
    assert windows_fields == {"process.path"}


def test_too_many_clauses_fall_back_instead_of_being_cut() -> None:
    names = ", ".join(f"'\\tool{i}.exe'" for i in range(MAX_CANDIDATE_CLAUSES))
    rule = f"""
title: Many
logsource: {{category: process_creation, product: windows}}
detection:
  selection:
    Image|endswith: [{names}]
  condition: selection
"""
    assert _should(rule, EXACT_FIELDS) == []


def _search_body(metadata: dict, evidence_id: str | None) -> dict:
    rule = SimpleNamespace(engine=SimpleNamespace(value="sigma"), content=MIMIKATZ.replace("CommandLine|contains: ['::aes256', 'sekurlsa::']", "Image|endswith: \\\\kiwi.exe").replace("CommandLine|contains: [DumpCreds, mimikatz]", "Image|endswith: \\\\mimidrv.exe"))
    compiled = compile_sigma_rule(parse_sigma_rule(rule.content)[0])
    return tasks._build_sigma_search_body(
        "case-1",
        evidence_id,
        rule,
        {**metadata, "_sigma_compiled": compiled, "_sigma_case_profile": {"exact_match_fields": EXACT_FIELDS}, "_sigma_prefilter": {"event_ids": [1, 4688]}},
        {"SIGMA_MAX_MATCHES_PER_RULE": 100},
    )


def test_the_rule_clauses_are_added_inside_the_scope_of_the_run() -> None:
    body = _search_body({"host": "WS01", "time_from": "2020-01-01T00:00:00Z"}, "evidence-1")
    filters = body["query"]["bool"]["filter"]
    assert {"term": {"evidence_id": "evidence-1"}} in filters
    assert {"term": {"host.name": "WS01"}} in filters
    assert {"terms": {"windows.event_id": [1, 4688]}} in filters
    assert any("range" in clause for clause in filters)
    content = [clause["bool"]["should"] for clause in filters if "bool" in clause]
    assert len(content) == 1
    assert {next(iter(clause.values())) and next(iter(next(iter(clause.values())))) for clause in content[0]} >= {"process.path"}


def test_field_hints_do_not_narrow_a_rule_that_names_its_log_source() -> None:
    from app.rules_engine.sigma import build_sigma_rule_prefilter

    dns_rule = r"""
title: DNS query by a script host
logsource: {category: dns_query, product: windows}
detection:
  selection:
    Image|endswith: \wscript.exe
  condition: selection
"""
    no_logsource = r"""
title: Image only
logsource: {product: windows}
detection:
  selection:
    Image|endswith: \wscript.exe
  condition: selection
"""
    profile = {"event_ids_present": {"1": 5, "22": 5, "4688": 5}}
    # Image suggests process creation, but this rule reads Sysmon 22 records.
    assert build_sigma_rule_prefilter(parse_sigma_rule(dns_rule)[0], profile)["event_ids"] == [22]
    # Without a category or service the field is the only hint there is.
    assert build_sigma_rule_prefilter(parse_sigma_rule(no_logsource)[0], profile)["event_ids"] == [1, 4688]


def test_long_command_line_lists_fall_back_instead_of_overflowing_the_search() -> None:
    # Each substring of search_text.wildcard_lc runs as roughly one n-gram clause per character;
    # SigmaHQ's "Malicious PowerShell Commandlets" (194 values) failed with "too many nested
    # clauses" and the rule found nothing.
    cmdlets = ", ".join(f"Invoke-SomeLongOffensiveCmdlet{i}" for i in range(40))
    rule = f"""
title: Many cmdlets
logsource: {{category: process_creation, product: windows}}
detection:
  selection:
    CommandLine|contains: [{cmdlets}]
  condition: selection
"""
    assert _should(rule, EXACT_FIELDS) == []
    assert _should(MIMIKATZ, EXACT_FIELDS) != []


def test_an_unreadable_mapping_does_not_drop_the_windows_clauses() -> None:
    # An empty map means the mapping could not be read, not that no field exists.
    rule = r"""
title: Image names
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: \vssadmin.exe
  condition: selection
"""
    assert _should(rule, {}) == _should(rule, None)
    assert any("process.path" in clause.get("wildcard", {}) for clause in _should(rule, {}))
