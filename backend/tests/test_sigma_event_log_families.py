"""Windows Sigma rules read every event log record, whatever family the ingest filed it under.

The ingest files process creation (4688, Sysmon 1) as artifact.type "process", script blocks (4104)
as "powershell", Sysmon 12/13/14 as "registry_event" and Defender detections as "detection". The
logsource gate used to accept only "windows_event", so no process_creation, ps_script or registry
rule could ever match. Documents below have the shape the ingest gives them (checked on the
dfir-lab EVTX samples)."""

from __future__ import annotations

from app.rules_engine.sigma import (
    build_sigma_rule_prefilter,
    compile_sigma_rule,
    document_matches_sigma_logsource,
    evaluate_compiled_sigma_rule,
    evaluate_sigma_rule,
    expand_sigma_condition_terms,
    parse_sigma_rule,
)

# SigmaHQ proc_creation_win_susp_shadow_copies_deletion.yml, trimmed to two of its three branches.
SHADOW_COPY_DELETION = r"""
title: Shadow Copies Deletion Using Operating Systems Utilities
logsource: {category: process_creation, product: windows}
detection:
  selection1_img:
  - Image|endswith: [\powershell.exe, \pwsh.exe, \wmic.exe, \vssadmin.exe, \diskshadow.exe]
  - OriginalFileName: [PowerShell.EXE, pwsh.dll, wmic.exe, VSSADMIN.EXE, diskshadow.exe]
  selection1_cli:
    CommandLine|contains|all: [shadow, delete]
  selection2_img:
  - Image|endswith: \wbadmin.exe
  - OriginalFileName: WBADMIN.EXE
  selection2_cli:
    CommandLine|contains|all: [delete, catalog, quiet]
  condition: (all of selection1*) or (all of selection2*)
level: high
"""

SCRIPT_BLOCK = r"""
title: Malicious PowerShell Keywords
logsource: {product: windows, category: ps_script}
detection:
  selection:
    ScriptBlockText|contains: [Invoke-Mimikatz, MiniDumpWriteDump]
  condition: selection
"""

REGISTRY_SET = r"""
title: CurrentVersion Autorun Keys Modification
logsource: {category: registry_set, product: windows}
detection:
  selection:
    TargetObject|contains: \Software\Microsoft\Windows\CurrentVersion\Run
  condition: selection
"""


def _both(rule_text: str, document: dict) -> tuple[bool, bool]:
    rule = parse_sigma_rule(rule_text)[0]
    return evaluate_sigma_rule(rule, document)["matched"], evaluate_compiled_sigma_rule(compile_sigma_rule(rule), document)["matched"]


def _process(event_id: int, channel: str, parser: str, name: str, path: str, command_line: str) -> dict:
    return {
        "artifact": {"type": "process", "parser": parser},
        "windows": {"event_id": event_id, "channel": channel, "provider": "Microsoft-Windows-Security-Auditing"},
        "event": {"type": "process_start", "action": "process_created"},
        "process": {"name": name, "path": path, "command_line": command_line},
    }


VSSADMIN_4688 = _process(4688, "Security", "security_4688", "vssadmin.exe", "C:\\Windows\\System32\\vssadmin.exe", "vssadmin  delete shadows /all /quiet")
WBADMIN_SYSMON = _process(1, "Microsoft-Windows-Sysmon/Operational", "sysmon_evtx", "wbadmin.exe", "C:\\Windows\\System32\\wbadmin.exe", "wbadmin  delete catalog -quiet")


def test_process_creation_rules_match_4688_and_sysmon_process_records() -> None:
    assert _both(SHADOW_COPY_DELETION, VSSADMIN_4688) == (True, True)
    assert _both(SHADOW_COPY_DELETION, WBADMIN_SYSMON) == (True, True)
    benign = _process(4688, "Security", "security_4688", "vssadmin.exe", "C:\\Windows\\System32\\vssadmin.exe", "vssadmin list shadows")
    assert _both(SHADOW_COPY_DELETION, benign) == (False, False)


def test_script_block_records_filed_as_powershell_reach_ps_script_rules() -> None:
    record = {
        "artifact": {"type": "powershell", "parser": "powershell_evtx"},
        "windows": {"event_id": 4104, "channel": "Microsoft-Windows-PowerShell/Operational", "provider": "Microsoft-Windows-PowerShell"},
        "event": {"type": "script_block"},
        "powershell": {"script_block_text": "IEX (New-Object Net.WebClient).DownloadString('x'); Invoke-Mimikatz -DumpCreds"},
    }
    assert _both(SCRIPT_BLOCK, record) == (True, True)


def test_sysmon_registry_records_filed_as_registry_event_reach_registry_rules() -> None:
    record = {
        "artifact": {"type": "registry_event", "parser": "evtxecmd_csv"},
        "windows": {"event_id": 13, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": "Microsoft-Windows-Sysmon"},
        "event": {"type": "registry_value_set"},
        "registry": {"path": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater"},
    }
    assert _both(REGISTRY_SET, record) == (True, True)


def test_records_of_those_families_without_an_event_log_channel_stay_out() -> None:
    # A process from a memory listing or a CSV export is not an event log record.
    from_listing = {"artifact": {"type": "process", "parser": "memprocfs"}, "process": {"name": "vssadmin.exe", "path": "C:\\Windows\\System32\\vssadmin.exe", "command_line": "vssadmin delete shadows /all"}}
    rule = parse_sigma_rule(SHADOW_COPY_DELETION)[0]
    assert document_matches_sigma_logsource(rule["logsource"], from_listing) == (False, "logsource_mismatch")
    assert _both(SHADOW_COPY_DELETION, from_listing) == (False, False)


def test_the_candidate_query_includes_the_event_log_families_present_in_the_case() -> None:
    rule = parse_sigma_rule(SHADOW_COPY_DELETION)[0]
    prefilter = build_sigma_rule_prefilter(rule, {"artifact_types_present": {"windows_event": 10, "process": 5, "amcache": 3}})
    assert prefilter["artifact_types"] == ["process", "windows_event"]


def test_of_quantifiers_inside_parentheses_are_expanded() -> None:
    rule = parse_sigma_rule(SHADOW_COPY_DELETION)[0]
    expanded = expand_sigma_condition_terms(rule)
    assert expanded["supported"] is True
    assert expanded["expanded_condition"] == "((selection1_img and selection1_cli)) or ((selection2_img and selection2_cli))"
    nested = {"detection": {"selection_parent": {"a": 1}, "selection_child_x": {"b": 1}, "selection_child_y": {"c": 1}, "condition": "selection_parent and (1 of selection_child_*)"}}
    assert expand_sigma_condition_terms(nested)["expanded_condition"] == "selection_parent and ((selection_child_x or selection_child_y))"
