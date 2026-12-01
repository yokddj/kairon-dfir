"""PyrsistenceSniper integration: collection roots, archive members, CSV report, events, Persistence view.

Every value here is synthetic."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from app.ingest.raw_parsers import persistence_sniper as ps
from app.services import indexing_profiles, startup_persistence


COLUMNS = [
    "Path", "Value", "Technique", "MITRE ID", "Description", "Access Gained", "Severity", "Last Change", "Change Source",
    "Change Evidence", "LOLBin", "Launcher", "Exists", "SHA256", "Builtin", "OS Directory", "Signer", "Hostname", "Check ID",
    "References", "Triage Notes",
]


def _row(**cells: str) -> dict[str, str]:
    return {column: cells.get(column, "") for column in COLUMNS}


def _write_report(path: Path, rows: list[dict[str, str]]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return path


@pytest.fixture()
def evidence_dirs(tmp_path, monkeypatch):
    root = tmp_path / "evidence"
    staging = root / "staging"
    staging.mkdir(parents=True)
    monkeypatch.setattr(ps, "build_evidence_root", lambda case_id, evidence_id: root)
    monkeypatch.setattr(ps, "evidence_staging_dir", lambda case_id, evidence_id: staging)
    return root, staging


def test_finds_windows_and_linux_roots_and_skips_macos(evidence_dirs):
    root, staging = evidence_dirs
    (staging / "C" / "windows" / "System32" / "CONFIG").mkdir(parents=True)
    (staging / "C" / "windows" / "System32" / "CONFIG" / "SOFTWARE").write_bytes(b"regf")
    linux = root / "extracted" / "volume-0" / "linux"
    (linux / "etc").mkdir(parents=True)
    (linux / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    mac = root / "extracted" / "mac" / "[root]"
    (mac / "etc").mkdir(parents=True)
    (mac / "etc" / "passwd").write_text("")
    (mac / "private" / "etc").mkdir(parents=True)

    roots = ps.find_collection_roots("case", "evidence")

    assert [(item.os_name, item.label) for item in roots] == [("windows", "staging/C"), ("linux", "extracted/volume-0/linux")]


def test_folder_without_hives_is_not_a_windows_root(evidence_dirs):
    _root, staging = evidence_dirs
    (staging / "C" / "Windows" / "System32" / "config").mkdir(parents=True)
    (staging / "C" / "Users" / "someone").mkdir(parents=True)

    assert ps.find_collection_roots("case", "evidence") == []


def test_selects_only_the_members_windows_checks_read_under_each_system_prefix():
    members = [
        "collection/C/Windows/System32/config/SYSTEM",
        "collection/C/Windows/System32/config/SOFTWARE.LOG1",
        "collection/C/Windows/System32/config/SOFTWARE",
        "collection/C/Windows/System32/Tasks/Updater",
        "collection/C/Windows/System32/drivers/etc/hosts",
        "collection/C/Windows/System32/winevt/Logs/System.evtx",
        "collection/C/Windows/System32/winevt/Logs/Application.evtx",
        "collection/C/Users/alice/NTUSER.DAT",
        "collection/C/Users/alice/Documents/report.docx",
        "collection/C/$MFT",
        "other/Users/bob/NTUSER.DAT",
    ]

    selected = ps.select_windows_archive_members(members)

    assert selected == [
        "collection/C/Windows/System32/config/SYSTEM",
        "collection/C/Windows/System32/config/SOFTWARE.LOG1",
        "collection/C/Windows/System32/config/SOFTWARE",
        "collection/C/Windows/System32/Tasks/Updater",
        "collection/C/Windows/System32/winevt/Logs/System.evtx",
        "collection/C/Users/alice/NTUSER.DAT",
        "collection/C/$MFT",
    ]


def test_archive_without_a_system_hive_selects_nothing():
    assert ps.select_windows_archive_members(["Users/alice/NTUSER.DAT", "Windows/System32/Tasks/Updater"]) == []


def test_report_separates_gaps_and_undoes_formula_quoting(tmp_path):
    report = _write_report(
        tmp_path / "report.csv",
        [
            _row(Path="DEFAULT", Value="NOT_COLLECTED", Severity="ERROR", Description="Hive was not read."),
            _row(Path="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", Value="'=cmd.exe /c calc", Severity="MEDIUM", **{"Check ID": "run_keys"}),
        ],
    )

    findings, gaps = ps.read_report(report)

    assert gaps == [{"source": "DEFAULT", "outcome": "NOT_COLLECTED", "check_id": "", "detail": "Hive was not read.", "kind": "not_read"}]
    assert [row["Value"] for row in findings] == ["=cmd.exe /c calc"]


def test_document_keeps_signer_change_time_and_mitre_technique():
    root = ps.CollectionRoot(path=Path("/x"), os_name="windows", label="staging/C")
    row = _row(
        Path="HKLM\\SYSTEM\\ControlSet001\\Control\\Lsa\\Notification Packages",
        Value="C:\\Windows\\System32\\examplefilter.dll",
        Technique="LSA Password Filter",
        **{
            "MITRE ID": "T1556.002",
            "Check ID": "lsa_password_filter",
            "Severity": "HIGH",
            "Last Change": "2024-01-02 03:04:05",
            "Change Evidence": "RESOLVED",
            "Change Source": "$MFT",
            "Signer": "Example Signer",
            "SHA256": "AB" * 32,
            "Exists": "True",
            "LOLBin": "False",
            "Hostname": "WS-SYNTHETIC",
        },
    )

    doc = ps.build_document(case_id="case", evidence_id="ev", artifact_id="art", root=root, row=row, host=None, tool_version="0.11.0")

    assert doc["artifact"] == {"type": "persistence_sniper", "name": ps.ARTIFACT_LABEL, "source_path": "staging/C", "parser": "pyrsistencesniper"}
    assert doc["@timestamp"] == "2024-01-02T03:04:05+00:00"
    assert doc["persistence"]["signer"] == "Example Signer"
    assert doc["persistence"]["sha256"] == "ab" * 32
    assert doc["persistence"]["exists"] is True
    assert doc["threat"]["technique"] == {"id": "T1556.002", "name": "LSA Password Filter"}
    assert doc["registry"]["value_name"] == "Notification Packages"
    assert doc["file"]["path"] == "C:\\Windows\\System32\\examplefilter.dll"
    assert doc["host"]["name"] == "WS-SYNTHETIC"
    assert doc["risk_score"] == 80


def test_unresolved_change_time_leaves_the_event_undated_and_medium_is_not_an_alert():
    root = ps.CollectionRoot(path=Path("/x"), os_name="linux", label="extracted/linux")
    row = _row(Path="/etc/rc.local", Value="/opt/agent/start.sh", Technique="RC Local Script", Severity="MEDIUM", **{"Change Evidence": "NO_ARTIFACT", "Check ID": "rc_local_script"})

    doc = ps.build_document(case_id="case", evidence_id="ev", artifact_id="art", root=root, row=row, host="srv", tool_version="0.11.0")

    assert doc["@timestamp"] is None
    assert doc["event"]["timeline_include"] is False
    assert doc["risk_score"] < 40
    assert "suspicious" not in doc["tags"]
    assert "registry" not in doc


def _view_row(doc: dict) -> dict:
    return {"id": doc["event_id"], "raw": doc, "host": doc["host"]}


def test_persistence_view_types_and_corroborates_entries_other_sources_list():
    root = ps.CollectionRoot(path=Path("/x"), os_name="windows", label="staging/C")
    run_key = ps.build_document(
        case_id="case", evidence_id="ev", artifact_id="art", root=root, host="ws",
        row=_row(Path="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", Value='"C:\\ProgramData\\upd.exe" /quiet', Technique="Registry Run Keys", Severity="MEDIUM", **{"Check ID": "run_keys", "Signer": "Example Signer"}),
        tool_version="0.11.0",
    )
    lsa = ps.build_document(
        case_id="case", evidence_id="ev", artifact_id="art", root=root, host="ws",
        row=_row(Path="HKLM\\SYSTEM\\ControlSet001\\Control\\Lsa\\Security Packages", Value="examplessp", Technique="Security Packages", Severity="HIGH", **{"Check ID": "security_packages"}),
        tool_version="0.11.0",
    )
    sniper_items = [startup_persistence._normalize_event_row("case", _view_row(doc), "persistence_checks") for doc in (run_key, lsa)]
    existing = {
        "id": "other", "host": "ws", "type": "run_key", "name": "Updater", "command_or_target": "C:\\ProgramData\\upd.exe /quiet",
        "source_artifact": "registry_hive", "risk_score": 55, "risk_reasons": ["user_writable_path"], "corroborated_by": [],
    }

    merged = startup_persistence._merge_persistence_checks([existing, *sniper_items])

    assert [item["type"] for item in sniper_items] == ["run_key", "security_packages"]
    assert sniper_items[1]["risk_score"] >= 80 and sniper_items[1]["risk_reasons"][0] == "pyrsistencesniper_block_rule"
    assert [item["id"] for item in merged] == ["other", sniper_items[1]["id"]]
    assert merged[0]["corroborated_by"] == ["pyrsistencesniper"]
    assert merged[0]["persistence_check"]["signer"] == "Example Signer"


def test_indexing_plan_offers_persistence_checks_only_with_a_system_folder():
    windows = {"raw_artifacts": [{"source_path": "C/Windows/System32/config/SYSTEM"}]}
    memory_only = {"raw_artifacts": [{"source_path": "memory.raw"}]}

    plan = indexing_profiles.build_indexing_plan(profile="recommended", metadata=windows, indexed_docs=1)
    step = next(item for item in plan["steps"] if item["id"] == "persistence_checks")

    assert step["status"] == "ready" and step["endpoint"] == "persistence-checks-index"
    assert "persistence_checks" in [item["id"] for item in indexing_profiles.automatic_follow_up_steps(windows)]
    assert not any(item["id"] == "persistence_checks" for item in indexing_profiles.build_indexing_plan(profile="recommended", metadata=memory_only, indexed_docs=1)["steps"])


def test_missing_environment_reports_tooling_missing(monkeypatch, tmp_path):
    ps.detect_persistence_sniper_backend.cache_clear()
    monkeypatch.setattr(ps, "_python_path", lambda: tmp_path / "missing" / "python")
    try:
        backend = ps.detect_persistence_sniper_backend()
    finally:
        ps.detect_persistence_sniper_backend.cache_clear()

    assert backend["available"] is False
    assert "not found" in backend["error"]


def test_low_entries_are_kept_only_when_kairon_rules_flag_them(tmp_path):
    report = _write_report(
        tmp_path / "report.csv",
        [
            _row(Path="Windows\\System32\\Tasks\\VendorUpdateTask", Value="powershell.exe -ep bypass -NoExit C:\\Users\\someone\\AppData\\Local\\Vendor\\update.ps1", Severity="LOW", **{"Check ID": "scheduled_task_files"}),
            _row(Path="HKLM\\SOFTWARE\\Classes\\ms-example\\shell\\open\\command", Value='"C:\\Program Files\\Vendor\\app.exe" "%1"', Severity="LOW", **{"Check ID": "protocol_handler_hijack"}),
            _row(Path="HKLM\\SOFTWARE\\Classes\\txtfile\\shell\\open\\command", Value="%SystemRoot%\\system32\\NOTEPAD.EXE %1", Severity="INFO", **{"Check ID": "file_association_hijack"}),
            _row(Path="HKLM\\SYSTEM\\ControlSet001\\Services\\Example\\ImagePath", Value="C:\\Program Files\\Example\\svc.exe", Severity="MEDIUM", **{"Check ID": "windows_service_image_path"}),
        ],
    )

    findings, _gaps = ps.read_report(report)

    assert [row["Check ID"] for row in findings] == ["scheduled_task_files", "windows_service_image_path"]
    doc = ps.build_document(case_id="c", evidence_id="e", artifact_id="a", root=ps.CollectionRoot(path=Path("/x"), os_name="windows", label="C"), row=findings[0], host="ws", tool_version="0.11.0")
    assert doc["risk_score"] >= 40 and "kairon_rule_over_tool_allow" in doc["risk_reasons"]


def test_gaps_say_whether_a_source_was_not_read_a_check_failed_or_it_is_a_caveat(tmp_path):
    report = _write_report(
        tmp_path / "report.csv",
        [
            _row(Path="DEFAULT", Value="NOT_COLLECTED", Severity="ERROR"),
            _row(Path="SOFTWARE", Value="Uncommitted transactions", Severity="ERROR"),
            _row(Path="", Value="ValueError: broken", Severity="ERROR", **{"Check ID": "wmi_event_subscription"}),
        ],
    )

    _findings, gaps = ps.read_report(report)

    assert [gap["kind"] for gap in gaps] == ["not_read", "caveat", "check_failed"]


def test_status_endpoint_lists_only_what_the_scan_could_not_read(monkeypatch):
    from types import SimpleNamespace

    from app.api import routes_evidence

    evidence = SimpleNamespace(
        id="ev",
        metadata_json={
            "persistence_sniper_status": "completed",
            "persistence_sniper_records_indexed": 34,
            "persistence_sniper": {
                "status": "completed",
                "roots": [{"root": "staging/C", "os": "windows", "status": "completed", "findings": 34, "gaps": [
                    {"source": "DEFAULT", "outcome": "NOT_COLLECTED", "kind": "not_read"},
                    {"source": "SOFTWARE", "outcome": "Uncommitted transactions", "kind": "caveat"},
                ]}],
            },
        },
    )
    monkeypatch.setattr(ps, "detect_persistence_sniper_backend", lambda: {"available": True, "version": "0.11.0"})

    result = routes_evidence.evidence_persistence_checks_status("ev", db=SimpleNamespace(get=lambda _model, _id: evidence))

    assert result["source_present"] is True and result["records_indexed"] == 34
    assert result["not_read"] == [{"root": "staging/C", "source": "DEFAULT", "outcome": "NOT_COLLECTED", "check_id": None}]


def test_macos_collection_is_not_scanned_even_through_its_private_etc(evidence_dirs):
    root, _staging = evidence_dirs
    mac = root / "extracted" / "uac-mac" / "[root]"
    (mac / "etc").mkdir(parents=True)
    (mac / "private" / "etc").mkdir(parents=True)
    (mac / "private" / "etc" / "passwd").write_text("root:*:0:0::/var/root:/bin/sh\n")
    (mac / "System" / "Library" / "CoreServices").mkdir(parents=True)

    assert ps.find_collection_roots("case", "evidence") == []
