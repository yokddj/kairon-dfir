"""Windows Error Reporting: Report.wer files and the Application log's crash/hang/WER records.

All values are synthetic.
"""

from pathlib import Path

from app.core.evidence_platforms import detect_evidence_platform
from app.ingest.detector import classify_artifact
from app.ingest.eztools.evtxecmd import _normalize_evtx_row as normalize_evtxecmd_row
from app.ingest.normalizer import normalize_row
from app.ingest.raw_parsers.router import describe_raw_candidate, route_raw_parser
from app.ingest.raw_parsers.wer_parser import WerReportRawParser
from app.ingest.windows.wer import filetime_to_iso, is_windows_crash_dump_path, parse_wer_report

# 2024-03-05T10:20:30Z as a FILETIME.
_FILETIME = "133541076300000000"


def _report(*, event_type: str = "APPCRASH", sig_names: list[str] | None = None, sig_values: list[str] | None = None, app_path: str = r"C:\Tools\contoso_agent.exe", app_name: str = "contoso_agent.exe") -> str:
    names = sig_names or [
        "Application Name", "Application Version", "Application Timestamp", "Fault Module Name",
        "Fault Module Version", "Fault Module Timestamp", "Exception Code", "Exception Offset",
    ]
    values = sig_values or ["contoso_agent.exe", "1.2.3.4", "65a1b2c3", "contoso_core.dll", "5.6.7.8", "65a1b2c4", "c0000005", "0000000000012345"]
    lines = [
        "Version=1",
        f"EventType={event_type}",
        f"EventTime={_FILETIME}",
        "ReportType=2",
        "Consent=1",
        "ReportIdentifier=11111111-2222-3333-4444-555555555555",
        "IsFatal=1",
        *[f"Sig[{index}].Name={name}" for index, name in enumerate(names)],
        *[f"Sig[{index}].Value={value}" for index, value in enumerate(values)],
        "DynamicSig[1].Name=OS Version",
        "DynamicSig[1].Value=10.0.19045.2.0.0.256.48",
        r"LoadedModule[0]=C:\Tools\contoso_agent.exe",
        r"LoadedModule[1]=C:\Windows\SYSTEM32\ntdll.dll",
        r"LoadedModule[2]=C:\Users\Public\injected.dll",
        "UI[2]=" + app_path,
        "FriendlyEventName=Stopped working",
        f"AppName={app_name}",
        f"AppPath={app_path}",
    ]
    return "\r\n".join(lines) + "\r\n"


def _write_report(tmp_path: Path, text: str, relative: str = "ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_contoso_1/Report.wer") -> Path:
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    return path


def _parse_file(path: Path, source_path: str) -> list[dict]:
    result = WerReportRawParser().parse(
        path,
        case_id="case-1",
        evidence_id="evidence-1",
        artifact_id="artifact-1",
        artifact_meta={"artifact_type": "wer", "parser": "wer_report", "source_path": source_path, "name": "Report.wer"},
    )
    assert result.parser_status == "parsed_native", result.errors
    return result.events


def test_filetime():
    assert filetime_to_iso(_FILETIME) == "2024-03-05T10:20:30Z"
    assert filetime_to_iso("0") is None
    assert filetime_to_iso("not a number") is None


def test_report_wer_crash_names_the_program_module_and_exception(tmp_path):
    source = r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_contoso_1\Report.wer"
    events = _parse_file(_write_report(tmp_path, _report()), source)

    assert len(events) == 1
    doc = events[0]
    assert doc["artifact"]["type"] == "wer"
    assert doc["artifact"]["parser"] == "wer_report"
    assert doc["@timestamp"].startswith("2024-03-05T10:20:30")
    assert doc["process"]["name"] == "contoso_agent.exe"
    assert doc["process"]["path"] == r"C:\Tools\contoso_agent.exe"
    assert doc["wer"]["module_name"] == "contoso_core.dll"
    assert doc["wer"]["exception_code"] == "c0000005"
    assert doc["wer"]["loaded_module_count"] == 3
    assert r"C:\Users\Public\injected.dll" in doc["wer"]["loaded_modules"]
    assert doc["event"]["action"] == "application_crash"
    assert doc["event"]["message"] == "Application crash: contoso_agent.exe (module contoso_core.dll, exception c0000005)"
    assert doc["execution"]["source"] == "wer"
    assert {"wer", "application_crash"} <= set(doc["tags"])
    # A crash on its own is routine.
    assert doc["event"]["severity"] in {"info", "low"}
    assert "contoso_core.dll" in doc["search_text"]


def test_localized_signature_names_are_read_by_position(tmp_path):
    # BEX64 swaps offset and code; the names are in the system's language.
    names = [
        "Nombre de la aplicación", "Versión de la aplicación", "Marca de tiempo de la aplicación",
        "Nombre del módulo con errores", "Versión del módulo con errores", "Marca de tiempo del módulo con errores",
        "Desplazamiento de excepción", "Código de excepción", "Datos de excepción",
    ]
    values = ["contoso_agent.exe", "1.0", "0", "StackHash_abcd", "0.0.0.0", "0", "PCH_01", "c0000409", "0000000000000007"]
    parsed = parse_wer_report(_report(event_type="BEX64", sig_names=names, sig_values=values))

    assert parsed["signature"]["module_name"] == "StackHash_abcd"
    assert parsed["signature"]["exception_code"] == "c0000409"
    assert parsed["signature"]["exception_offset"] == "PCH_01"


def test_hang_report_and_user_from_appdata_path(tmp_path):
    names = ["Application Name", "Application Version", "Application Timestamp", "Hang Signature", "Hang Type"]
    values = ["contoso_viewer.exe", "2.0", "65a1b2c3", "a1b2", "134217728"]
    source = r"C:\Users\analyst01\AppData\Local\Microsoft\Windows\WER\ReportArchive\AppHang_contoso_2\Report.wer"
    text = _report(event_type="AppHangB1", sig_names=names, sig_values=values, app_path=r"C:\Apps\contoso_viewer.exe", app_name="contoso_viewer.exe")
    events = _parse_file(_write_report(tmp_path, text), source)

    doc = events[0]
    assert doc["event"]["action"] == "application_hang"
    assert doc["wer"]["hang_type"] == "134217728"
    assert doc["user"]["name"] == "analyst01"


def test_report_about_lsass_is_flagged(tmp_path):
    text = _report(app_path=r"C:\Windows\System32\lsass.exe", app_name="lsass.exe")
    events = _parse_file(_write_report(tmp_path, text), r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue\x\Report.wer")

    doc = events[0]
    assert doc["event"]["severity"] in {"high", "critical"}
    assert doc["risk_score"] >= 70
    assert "wer_report_for_lsass" in doc["suspicious_reasons"]


def test_file_that_is_not_a_report_is_empty_not_failed(tmp_path):
    path = tmp_path / "notes.wer"
    path.write_text("just some text\n", encoding="utf-8")
    result = WerReportRawParser().parse(path, case_id="c", evidence_id="e", artifact_id="a", artifact_meta={"source_path": str(path)})
    assert result.parser_status == "parsed_empty"
    assert result.events == []


def test_routing_and_classification():
    assert describe_raw_candidate("x/Report.wer", "wer_report")["supported"] is True
    assert isinstance(route_raw_parser(Path("x/Report.wer"), parser_name_hint="wer_report"), WerReportRawParser)
    classified = classify_artifact(Path("C/ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_x/Report.wer"))
    assert classified["artifact_type"] == "wer"
    assert classified["parser"] == "wer_report"


def test_crash_dumps_are_not_memory_images():
    dump = "C/ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash_x/triagedump.dmp"
    assert is_windows_crash_dump_path(dump)
    assert is_windows_crash_dump_path(r"C:\Users\u\AppData\Local\CrashDumps\contoso.exe.1234.dmp")
    assert not is_windows_crash_dump_path("evidence/host01.dmp")
    assert classify_artifact(Path(dump))["artifact_type"] == "wer_dump"
    assert classify_artifact(Path("evidence/host01.dmp"))["artifact_type"] == "memory_dump"

    windows_paths = ["C/Windows/System32/winevt/Logs/Security.evtx", "C/Windows/System32/config/SYSTEM", dump]
    assert detect_evidence_platform(filename="collection.zip", paths=windows_paths) == "windows"
    assert detect_evidence_platform(filename="collection.zip", paths=["image/host01.dmp"]) == "memory"


def _native_evtx_row(provider: str, event_id: int, payload: dict) -> dict:
    return {
        "Provider": provider,
        "EventID": str(event_id),
        "Channel": "Application",
        "Computer": "WS-TEST01",
        "RecordID": "42",
        "TimeCreated": "2024-03-05T10:20:30Z",
        "ProcessId": "4321",
        "Payload": payload,
        **payload,
    }


_EVTX_META = {"artifact_type": "windows_event", "parser": "evtx_raw", "source_tool": "native_evtx", "source_format": "evtx", "source_path": r"C:\Windows\System32\winevt\Logs\Application.evtx"}


def test_application_error_1000_named_fields():
    payload = {
        "AppName": "contoso_agent.exe", "AppVersion": "1.2.3.4", "AppTimeStamp": "65a1b2c3", "ModuleName": "contoso_core.dll",
        "ModuleVersion": "5.6.7.8", "ModuleTimeStamp": "65a1b2c4", "ExceptionCode": "c0000005", "FaultingOffset": "0x12345",
        "ProcessId": "0x1a2b", "ProcessCreationTime": "0x1da", "AppPath": r"C:\Tools\contoso_agent.exe",
        "ModulePath": r"C:\Tools\contoso_core.dll", "IntegratorReportId": "abc",
    }
    doc = normalize_row("c", "e", "a", _native_evtx_row("Application Error", 1000, payload), dict(_EVTX_META))

    assert doc["process"]["name"] == "contoso_agent.exe"
    assert doc["process"]["path"] == r"C:\Tools\contoso_agent.exe"
    assert doc["process"]["pid"] == 0x1A2B
    assert doc["wer"]["module_path"] == r"C:\Tools\contoso_core.dll"
    assert doc["event"]["message"].startswith("Application crash: contoso_agent.exe")
    assert doc["windows"]["event_id"] == 1000


def test_application_error_1000_unnamed_fields_native():
    values = ["contoso_agent.exe", "1.0", "0", "contoso_core.dll", "2.0", "0", "c0000005", "0x10", "0x1a2b", "0x1", r"C:\Tools\contoso_agent.exe", r"C:\Tools\contoso_core.dll"]
    payload = {f"Data{index + 1}": value for index, value in enumerate(values)}
    doc = normalize_row("c", "e", "a", _native_evtx_row("Application Error", 1000, payload), dict(_EVTX_META))

    assert doc["process"]["path"] == r"C:\Tools\contoso_agent.exe"
    assert doc["wer"]["exception_code"] == "c0000005"


def test_wer_1001_appcrash_and_unrelated_report_evtxecmd():
    base = {
        "RecordNumber": "7", "EventRecordId": "7", "TimeCreated": "2024-03-05 10:20:30.0000000", "EventId": "1001",
        "Level": "Info", "Provider": "Windows Error Reporting", "Channel": "Application", "ProcessId": "9999",
        "Computer": "WS-TEST01",
    }
    crash_xml = (
        "<Event><System><EventID>1001</EventID></System><EventData>"
        "<Data Name='Bucket'>1</Data><Data Name='EventName'>APPCRASH</Data>"
        "<Data Name='P1'>contoso_agent.exe</Data><Data Name='P2'>1.0</Data><Data Name='P3'>0</Data>"
        "<Data Name='P4'>contoso_core.dll</Data><Data Name='P5'>2.0</Data><Data Name='P6'>0</Data>"
        "<Data Name='P7'>c0000005</Data><Data Name='P8'>0x10</Data><Data Name='ReportId'>r-1</Data>"
        "</EventData></Event>"
    )
    meta = {"artifact_type": "windows_event", "parser": "evtxecmd_csv", "source_path": "Application.evtx"}
    doc = normalize_evtxecmd_row("c", "e", "a", {**base, "Payload": "", "RawXml": crash_xml}, dict(meta))
    assert doc["process"]["name"] == "contoso_agent.exe"
    assert doc["wer"]["module_name"] == "contoso_core.dll"
    assert doc["event"]["message"] == "Application crash: contoso_agent.exe (module contoso_core.dll, exception c0000005)"

    other_xml = (
        "<Event><System><EventID>1001</EventID></System><EventData>"
        "<Data Name='EventName'>StoreAgentDownloadFailure1</Data><Data Name='P1'>Update;ScanForUpdates</Data>"
        "</EventData></Event>"
    )
    other = normalize_evtxecmd_row("c", "e", "a", {**base, "Payload": "", "RawXml": other_xml}, dict(meta))
    # P1 is not a program for this report type.
    assert other["process"].get("name") in (None, "")
    assert other["wer"]["event_type"] == "StoreAgentDownloadFailure1"
    assert other["event"]["message"] == "Windows Error Reporting: StoreAgentDownloadFailure1"


def test_application_error_1000_unnamed_fields_evtxecmd():
    payload = '{"EventData":{"Data":"contoso_agent.exe, 1.0, 0, contoso_core.dll, 2.0, 0, c0000005, 0x10, 0x1a2b, 0x1, C:\\\\Tools\\\\contoso_agent.exe, C:\\\\Tools\\\\contoso_core.dll"}}'
    row = {
        "RecordNumber": "8", "EventRecordId": "8", "TimeCreated": "2024-03-05 10:20:30.0000000", "EventId": "1000",
        "Level": "Error", "Provider": "Application Error", "Channel": "Application", "ProcessId": "0",
        "Computer": "WS-TEST01", "Payload": payload,
    }
    doc = normalize_evtxecmd_row("c", "e", "a", row, {"artifact_type": "windows_event", "parser": "evtxecmd_csv", "source_path": "Application.evtx"})
    assert doc["process"]["path"] == r"C:\Tools\contoso_agent.exe"
    assert doc["process"]["pid"] == 0x1A2B
    assert doc["event"]["severity"] in {"info", "low"}


def test_velociraptor_upload_becomes_a_wer_artifact():
    from app.ingest.velociraptor.discovery import _detect_raw_candidate, list_velociraptor_artifacts
    from app.ingest.velociraptor.zip_inventory import ContainerEntry

    path = "uploads/auto/C%3A/Users/analyst01/AppData/Local/Microsoft/Windows/WER/ReportArchive/AppCrash_contoso_1/Report.wer"
    entry = ContainerEntry(path=path, size=100, compressed_size=None, mtime=None, is_dir=False, ignored=False, reason=None, container_type="zip", local_path="/tmp/Report.wer")
    candidate = _detect_raw_candidate(entry, {}, container_path="c.zip", container_type="zip")

    assert candidate is not None
    assert candidate.category == "wer"
    assert candidate.supported is True
    assert candidate.user == "analyst01"
    artifacts = list_velociraptor_artifacts(Path("/nonexistent"), selected_candidates=[candidate.model_dump() if hasattr(candidate, "model_dump") else candidate.__dict__])
    assert [(item["artifact_type"], item["parser"]) for item in artifacts] == [("wer", "wer_report")]


def test_report_types_that_only_mention_crash_are_not_crashes(tmp_path):
    text = _report(event_type="crashpad_log", sig_names=["Name"], sig_values=["value"], app_path=r"C:\Apps\contoso_setup.exe", app_name="contoso_setup.exe")
    doc = _parse_file(_write_report(tmp_path, text), r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\NonCritical_x\Report.wer")[0]
    assert doc["event"]["action"] == "wer_report"
    assert "application_crash" not in doc["tags"]
    assert doc["event"]["message"] == "Windows Error Reporting: crashpad_log - contoso_setup.exe"


def test_wer_fields_are_searchable():
    from app.search.query_syntax import analyze_query_syntax

    for query in ("wer.exception_code:c0000005", "wer.module_name:contoso_core.dll", "wer.loaded_modules:*injected.dll"):
        info = analyze_query_syntax(query, lambda text: {"match": {"search_text": text}})
        assert info["applied_filters"], query
