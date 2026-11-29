"""Windows Error Reporting: Report.wer files and the WER records of the Application log.

A Report.wer is the text report Windows keeps for every crash, hang or other problem report
(ProgramData\\Microsoft\\Windows\\WER\\ReportArchive|ReportQueue\\<id>\\Report.wer, and the same
under each user's AppData\\Local). It names the program that failed by its full path, when it
failed, the module and exception of a crash, and every module loaded at the time -- which makes
it evidence that the program ran, often the only one left for a binary deleted afterwards.

The report is "Key=Value" lines, normally UTF-16. The signature names (Sig[n].Name) are written in
the system's language, so signatures are read by their position for the event types whose layout
is documented, and the English names are only a fallback for the others.

The Application log carries the same facts: Application Error 1000, Application Hang 1002 and the
Windows Error Reporting 1001 record of each report. Their values were indexed but never read, so a
crash showed as "Windows event 1000" with no program in it.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import PureWindowsPath

# Cap on what one report may contribute; a real one is a few KiB with a few hundred modules.
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_LOADED_MODULES = 1000

_KEY_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9_.\[\]]*)=(.*)$")
_INDEXED_KEY = re.compile(r"^(Sig|DynamicSig|UI|LoadedModule|State|OsInfo|FriendlyEventName)\[(\d+)\](?:\.(Name|Value|Key))?$")

# Signature layout (P1..Pn of the 1001 record, Sig[0..n-1] of a Report.wer) by event type.
_CRASH_LAYOUT = ("app_name", "app_version", "app_timestamp", "module_name", "module_version", "module_timestamp", "exception_code", "exception_offset")
_BEX_LAYOUT = ("app_name", "app_version", "app_timestamp", "module_name", "module_version", "module_timestamp", "exception_offset", "exception_code", "exception_data")
_HANG_LAYOUT = ("app_name", "app_version", "app_timestamp", "hang_signature", "hang_type")
_LAYOUTS: dict[str, tuple[str, ...]] = {
    "appcrash": _CRASH_LAYOUT,
    "moappcrash": _CRASH_LAYOUT,
    "bex": _BEX_LAYOUT,
    "bex64": _BEX_LAYOUT,
    "apphangb1": _HANG_LAYOUT,
    "apphangxprocb1": _HANG_LAYOUT,
    "moapphang": _HANG_LAYOUT,
    "moapphangxproc": _HANG_LAYOUT,
}
# English signature names, for event types without a known layout on an English system.
_ENGLISH_SIG_NAMES = {
    "application name": "app_name",
    "application version": "app_version",
    "fault module name": "module_name",
    "fault module version": "module_version",
    "exception code": "exception_code",
    "exception offset": "exception_offset",
}

# Application Error 1000 and Application Hang 1002, in the order their EventData lists them when
# the values carry no names (pre-Vista style records, kept by EvtxECmd as one comma-joined string).
_EVENT_1000_FIELDS = (
    "AppName", "AppVersion", "AppTimeStamp", "ModuleName", "ModuleVersion", "ModuleTimeStamp", "ExceptionCode",
    "FaultingOffset", "ProcessId", "ProcessCreationTime", "AppPath", "ModulePath", "IntegratorReportId",
    "PackageFullName", "PackageRelativeAppId",
)
_EVENT_1002_FIELDS = (
    "AppName", "AppVersion", "ProcessID", "StartTime", "TerminationTime", "ExeFileName", "ReportID",
    "PackageFullName", "PackageRelativeAppId", "HangType",
)
_EVENT_1001_FIELDS = (
    "Bucket", "BucketType", "EventName", "Response", "CabId", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10",
    "AttachedFiles", "StorePath", "AnalysisSymbol", "Rechecking", "ReportId", "ReportStatus", "HashedBucket", "CabGuid",
)

# A report about the process that holds the credentials: an LSASS process dump through WER
# (silent process exit, WerFault/WerFaultSecure) is a known way to steal them.
_CREDENTIAL_PROCESS_NAMES = {"lsass.exe"}

_CRASH_DUMP_SUFFIXES = (".dmp", ".mdmp", ".hdmp")
_CRASH_DUMP_DIRS = ("/microsoft/windows/wer/", "/crashdumps/", "/windows/minidump/", "/livekernelreports/")


def is_wer_report_path(path: str) -> bool:
    return str(path or "").lower().endswith(".wer")


def is_windows_crash_dump_path(path: str) -> bool:
    """A crash dump Windows wrote for one program (WER, CrashDumps, Minidump): not a memory image."""
    lowered = "/" + str(path or "").replace("\\", "/").lower().lstrip("/")
    return lowered.endswith(_CRASH_DUMP_SUFFIXES) and any(part in lowered for part in _CRASH_DUMP_DIRS)


def decode_report_bytes(payload: bytes) -> str:
    if payload.startswith((b"\xff\xfe", b"\xfe\xff")):
        return payload.decode("utf-16", errors="replace")
    # UTF-16LE without a BOM: every other byte of the ASCII keys is zero.
    if len(payload) >= 4 and payload[1:2] == b"\x00" and payload[3:4] == b"\x00":
        return payload.decode("utf-16-le", errors="replace")
    if payload.startswith(b"\xef\xbb\xbf"):
        payload = payload[3:]
    return payload.decode("utf-8", errors="replace")


def filetime_to_iso(value: object) -> str | None:
    try:
        ticks = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if ticks <= 0:
        return None
    try:
        moment = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None
    if moment.year < 1990 or moment.year > 2100:
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _signature_fields(event_type: str | None, values: dict[int, str], names: dict[int, str], *, first_index: int) -> dict[str, str]:
    """Signature values by meaning. ``first_index`` is 0 for Sig[n] and 1 for P1..Pn."""
    layout = _LAYOUTS.get(str(event_type or "").strip().lower())
    fields: dict[str, str] = {}
    if layout:
        for position, field in enumerate(layout):
            value = values.get(position + first_index)
            if value not in (None, ""):
                fields[field] = value
        return fields
    for index, name in names.items():
        field = _ENGLISH_SIG_NAMES.get(str(name or "").strip().lower())
        if field and values.get(index) not in (None, ""):
            fields[field] = values[index]
    return fields


def parse_wer_report(text: str) -> dict | None:
    """The facts of one Report.wer, or None when the text is not a WER report."""
    plain: dict[str, str] = {}
    sig_values: dict[int, str] = {}
    sig_names: dict[int, str] = {}
    dynamic: dict[int, dict[str, str]] = {}
    modules: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("﻿")
        match = _KEY_LINE.match(line)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        indexed = _INDEXED_KEY.match(key)
        if not indexed:
            plain.setdefault(key, value)
            continue
        family, index, part = indexed.group(1), int(indexed.group(2)), indexed.group(3)
        if family == "Sig":
            (sig_names if part == "Name" else sig_values)[index] = value
        elif family == "DynamicSig":
            dynamic.setdefault(index, {})[part or "Value"] = value
        elif family == "LoadedModule" and value and len(modules) < MAX_LOADED_MODULES:
            modules.append(value)
    if "EventType" not in plain and not sig_values:
        return None
    friendly_event_name = plain.get("FriendlyEventName")
    event_type = plain.get("EventType")
    signature = _signature_fields(event_type, sig_values, sig_names, first_index=0)
    return {
        "event_type": event_type,
        "friendly_event_name": friendly_event_name,
        "event_time": filetime_to_iso(plain.get("EventTime")),
        "upload_time": filetime_to_iso(plain.get("UploadTime")),
        "report_type": plain.get("ReportType"),
        "report_id": plain.get("ReportIdentifier"),
        "integrator_report_id": plain.get("IntegratorReportIdentifier"),
        "app_name": plain.get("AppName"),
        "app_path": plain.get("AppPath"),
        "ns_app_name": plain.get("NsAppName"),
        "target_app_id": plain.get("TargetAppId"),
        "target_app_version": plain.get("TargetAppVer"),
        "is_fatal": plain.get("IsFatal"),
        "consent": plain.get("Consent"),
        "signature": signature,
        "signature_pairs": [
            {"name": sig_names.get(index), "value": sig_values.get(index)}
            for index in sorted(set(sig_names) | set(sig_values))
        ],
        "dynamic_signature": [
            {"name": item.get("Name"), "value": item.get("Value")} for _, item in sorted(dynamic.items())
        ],
        "loaded_modules": modules,
    }


def _user_from_path(path: str) -> str | None:
    parts = [part for part in str(path or "").replace("/", "\\").split("\\") if part]
    for index, part in enumerate(parts[:-1]):
        if part.lower() == "users" and index + 1 < len(parts):
            candidate = parts[index + 1]
            if candidate.lower() not in {"public", "default", "all users", "default user"}:
                return candidate
    return None


def _basename(path: str | None) -> str | None:
    text = str(path or "").strip()
    if not text:
        return None
    return PureWindowsPath(text).name or None


_CRASH_EVENT_TYPES = {"appcrash", "moappcrash", "bex", "bex64"}
_HANG_EVENT_TYPES = {"apphangb1", "apphangxprocb1", "moapphang", "moapphangxproc"}


def _kind(event_type: str | None) -> str:
    # Only the documented types: other names that merely contain "crash" (crashpad_log, the
    # Chromium crash handler's non-critical upload) are not a crash of the program they name.
    lowered = str(event_type or "").strip().lower()
    if lowered in _HANG_EVENT_TYPES:
        return "hang"
    if lowered in _CRASH_EVENT_TYPES:
        return "crash"
    return "report"


def _message(kind: str, app_name: str | None, wer: dict) -> str:
    app = app_name or "unknown program"
    if kind == "crash":
        module = wer.get("module_name")
        code = wer.get("exception_code")
        details = ", ".join(part for part in [f"module {module}" if module else None, f"exception {code}" if code else None] if part)
        return f"Application crash: {app}{f' ({details})' if details else ''}"
    if kind == "hang":
        return f"Application hang: {app}"
    event_name = wer.get("event_type") or "report"
    return f"Windows Error Reporting: {event_name}{f' - {app_name}' if app_name else ''}"


def _apply_common(document: dict, *, kind: str, app_name: str | None, app_path: str | None, wer: dict) -> None:
    """Fields every WER source fills the same way: program, message, tags and the LSASS mark."""
    process = document.setdefault("process", {})
    if app_path:
        process["path"] = app_path
    if app_name:
        process["name"] = app_name
    elif app_path:
        process["name"] = _basename(app_path)
    event = document.setdefault("event", {})
    event["message"] = _message(kind, process.get("name") if kind != "report" else app_name, wer)
    event["action"] = {"crash": "application_crash", "hang": "application_hang"}.get(kind, "wer_report")
    tags = set(document.get("tags") or []) | {"wer"}
    if kind in {"crash", "hang"}:
        tags.add(f"application_{kind}")
        if process.get("name") or process.get("path"):
            document.setdefault("execution", {}).update(
                {
                    "source": "wer",
                    "program_name": process.get("name"),
                    "is_execution_confirmed": True,
                    "confidence": "medium",
                    "interpretation": "A Windows Error Reporting record shows the program was running when it failed",
                }
            )
    # A crash is routine; only a report about the credential store process deserves attention.
    severity = "low" if kind in {"crash", "hang"} else "info"
    if str(process.get("name") or "").lower() in _CREDENTIAL_PROCESS_NAMES:
        severity = "high"
        tags |= {"credential_access", "suspicious"}
        reasons = set(document.get("suspicious_reasons") or [])
        reasons.add("wer_report_for_lsass")
        document["suspicious_reasons"] = sorted(reasons)
        document["risk_score"] = max(int(document.get("risk_score") or 0), 70)
    event["severity"] = severity
    document["tags"] = sorted(tags)
    document["wer"] = {key: value for key, value in wer.items() if value not in (None, "", [], {})}


def report_row(parsed: dict, *, source_path: str) -> dict:
    """The row normalize_row receives for one Report.wer."""
    return {
        "TimeCreated": parsed.get("event_time"),
        "SourceFile": source_path,
        "EventType": parsed.get("event_type"),
        "AppName": parsed.get("app_name"),
        "AppPath": parsed.get("app_path"),
        "_wer": parsed,
    }


def normalize_wer_report_row(document: dict, row: dict, artifact_meta: dict) -> dict:
    parsed = row.get("_wer") if isinstance(row.get("_wer"), dict) else {}
    source_path = str(row.get("SourceFile") or artifact_meta.get("source_path") or "")
    signature = parsed.get("signature") or {}
    app_path = parsed.get("app_path")
    app_name = parsed.get("app_name") or signature.get("app_name") or _basename(app_path)
    kind = _kind(parsed.get("event_type"))
    document["artifact"]["type"] = "wer"
    document["artifact"]["parser"] = "wer_report"
    document["source_file"] = source_path
    document["source_tool"] = "native_wer"
    document["source_format"] = "wer"
    document["event"].update({"category": "execution" if kind != "report" else "system", "type": f"wer_{kind}"})
    if not document["user"].get("name"):
        document["user"]["name"] = _user_from_path(source_path)
    wer = {
        "artifact_type": "wer_report",
        "source_file": source_path,
        "event_type": parsed.get("event_type"),
        "friendly_event_name": parsed.get("friendly_event_name"),
        "report_type": parsed.get("report_type"),
        "report_id": parsed.get("report_id"),
        "app_name": app_name,
        "app_path": app_path,
        "app_version": signature.get("app_version") or parsed.get("target_app_version"),
        "module_name": signature.get("module_name"),
        "module_version": signature.get("module_version"),
        "exception_code": signature.get("exception_code"),
        "exception_offset": signature.get("exception_offset"),
        "hang_type": signature.get("hang_type"),
        "upload_time": parsed.get("upload_time"),
        "is_fatal": parsed.get("is_fatal"),
        "loaded_modules": parsed.get("loaded_modules") or [],
        "loaded_module_count": len(parsed.get("loaded_modules") or []),
        "signature": [f"{item.get('name') or ''}={item.get('value') or ''}" for item in parsed.get("signature_pairs") or []],
    }
    _apply_common(document, kind=kind, app_name=app_name, app_path=app_path, wer=wer)
    document["_preserve_risk_score"] = bool(document.get("risk_score"))
    return document


# --- Application log records -------------------------------------------------------------------


def _positional_values(event_data: dict) -> list[str]:
    """Unnamed EventData values: Data1..DataN (native parser) or EvtxECmd's comma-joined Data."""
    numbered = sorted(
        ((int(key[4:]), value) for key, value in event_data.items() if re.fullmatch(r"Data\d+", str(key))),
        key=lambda item: item[0],
    )
    if numbered:
        return [str(value) for _, value in numbered]
    payload = (event_data.get("payload_columns") or {}).get("Payload") if isinstance(event_data.get("payload_columns"), dict) else None
    data = None
    if isinstance(payload, str) and payload.strip().startswith("{"):
        try:
            data = (json.loads(payload).get("EventData") or {}).get("Data")
        except (ValueError, AttributeError):
            data = None
    if data is None:
        data = event_data.get("Data")
    if isinstance(data, dict):
        data = data.get("#text")
    if isinstance(data, list):
        return [str(item.get("#text") if isinstance(item, dict) else item) for item in data]
    if isinstance(data, str) and data:
        return [part.strip() for part in data.split(", ")]
    return []


def _fields(event_data: dict, names: tuple[str, ...], *, identifying: str) -> dict[str, str]:
    """Named values when the record has them, else the unnamed ones by position.

    ``identifying`` is the name every named record of this kind carries: the parsers add a few
    generic names of their own (ProcessId) to records whose values are unnamed.
    """
    lowered = {str(key).lower(): value for key, value in event_data.items()}
    if lowered.get(identifying.lower()) not in (None, ""):
        return {name: str(lowered[name.lower()]) for name in names if lowered.get(name.lower()) not in (None, "")}
    return {name: value for name, value in zip(names, _positional_values(event_data)) if value not in (None, "")}


def _pid(value: str | None) -> int | None:
    text = str(value or "").strip().lower()
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


def apply_wer_event_fields(document: dict, *, event_id: int | None, provider: str | None, event_data: dict | None) -> bool:
    """Read the program out of an Application Error/Hang or WER record. True when it was one."""
    provider_name = str(provider or "").strip().lower()
    event_data = event_data if isinstance(event_data, dict) else {}
    if event_id == 1000 and provider_name == "application error":
        values = _fields(event_data, _EVENT_1000_FIELDS, identifying="AppName")
        app_path = values.get("AppPath")
        wer = {
            "artifact_type": "application_error_event",
            "app_name": values.get("AppName"),
            "app_path": app_path,
            "app_version": values.get("AppVersion"),
            "module_name": values.get("ModuleName"),
            "module_version": values.get("ModuleVersion"),
            "module_path": values.get("ModulePath"),
            "exception_code": values.get("ExceptionCode"),
            "exception_offset": values.get("FaultingOffset"),
            "report_id": values.get("IntegratorReportId"),
        }
        _apply_common(document, kind="crash", app_name=values.get("AppName"), app_path=app_path, wer=wer)
        pid = _pid(values.get("ProcessId"))
        if pid is not None:
            document.setdefault("process", {})["pid"] = pid
        return True
    if event_id == 1002 and provider_name == "application hang":
        values = _fields(event_data, _EVENT_1002_FIELDS, identifying="AppName")
        wer = {
            "artifact_type": "application_hang_event",
            "app_name": values.get("AppName"),
            "app_path": values.get("ExeFileName"),
            "app_version": values.get("AppVersion"),
            "hang_type": values.get("HangType"),
            "report_id": values.get("ReportID"),
        }
        _apply_common(document, kind="hang", app_name=values.get("AppName"), app_path=values.get("ExeFileName"), wer=wer)
        pid = _pid(values.get("ProcessID"))
        if pid is not None:
            document.setdefault("process", {})["pid"] = pid
        return True
    if event_id == 1001 and provider_name == "windows error reporting":
        values = _fields(event_data, _EVENT_1001_FIELDS, identifying="EventName")
        event_name = values.get("EventName")
        kind = _kind(event_name)
        p_values = {index: values[f"P{index}"] for index in range(1, 11) if values.get(f"P{index}")}
        signature = _signature_fields(event_name, p_values, {}, first_index=1)
        app_name = signature.get("app_name") if kind != "report" else None
        wer = {
            "artifact_type": "wer_event",
            "event_type": event_name,
            "report_id": values.get("ReportId"),
            "report_status": values.get("ReportStatus"),
            "bucket": values.get("Bucket"),
            "app_name": app_name,
            "app_version": signature.get("app_version"),
            "module_name": signature.get("module_name"),
            "module_version": signature.get("module_version"),
            "exception_code": signature.get("exception_code"),
            "exception_offset": signature.get("exception_offset"),
            "hang_type": signature.get("hang_type"),
            "store_path": values.get("StorePath"),
            "attached_files": values.get("AttachedFiles"),
            "signature": [f"P{index}={value}" for index, value in sorted(p_values.items())],
        }
        # P1..P10 mean something else for every other report type (P1 is not a program there),
        # so app_name stays empty for them and the record keeps only its signature.
        _apply_common(document, kind=kind, app_name=app_name, app_path=None, wer=wer)
        return True
    return False
