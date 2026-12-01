"""Offline persistence checks with PyrsistenceSniper (MIT, Hexastrike).

PyrsistenceSniper reads a Windows or Linux collection the way it sits on disk
(the folder that holds ``Windows/`` or ``etc/``) and reports every persistence
mechanism it knows: 125 Windows checks (Run keys, services, COM hijacks, LSA,
Winlogon, WMI, Office, IFEO, print monitors, ...) and 41 Linux checks (cron,
systemd, udev, PAM, SSH, shell startup, kernel modules, ...). On Windows each
finding carries the Authenticode signer of the file it points at when the
signature verifies, and on both systems a change time taken only from evidence
a copy cannot rewrite ($MFT, event logs, a bodyfile).

Kairon runs it as a separate program from its own virtual environment and reads
the CSV report, the tool's stable interface; its Python API is not imported, so
an upstream refactor cannot break ingest. Each finding becomes one persistence
event; the scan's own gaps (a hive it could not read, a check that failed) are
kept on the evidence's run record, not raised as findings.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any, Iterable

from app.core.config import get_settings
from app.core.storage import build_evidence_root, evidence_staging_dir


PARSER_NAME = "pyrsistencesniper"
ARTIFACT_TYPE = "persistence_sniper"
EVENT_TYPE = "persistence_check_finding"
ARTIFACT_LABEL = "Persistence checks (PyrsistenceSniper)"

# The tool's own exit codes: 0 complete, 2 complete report with gaps it lists as ERROR rows.
_USABLE_EXIT_CODES = {0, 2}
_MAX_ROOT_DEPTH = 6
_ARCHIVE_SUFFIXES = {".zip", ".7z"}
_ERROR_SEVERITY = "ERROR"
_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
# CSV cells the tool quoted against spreadsheet formula injection start with "'" + one of these.
_FORMULA_TRIGGERS = ("=", "+", "-", "@")

# Archive members the Windows checks read, relative to the folder that holds Windows/.
# Used only when the collection was not unpacked on disk: a partial extraction of what
# the tool can use, never the whole archive.
_WINDOWS_ARCHIVE_MEMBERS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"^\$MFT$",
        r"^Windows/System32/config/(?:SYSTEM|SOFTWARE|SAM|SECURITY|DEFAULT)(?:\.LOG[12])?$",
        r"^Windows/System32/Tasks/.+",
        r"^Windows/System32/wbem/Repository/.+",
        r"^Windows/System32/GroupPolicy/.+",
        r"^Windows/System32/WindowsPowerShell/v1\.0/[^/]*profile\.ps1$",
        r"^Windows/System32/winevt/Logs/(?:Security|System|Microsoft-Windows-TaskScheduler%4Operational|Microsoft-Windows-Sysmon%4Operational)\.evtx$",
        r"^Windows/Setup/Scripts/.+",
        r"^ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/.+",
        r"^ProgramData/Microsoft/Network/Downloader/.+",
        r"^Users/[^/]+/NTUSER\.DAT(?:\.LOG[12])?$",
        r"^Users/[^/]+/AppData/Local/Microsoft/Windows/UsrClass\.dat(?:\.LOG[12])?$",
        r"^Users/[^/]+/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/.+",
        r"^Users/[^/]+/AppData/Roaming/Microsoft/(?:Templates|Excel/XLSTART|Word/STARTUP|AddIns)/.+",
        r"^Users/[^/]+/AppData/Local/Microsoft/Windows Terminal/settings\.json$",
        r"^Users/[^/]+/AppData/Local/Packages/Microsoft\.WindowsTerminal[^/]*/LocalState/settings\.json$",
        r"^Users/[^/]+/Documents/(?:WindowsPowerShell|PowerShell)/[^/]*profile\.ps1$",
    )
)
_WINDOWS_ANCHOR = re.compile(r"(?:^|/)Windows/System32/config/(?:SYSTEM|SOFTWARE)$", re.IGNORECASE)


@dataclass(frozen=True)
class CollectionRoot:
    path: Path
    os_name: str  # "windows" | "linux"
    label: str  # path relative to the evidence folder, for display and stable ids


def _python_path() -> Path:
    settings = get_settings()
    return Path(getattr(settings, "pyrsistencesniper_python", "") or "/opt/pyrsistencesniper/bin/python")


def _timeout_seconds() -> int | None:
    settings = get_settings()
    value = int(getattr(settings, "pyrsistencesniper_timeout_seconds", 0) or 0)
    return value if value > 0 else None


@lru_cache(maxsize=1)
def detect_persistence_sniper_backend() -> dict[str, Any]:
    python = _python_path()
    result: dict[str, Any] = {"backend": PARSER_NAME, "available": False, "path": str(python), "version": "", "error": None}
    if not python.exists():
        result["error"] = f"PyrsistenceSniper environment not found at {python}"
        return result
    try:
        completed = subprocess.run(
            [str(python), "-I", "-c", "import importlib.metadata as m; print(m.version('pyrsistencesniper'))"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
        return result
    if completed.returncode != 0:
        result["error"] = (completed.stderr or completed.stdout or "pyrsistencesniper is not installed").strip()[-500:]
        return result
    result["available"] = True
    result["version"] = (completed.stdout or "").strip()
    return result


# --- Where the collection is ---------------------------------------------------------------


def _search_bases(case_id: str, evidence_id: str) -> list[Path]:
    root = build_evidence_root(case_id, evidence_id)
    return [evidence_staging_dir(case_id, evidence_id), root / "extracted", root / "original_folder", root / "derived" / "pyrsistencesniper" / "tree"]


def _child(directory: Path, name: str) -> Path | None:
    """The entry of a directory with this name, ignoring case (collections keep Windows' casing)."""
    exact = directory / name
    if exact.exists():
        return exact
    try:
        for entry in directory.iterdir():
            if entry.name.lower() == name.lower():
                return entry
    except OSError:
        return None
    return None


def _is_windows_root(directory: Path) -> bool:
    current: Path | None = directory
    for part in ("Windows", "System32", "config"):
        current = _child(current, part) if current else None
        if current is None or not current.is_dir():
            return False
    return any(_child(current, hive) is not None for hive in ("SYSTEM", "SOFTWARE"))


def _is_macos_root(directory: Path) -> bool:
    """A macOS system folder. Its private/ holds a complete etc/ that would pass for Linux."""
    return (directory / "System" / "Library" / "CoreServices").is_dir() or (directory / "private" / "etc").is_dir()


def _is_linux_root(directory: Path) -> bool:
    etc = directory / "etc"
    if not etc.is_dir() or _is_macos_root(directory):
        return False
    return any((etc / name).exists() for name in ("passwd", "os-release", "crontab", "fstab", "hostname", "systemd"))


def find_collection_roots(case_id: str, evidence_id: str) -> list[CollectionRoot]:
    """Every folder of the evidence that holds a Windows or Linux system, outermost first."""
    evidence_root = build_evidence_root(case_id, evidence_id)
    roots: list[CollectionRoot] = []
    seen: set[Path] = set()

    def visit(directory: Path, depth: int) -> None:
        resolved = directory.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        os_name = "windows" if _is_windows_root(directory) else "linux" if _is_linux_root(directory) else None
        if os_name:
            try:
                label = str(directory.relative_to(evidence_root))
            except ValueError:
                label = directory.name
            roots.append(CollectionRoot(path=directory, os_name=os_name, label=label))
            return  # a system's own folders hold no second system
        if _is_macos_root(directory):
            return  # the tool has no macOS checks, and nothing under it is another system
        if depth >= _MAX_ROOT_DEPTH:
            return
        try:
            children = sorted(entry for entry in directory.iterdir() if entry.is_dir() and not entry.is_symlink())
        except OSError:
            return
        for child in children:
            visit(child, depth + 1)

    for base in _search_bases(case_id, evidence_id):
        if base.is_dir():
            visit(base, 0)
    return roots


def _archive_member_paths(archive: Path) -> list[str]:
    completed = subprocess.run(["7z", "l", "-slt", "-ba", str(archive)], capture_output=True, text=True, timeout=600, check=False)
    if completed.returncode != 0:
        return []
    paths: list[str] = []
    is_dir = False
    current = ""
    for line in completed.stdout.splitlines() + [""]:
        if line.startswith("Path = "):
            current = line.removeprefix("Path = ").strip()
            is_dir = False
        elif line.startswith("Folder = "):
            is_dir = line.strip().endswith("+")
        elif line.startswith("Attributes = ") and line.removeprefix("Attributes = ").startswith("D"):
            is_dir = True
        elif not line.strip() and current:
            if not is_dir:
                paths.append(current)
            current = ""
    return paths


def select_windows_archive_members(members: Iterable[str]) -> list[str]:
    """Archive members the Windows checks read, under every prefix that holds a SYSTEM or SOFTWARE hive."""
    normalized = [(member, member.replace("\\", "/").lstrip("/")) for member in members]
    prefixes: set[str] = set()
    for _member, path in normalized:
        match = _WINDOWS_ANCHOR.search(path)
        if match:
            prefixes.add(path[: match.start()].rstrip("/"))
    selected: list[str] = []
    for member, path in normalized:
        for prefix in prefixes:
            if prefix and not path.lower().startswith(prefix.lower() + "/"):
                continue
            relative = path[len(prefix) + 1 :] if prefix else path
            if any(pattern.match(relative) for pattern in _WINDOWS_ARCHIVE_MEMBERS):
                selected.append(member)
                break
    return selected


def extract_windows_members_from_archives(case_id: str, evidence_id: str) -> list[str]:
    """Unpack, from the evidence's original archive, only the members the Windows checks read.

    For collections ingested without unpacking the system folders (raw discovery keeps only
    what the selected parsers need). Returns the archives used, empty when none applied."""
    evidence_root = build_evidence_root(case_id, evidence_id)
    archives = sorted(path for path in (evidence_root / "original").glob("*") if path.is_file() and path.suffix.lower() in _ARCHIVE_SUFFIXES)
    target = evidence_root / "derived" / "pyrsistencesniper" / "tree"
    used: list[str] = []
    for archive in archives:
        members = select_windows_archive_members(_archive_member_paths(archive))
        if not members:
            continue
        target.mkdir(parents=True, exist_ok=True)
        list_file = target.parent / f"{archive.name}.members.txt"
        list_file.write_text("\n".join(members) + "\n", encoding="utf-8")
        completed = subprocess.run(
            ["7z", "x", str(archive), f"-o{target}", "-scsUTF-8", f"@{list_file}", "-y", "-aos", "-spd"],
            capture_output=True,
            text=True,
            timeout=_timeout_seconds() or 3600,
            check=False,
        )
        if completed.returncode in {0, 1}:  # 1: warnings (a locked or odd member); what was read is usable
            used.append(archive.name)
    return used


# --- Running the tool ------------------------------------------------------------------------


def run_scan(root: CollectionRoot, output_csv: Path) -> dict[str, Any]:
    """Scan one collection root into a CSV with every severity; read_report decides what is kept."""
    python = _python_path()
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(python),
        "-I",
        "-m",
        "pyrsistencesniper",
        str(root.path),
        "--os",
        root.os_name,
        "--format",
        "csv",
        "--min-severity",
        "info",
        "--output",
        str(output_csv),
    ]
    env = dict(os.environ)
    # The LOLBAS/GTFOBins lists the image fetched at build time (backend/Dockerfile) live here.
    cache = python.parent.parent / "cache"
    if cache.is_dir():
        env["XDG_CACHE_HOME"] = str(cache)
    completed = subprocess.run(command, capture_output=True, text=True, timeout=_timeout_seconds(), check=False, env=env)
    stderr = (completed.stderr or "").strip()
    if completed.returncode not in _USABLE_EXIT_CODES or not output_csv.is_file():
        raise RuntimeError(f"PyrsistenceSniper exited with {completed.returncode}: {stderr[-800:] or 'no output'}")
    return {"exit_code": completed.returncode, "incomplete": completed.returncode == 2}


def _clean_cell(value: str | None) -> str:
    text = str(value or "")
    if len(text) > 1 and text[0] == "'" and text.lstrip("'").lstrip().startswith(_FORMULA_TRIGGERS):
        return text[1:]
    return text


def read_report(path: Path) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """(findings, gaps) of one CSV report. Gaps are the tool's ERROR rows: what it could not read."""
    findings: list[dict[str, str]] = []
    gaps: list[dict[str, str]] = []
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            clean = {str(key or "").strip(): _clean_cell(value) for key, value in row.items()}
            severity = clean.get("Severity", "").strip().upper()
            if severity == _ERROR_SEVERITY:
                outcome = clean.get("Value", "")
                check_id = clean.get("Check ID", "")
                # A failed check names itself; a source the tool could not read has an outcome code
                # (NOT_COLLECTED...); anything else is a caveat about a source it did read.
                kind = "check_failed" if check_id else "not_read" if re.fullmatch(r"[A-Z_]+", outcome.strip()) else "caveat"
                gaps.append({"source": clean.get("Path", ""), "outcome": outcome, "check_id": check_id, "detail": clean.get("Description", ""), "kind": kind})
            elif severity in _SEVERITY_ORDER and keep_finding(clean):
                findings.append(clean)
    return findings, gaps


def keep_finding(row: dict[str, str]) -> bool:
    """MEDIUM and HIGH as the tool reports them, plus a LOW or INFO entry Kairon's own persistence
    rules would flag: a user-writable path, or PowerShell run hidden, encoded or bypassing policy.

    LOW and INFO are entries the tool's allow rules matched, often on the name alone, so a task
    named like a vendor updater that runs PowerShell from a profile folder is reported LOW. The
    rest of them (about 1,200-1,500 per Windows host) are OS and vendor defaults and are left out."""
    severity = row.get("Severity", "").strip().upper()
    if _SEVERITY_ORDER.get(severity, -1) >= _SEVERITY_ORDER["MEDIUM"]:
        return True
    if severity not in {"LOW", "INFO"}:
        return False
    return bool(kairon_rule_reasons(row.get("Value", "")))


def kairon_rule_reasons(value: str) -> list[str]:
    from app.services.startup_persistence import POWERSHELL_FLAG_RE, USER_WRITABLE_RE, _SYSTEM_FOLDER_VARIABLES

    text = str(value or "")
    for pattern, folder in _SYSTEM_FOLDER_VARIABLES:
        text = pattern.sub(lambda _match, folder=folder: folder, text)
    reasons: list[str] = []
    if USER_WRITABLE_RE.search(text):
        reasons.append("user_writable_path")
    if POWERSHELL_FLAG_RE.search(text):
        reasons.append("suspicious_powershell_flags")
    return reasons


# --- Kairon events ---------------------------------------------------------------------------


def _bool(value: str | None) -> bool | None:
    text = str(value or "").strip().lower()
    if text == "true":
        return True
    if text == "false":
        return False
    return None


def _utc(value: str | None) -> str | None:
    """The tool writes "YYYY-MM-DD HH:MM:SS" in UTC."""
    text = str(value or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC).isoformat()
        except ValueError:
            continue
    return None


_WINDOWS_PATH_RE = re.compile(r"([A-Za-z]:\\[^\"'|<>]+?\.(?:exe|dll|sys|ocx|cpl|scr|ps1|bat|cmd|vbs|js|hta|com|msi))\b", re.IGNORECASE)
_POSIX_PATH_RE = re.compile(r"(?:^|\s|=|\")(/[^\s\"';|&]+)")


def _target_path(value: str, os_name: str) -> str | None:
    match = _WINDOWS_PATH_RE.search(value or "") if os_name == "windows" else _POSIX_PATH_RE.search(value or "")
    return match.group(1).strip() if match else None


def _risk(row: dict[str, str]) -> tuple[str, int, list[str]]:
    """Severity as the tool assigns it: HIGH is a block rule match. MEDIUM means no rule matched
    either way, so it stays a candidate for review, not an alert."""
    severity = row.get("Severity", "").strip().upper()
    reasons = [f"pyrsistencesniper_{severity.lower()}"] if severity else []
    if _bool(row.get("LOLBin")):
        reasons.append("lolbin_launcher")
    notes = row.get("Triage Notes", "").strip()
    if severity == "HIGH":
        return "high", 80, reasons
    if severity == "MEDIUM":
        return "medium", 35 if notes else 25, reasons
    # A LOW/INFO entry is only kept when Kairon's own rules flag it (keep_finding).
    reasons.append("kairon_rule_over_tool_allow")
    return "medium", 40, reasons


def _stable_id(*parts: Any) -> str:
    digest = hashlib.sha256("|".join(str(part or "") for part in parts).encode("utf-8", errors="ignore")).hexdigest()
    return f"pyrsistencesniper-{digest[:32]}"


def build_document(
    *,
    case_id: str,
    evidence_id: str,
    artifact_id: str,
    root: CollectionRoot,
    row: dict[str, str],
    host: str | None,
    tool_version: str,
) -> dict[str, Any]:
    location = row.get("Path", "").strip()
    value = row.get("Value", "").strip()
    technique = row.get("Technique", "").strip() or row.get("Check ID", "").strip()
    check_id = row.get("Check ID", "").strip()
    mitre_id = row.get("MITRE ID", "").strip()
    severity = row.get("Severity", "").strip().upper()
    last_change = _utc(row.get("Last Change")) if row.get("Change Evidence", "").strip().upper() == "RESOLVED" else None
    risk_level, risk_score, risk_reasons = _risk(row)
    target = _target_path(value, root.os_name)
    signer = row.get("Signer", "").strip() or None
    sha256 = row.get("SHA256", "").strip().lower() or None
    reported_host = row.get("Hostname", "").strip() or None
    host_name = host or reported_host
    is_registry = location.upper().startswith(("HKLM\\", "HKU\\", "HKCU\\", "HKCR\\"))
    os_label = "Windows" if root.os_name == "windows" else "Linux"
    snippet = f"{technique}: {value or location}"
    detail = {
        "check_id": check_id,
        "technique": technique,
        "mitre_id": mitre_id,
        "severity": severity,
        "access_gained": row.get("Access Gained", "").strip() or None,
        "signer": signer,
        "sha256": sha256,
        "exists": _bool(row.get("Exists")),
        "lolbin": _bool(row.get("LOLBin")),
        "launcher": row.get("Launcher", "").strip() or None,
        "builtin": _bool(row.get("Builtin")),
        "os_directory": _bool(row.get("OS Directory")),
        "last_change": last_change,
        "change_source": row.get("Change Source", "").strip() or None,
        "change_evidence": row.get("Change Evidence", "").strip() or None,
        "triage_notes": row.get("Triage Notes", "").strip() or None,
        "description": row.get("Description", "").strip() or None,
        "references": [item.strip() for item in row.get("References", "").split("|") if item.strip()],
        "collection_root": root.label,
        "tool_version": tool_version,
    }
    tags = ["persistence", PARSER_NAME, root.os_name]
    if mitre_id:
        tags.append(mitre_id)
    if severity == "HIGH":
        tags.append("suspicious")
    document: dict[str, Any] = {
        "event_id": _stable_id(case_id, evidence_id, root.label, check_id, location, value),
        "case_id": case_id,
        "evidence_id": evidence_id,
        "artifact_id": artifact_id,
        "source_file": location,
        "source_tool": PARSER_NAME,
        "source_format": "pyrsistencesniper_csv",
        "@timestamp": last_change,
        "timestamp_precision": "second" if last_change else None,
        "timestamp_semantics": "persistence_last_change" if last_change else None,
        "timezone": "UTC" if last_change else None,
        "os": {"type": root.os_name, "version": None},
        "host": {"name": host_name, "hostname": host_name, "ip": [], "os": os_label},
        "user": {"name": None},
        "artifact": {"type": ARTIFACT_TYPE, "name": ARTIFACT_LABEL, "source_path": root.label, "parser": PARSER_NAME},
        "event": {
            "category": "persistence",
            "type": EVENT_TYPE,
            "action": EVENT_TYPE,
            "severity": risk_level,
            "message": snippet,
            "timeline_include": bool(last_change),
        },
        "persistence": {
            "name": technique,
            "mechanism": technique,
            "category": check_id,
            "location": location,
            "path": target or value,
            "command": value,
            "source": PARSER_NAME,
            "last_modified": last_change,
            **detail,
        },
        "threat": {"technique": {"id": mitre_id or None, "name": technique}},
        "process": {"name": PurePosixPath((target or "").replace("\\", "/")).name or None, "command_line": value or None},
        "file": {"path": target, "name": PurePosixPath((target or "").replace("\\", "/")).name or None, "hash": {"sha256": sha256} if sha256 else {}},
        "key_entity": f"{location}\\{value}" if is_registry else (location or value),
        "key_entity_type": "registry_value" if is_registry else "file",
        "snippet": snippet,
        "summary": snippet,
        "risk_score": risk_score,
        "risk": {"level": risk_level, "reasons": risk_reasons},
        "risk_reasons": risk_reasons,
        "suspicious_reasons": risk_reasons if severity == "HIGH" else [],
        "tags": tags,
        "raw_summary": snippet,
        "search_text": " | ".join(part for part in (technique, check_id, mitre_id, location, value, signer or "", sha256 or "", host_name or "") if part),
        "raw_payload": {key: row.get(key, "") for key in row},
        "raw": {"pyrsistencesniper": detail, "path": location, "value": value},
    }
    if is_registry:
        key_path, _, value_name = location.rpartition("\\")
        document["registry"] = {"key_path": key_path or location, "value_name": value_name or None, "value_data": value, "value_data_summary": value[:512], "source": PARSER_NAME, "parser": PARSER_NAME}
    return document
