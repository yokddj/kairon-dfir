"""Raw USN journal ($UsnJrnl:$J) read with MFTECmd.

MFTECmd reads the $J stream itself (`-f $J`) and, given the volume's $MFT next to it (`-m $MFT`),
rebuilds each record's parent path. Its CSV is then normalized like an uploaded MFTECmd $J export,
so the documents are the same either way (artifact.type `usn`).
"""

from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import subprocess
import time
from urllib.parse import unquote

from app.core.config import get_settings
from app.core.storage import build_evidence_root, evidence_staging_dir, sanitize_relative_path
from app.ingest.normalizer import normalize_file
from app.ingest.raw_parsers.mftecmd_backend import _mftecmd_command, detect_mftecmd_backend
from app.ingest.raw_parsers.srumecmd_backend import _archive_paths


USN_BACKEND_CSV = "mftecmd_usn_csv"
USN_ARTIFACT_TYPE = "usn"

# How collectors name the journal's $J stream once copied out: KAPE/Velociraptor keep the ADS
# name (`$UsnJrnl:$J`, URL-encoded `%3A`), others write `$J`, `UsnJrnl_J` or `$UsnJrnl_$J`; Kairon's
# own disk-image copy writes the $J stream to a file named `$UsnJrnl`.
_USN_J_NAMES = {
    "$j",
    "$usnjrnl:$j",
    "$usnjrnl_$j",
    "$usnjrnl$j",
    "usnjrnl_j",
    "usnjrnl$j",
    "usnjrnl_$j",
    "$usnjrnl",
}
_MFT_NAMES = ("$MFT", "MFT", "MFT.bin", "$MFT.bin", "C_MFT")


def is_usn_journal_path(value: str) -> bool:
    name = unquote(str(value or "").replace("\\", "/").rsplit("/", 1)[-1]).lower()
    return name in _USN_J_NAMES


def usn_journal_sources(paths: list[str]) -> list[str]:
    return [path for path in paths if is_usn_journal_path(path)]


def _looks_like_mft(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"FILE"
    except OSError:
        return False


def _search_roots(case_id: str, evidence_id: str) -> list[Path]:
    root = build_evidence_root(case_id, evidence_id)
    return [evidence_staging_dir(case_id, evidence_id), root / "extracted", root / "original_folder", root / "original"]


def _archives(case_id: str, evidence_id: str) -> list[Path]:
    archive_dir = build_evidence_root(case_id, evidence_id) / "original"
    if not archive_dir.is_dir():
        return []
    return sorted(path for path in archive_dir.glob("*") if path.is_file() and path.suffix.lower() in {".7z", ".zip"})


def find_usn_journals(case_id: str, evidence_id: str, metadata: dict) -> list[dict]:
    """Every $J the evidence holds: already on disk (extracted, staged) or still inside its archive."""
    from app.services.indexing_profiles import _discovered_source_paths

    found: dict[str, dict] = {}
    for base in _search_roots(case_id, evidence_id):
        if not base.exists():
            continue
        for candidate in base.rglob("*"):
            if not candidate.is_file() or not is_usn_journal_path(candidate.name):
                continue
            try:
                source_path = str(candidate.relative_to(base))
            except ValueError:
                source_path = str(candidate)
            found.setdefault(source_path.replace("\\", "/").lower(), {"source_path": source_path, "path": candidate})
    for archive in _archives(case_id, evidence_id):
        for source_path in _archive_paths(archive):
            if is_usn_journal_path(source_path):
                found.setdefault(source_path.replace("\\", "/").lower(), {"source_path": source_path, "path": None, "archive": archive})
    # Paths discovery recorded but not found above (a staging folder since cleaned, say).
    for source_path in usn_journal_sources(_discovered_source_paths(metadata)):
        key = source_path.replace("\\", "/").lower()
        if key in found:
            continue
        try:
            relative = sanitize_relative_path(source_path)
        except ValueError:
            continue
        local = next((base / relative for base in _search_roots(case_id, evidence_id) if (base / relative).is_file()), None)
        if local:
            found[key] = {"source_path": source_path, "path": local}
    return sorted(found.values(), key=lambda item: str(item.get("source_path") or ""))


def _extract_from_archive(archive: Path, member: str, output_dir: Path) -> Path | None:
    output_dir.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(["7z", "e", str(archive), member, f"-o{output_dir}", "-y"], capture_output=True, text=True, timeout=600, check=False)
    if result.returncode != 0:
        return None
    wanted = unquote(member.replace("\\", "/").rsplit("/", 1)[-1]).lower()
    return next((path for path in output_dir.iterdir() if path.is_file() and unquote(path.name).lower() == wanted), None)


def _sibling_mft_on_disk(journal: Path) -> Path | None:
    # Same folder (a plain ZIP: `MFT` beside `UsnJrnl_J`), or the volume root above `$Extend`.
    for directory in (journal.parent, journal.parent.parent):
        if not directory.is_dir():
            continue
        by_name = {path.name.lower(): path for path in directory.iterdir() if path.is_file()}
        for name in _MFT_NAMES:
            candidate = by_name.get(name.lower())
            if candidate and _looks_like_mft(candidate):
                return candidate
    return None


def _sibling_mft_in_archive(archive: Path, member: str, output_dir: Path) -> Path | None:
    normalized = member.replace("\\", "/")
    folder = normalized.rsplit("/", 1)[0] if "/" in normalized else ""
    parent = folder.rsplit("/", 1)[0] if "/" in folder else ""
    wanted = []
    for directory in dict.fromkeys([folder, parent]):
        wanted.extend(f"{directory}/{name}".lstrip("/").lower() for name in _MFT_NAMES)
    entries = {entry.replace("\\", "/").lower(): entry for entry in _archive_paths(archive)}
    for key in wanted:
        if key in entries:
            extracted = _extract_from_archive(archive, entries[key], output_dir)
            if extracted and _looks_like_mft(extracted):
                return extracted
    return None


def _run_mftecmd_usn(journal: Path, mft: Path | None, output_dir: Path, output_name: str) -> subprocess.CompletedProcess[str]:
    command = _mftecmd_command()
    if not command:
        raise RuntimeError("MFTECmd command not available")
    settings = get_settings()
    timeout = max(int(getattr(settings, "mftecmd_timeout_seconds", 0) or 0), 0) or None
    argv = [*command, "-f", str(journal)]
    if mft is not None:
        argv += ["-m", str(mft)]
    argv += ["--csv", str(output_dir), "--csvf", output_name]
    return subprocess.run(argv, check=False, capture_output=True, text=True, timeout=timeout)


def iter_usn_batches(
    *,
    case_id: str,
    evidence_id: str,
    artifact_id: str,
    artifact_meta: dict,
    batch_size: int,
):
    backend = detect_mftecmd_backend()
    if not backend.get("available"):
        raise RuntimeError(str(backend.get("error") or "MFTECmd backend is not available"))
    root = build_evidence_root(case_id, evidence_id)
    output_root = root / "derived" / "usn"
    sources = find_usn_journals(case_id, evidence_id, artifact_meta)
    started = time.perf_counter()
    event_types: Counter[str] = Counter()
    records_by_source: dict[str, int] = {}
    with_mft = 0
    sources_parsed = 0
    sources_failed = 0
    errors: list[dict] = []
    batch: list[dict] = []

    def progress() -> dict:
        return {
            "backend": USN_BACKEND_CSV,
            "backend_version": backend.get("version") or "",
            "sources_total": len(sources),
            "sources_parsed": sources_parsed,
            "sources_failed": sources_failed,
            "sources_with_mft": with_mft,
            "records_by_source": dict(records_by_source),
            "event_types": dict(event_types),
            "errors": errors[-10:],
            "elapsed_seconds": round(time.perf_counter() - started, 2),
        }

    for source in sources:
        source_path = str(source.get("source_path") or "")
        digest = hashlib.sha1(source_path.encode("utf-8", "ignore")).hexdigest()[:16]
        work_dir = output_root / digest
        local_path = source.get("path")
        mft_path: Path | None = None
        if local_path:
            mft_path = _sibling_mft_on_disk(Path(local_path))
        elif source.get("archive"):
            local_path = _extract_from_archive(source["archive"], source_path, work_dir / "source")
            if local_path:
                mft_path = _sibling_mft_in_archive(source["archive"], source_path, work_dir / "mft")
        if not local_path:
            sources_failed += 1
            errors.append({"source_path": source_path, "error": "usn_journal_not_available"})
            continue
        csv_dir = work_dir / "csv"
        csv_dir.mkdir(parents=True, exist_ok=True)
        csv_path = csv_dir / "UsnJrnl_J_MFTECmd.csv"
        if csv_path.exists():
            csv_path.unlink()
        result = _run_mftecmd_usn(Path(local_path), mft_path, csv_dir, csv_path.name)
        if result.returncode != 0 or not csv_path.is_file():
            sources_failed += 1
            errors.append({"source_path": source_path, "error": (result.stderr or result.stdout or f"exit_{result.returncode}").strip()[:1000]})
            continue
        sources_parsed += 1
        if mft_path is not None:
            with_mft += 1
        meta = {
            **artifact_meta,
            "name": "USN Journal",
            "source_path": source_path,
            "parser": "zimmerman",
            "artifact_type": USN_ARTIFACT_TYPE,
            "source_tool": "mftecmd",
        }
        count = 0
        for document in normalize_file(case_id, evidence_id, artifact_id, csv_path, meta):
            artifact = document.setdefault("artifact", {})
            artifact["type"] = USN_ARTIFACT_TYPE
            artifact["parser"] = USN_BACKEND_CSV
            artifact["name"] = "USN Journal"
            artifact["source_path"] = source_path
            document["source_file"] = source_path
            document["source_tool"] = "mftecmd"
            event_types[str((document.get("event") or {}).get("type") or "usn_record")] += 1
            count += 1
            batch.append(document)
            if len(batch) >= batch_size:
                yield batch, progress()
                batch = []
        records_by_source[source_path] = count
    yield batch, progress()
