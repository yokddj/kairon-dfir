import errno
import json
import logging
import lzma
import os
import posixpath
import re
from datetime import datetime, timezone
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

from app.core.config import get_settings
from app.core.storage import ensure_within_directory

settings = get_settings()
logger = logging.getLogger(__name__)
IGNORED_NAMES = {".DS_Store"}
WINDOWS_IGNORED_NAMES = {"desktop.ini", "thumbs.db"}
# What Python's own zipfile can decompress. Anything else in a .zip has to go
# through 7-Zip; Deflate64 (9) is the one that shows up in practice.
_ZIPFILE_SUPPORTED_COMPRESSION = frozenset({
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
})

SEVEN_ZIP_ARCHIVE_SUFFIXES: tuple[tuple[str, ...], ...] = (
    (".7z",),
    (".rar",),
    (".tar",),
    (".gz",),
    (".bz2",),
    (".xz",),
    (".tgz",),
    (".tbz2",),
    (".txz",),
    (".tar", ".gz"),
    (".tar", ".bz2"),
    (".tar", ".xz"),
)

# Tar archives are read with Python's tarfile, not 7-Zip (see _extract_tar).
TAR_ARCHIVE_SUFFIXES: tuple[tuple[str, ...], ...] = (
    (".tar",),
    (".tgz",),
    (".tbz2",),
    (".txz",),
    (".tar", ".gz"),
    (".tar", ".bz2"),
    (".tar", ".xz"),
)


class ArchiveExtractionError(RuntimeError):
    """A classified archive extraction failure.

    ``message`` is analyst-facing (no internal paths, commands, or raw
    subprocess output) and is what callers should surface in the API.
    ``detail`` is technical (exit codes, truncated tool output) and is
    for server logs only -- it is never returned to the analyst.
    """

    def __init__(self, code: str, message: str, *, detail: str | None = None):
        self.code = code
        self.message = message
        self.detail = detail
        super().__init__(message)


def _is_disk_space_error(exc: OSError) -> bool:
    return getattr(exc, "errno", None) == errno.ENOSPC


def _decode_process_output(exc: subprocess.CalledProcessError) -> str:
    stderr = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or b"").encode()
    stdout = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or b"").encode()
    return (stderr + b"\n" + stdout).decode("utf-8", "ignore")


def _classify_seven_zip_failure(exc: Exception, source: Path) -> ArchiveExtractionError:
    if isinstance(exc, FileNotFoundError):
        return ArchiveExtractionError(
            "archive_tool_missing",
            "The server is missing the 7z tool required to extract this archive type.",
            detail=str(exc),
        )
    if isinstance(exc, subprocess.TimeoutExpired):
        return ArchiveExtractionError(
            "archive_extraction_timeout",
            f"Extraction of {source.name} took too long and was stopped.",
            detail=str(exc),
        )
    if isinstance(exc, subprocess.CalledProcessError):
        output = _decode_process_output(exc).lower()
        if "wrong password" in output or "enter password" in output:
            return ArchiveExtractionError(
                "archive_password_protected",
                f"{source.name} is password-protected. Provide the password or extract it before uploading.",
                detail=output[:2000],
            )
        if "no space left" in output or "not enough space" in output or "disk full" in output:
            return ArchiveExtractionError(
                "archive_insufficient_disk_space",
                "The server ran out of disk space while extracting this archive.",
                detail=output[:2000],
            )
        if ("cannot open" in output and "as archive" in output) or "is not supported archive" in output or "unsupported method" in output:
            return ArchiveExtractionError(
                "archive_unsupported_format",
                f"{source.name}'s format is not recognized or is not supported.",
                detail=output[:2000],
            )
        if "data error" in output or "crc failed" in output or "headers error" in output or "unexpected end of archive" in output:
            return ArchiveExtractionError(
                "archive_corrupted",
                f"{source.name} appears to be corrupted or incomplete.",
                detail=output[:2000],
            )
        return ArchiveExtractionError(
            "archive_extraction_failed",
            f"The archive extraction tool could not process {source.name}.",
            detail=f"exit_code={exc.returncode} output={output[:2000]!r}",
        )
    if isinstance(exc, OSError) and _is_disk_space_error(exc):
        return ArchiveExtractionError(
            "archive_insufficient_disk_space",
            "The server ran out of disk space while extracting this archive.",
            detail=str(exc),
        )
    return ArchiveExtractionError(
        "archive_extraction_failed",
        f"Extraction of {source.name} failed unexpectedly.",
        detail=f"{type(exc).__name__}: {exc}",
    )


def _classify_zip_failure(exc: Exception, source: Path) -> ArchiveExtractionError:
    if isinstance(exc, zipfile.BadZipFile):
        return ArchiveExtractionError(
            "archive_corrupted",
            f"{source.name} is corrupted or is not a valid ZIP file.",
            detail=str(exc),
        )
    if isinstance(exc, RuntimeError) and "password" in str(exc).lower():
        return ArchiveExtractionError(
            "archive_password_protected",
            f"{source.name} is password-protected. Provide the password or extract it before uploading.",
            detail=str(exc),
        )
    if isinstance(exc, OSError) and _is_disk_space_error(exc):
        return ArchiveExtractionError(
            "archive_insufficient_disk_space",
            "The server ran out of disk space while extracting this archive.",
            detail=str(exc),
        )
    return ArchiveExtractionError(
        "archive_extraction_failed",
        f"Extraction of {source.name} failed unexpectedly.",
        detail=f"{type(exc).__name__}: {exc}",
    )


def should_ignore_path(path: Path, *, size: int | None = None, is_dir: bool = False) -> tuple[bool, str | None]:
    lowered_parts = [part.lower() for part in path.parts]
    if is_dir:
        return True, "ignored_directory"
    if "__macosx" in lowered_parts:
        return True, "ignored_macos_directory"
    if path.name in IGNORED_NAMES:
        return True, "ignored_macos_metadata"
    if path.name.startswith("._") or any(part.startswith("._") for part in path.parts):
        return True, "ignored_appledouble_resource_fork"
    if path.name.lower() in WINDOWS_IGNORED_NAMES:
        return True, "ignored_windows_metadata"
    if size == 0:
        return True, "ignored_zero_size"
    return False, None


_ZIP_UNIX_TIME_EXTRA = 0x5455
_DOS_EPOCH = (1980, 1, 1, 0, 0, 0)


def zip_member_mtime(member: zipfile.ZipInfo) -> float | None:
    """The modification time a ZIP recorded for a member, as epoch seconds.

    The extended-timestamp extra field (Info-ZIP, macOS, 7-Zip) holds it in
    UTC; otherwise the DOS time, which has no zone, is taken as UTC. The DOS
    epoch itself means "not recorded"."""
    extra = member.extra or b""
    offset = 0
    while offset + 4 <= len(extra):
        tag = int.from_bytes(extra[offset:offset + 2], "little")
        size = int.from_bytes(extra[offset + 2:offset + 4], "little")
        body = extra[offset + 4:offset + 4 + size]
        if tag == _ZIP_UNIX_TIME_EXTRA and len(body) >= 5 and body[0] & 1:
            return float(int.from_bytes(body[1:5], "little", signed=True))
        offset += 4 + size
    if tuple(member.date_time) == _DOS_EPOCH:
        return None
    try:
        return datetime(*member.date_time, tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def restore_mtime(path: Path, mtime: float | None) -> None:
    """Give an extracted copy the time its archive recorded instead of the
    extraction time: parsers fall back to a file's mtime when the artifact
    has no time of its own, and a copy dated "now" puts it on the timeline
    at the moment of processing."""
    if mtime is None:
        return
    try:
        os.utime(path, (mtime, mtime))
    except (OSError, OverflowError, ValueError):
        pass


def _validate_path(dest_dir: Path, member_name: str) -> Path:
    target = dest_dir / member_name
    if Path(member_name).is_absolute():
        raise ValueError(f"Absolute archive path is not allowed: {member_name}")
    ensure_within_directory(dest_dir, target)
    return target


def _matches_suffix_parts(path: Path, suffix_parts: tuple[str, ...]) -> bool:
    suffixes = tuple(part.lower() for part in path.suffixes)
    return suffixes[-len(suffix_parts):] == suffix_parts


def _is_seven_zip_supported_archive(path: Path) -> bool:
    return any(_matches_suffix_parts(path, suffix_parts) for suffix_parts in SEVEN_ZIP_ARCHIVE_SUFFIXES)


def _enforce_limits(entries: list[dict]) -> None:
    file_count = sum(1 for entry in entries if not entry.get("ignored"))
    total_bytes = sum(entry.get("size", 0) for entry in entries if not entry.get("ignored"))
    if file_count > settings.backend_max_extracted_files:
        raise ValueError(f"Extracted file count limit exceeded: {file_count} > {settings.backend_max_extracted_files}")
    if total_bytes > settings.backend_max_extracted_bytes:
        raise ValueError(f"Extracted byte limit exceeded: {total_bytes} > {settings.backend_max_extracted_bytes}")


def _safe_members_zip(archive: zipfile.ZipFile, dest_dir: Path, progress_cb: Callable[[dict], None] | None = None) -> list[dict]:
    manifest_entries = []
    members = [member for member in archive.infolist() if not member.is_dir()]
    total_files = len(members)
    total_bytes = sum(member.file_size for member in members)
    processed_files = 0
    processed_bytes = 0
    for member in members:
        target = _validate_path(dest_dir, member.filename)
        ignored, reason = should_ignore_path(Path(member.filename), size=member.file_size, is_dir=False)
        processed_files += 1
        processed_bytes += member.file_size
        if ignored:
            manifest_entries.append(
                {
                    "path": member.filename,
                    "ignored": True,
                    "reason": reason,
                    "size": member.file_size,
                    "status": "ignored",
                    "local_path": None,
                }
            )
            if progress_cb:
                progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": member.filename})
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(member) as src, target.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        restore_mtime(target, zip_member_mtime(member))
        manifest_entries.append(
            {
                "path": member.filename,
                "ignored": False,
                "reason": None,
                "size": member.file_size,
                "status": "extracted",
                "local_path": str(target),
            }
        )
        if progress_cb:
            progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": member.filename})
    _enforce_limits(manifest_entries)
    return manifest_entries


def _raise_classified(classified: ArchiveExtractionError, source: Path, from_exc: Exception) -> None:
    # The classified .message is what reaches the analyst; .detail (and the
    # chained original exception, preserved via `from`) stays in the log so
    # administrators keep full technical diagnostics.
    logger.error(
        "archive extraction failed source=%s code=%s detail=%s",
        source.name, classified.code, classified.detail,
    )
    raise classified from from_exc


def _classify_limit_exceeded(exc: ValueError, source: Path) -> ArchiveExtractionError | None:
    if "limit exceeded" not in str(exc).lower():
        return None
    return ArchiveExtractionError(
        "archive_extraction_limit_exceeded",
        f"{source.name} extracts to more files or bytes than the configured safety limit allows.",
        detail=str(exc),
    )


_LOCAL_HEADER = b"PK\x03\x04"
_DATA_DESCRIPTOR = b"PK\x07\x08"
_ZIP64_EXTRA = 0x0001
_SALVAGE_CHUNK = 1024 * 1024
TRUNCATED_STATUS = "truncated"


class _EntryCut(Exception):
    """The archive ends, or its data stops making sense, inside this entry."""


def _starts_with_local_header(source: Path) -> bool:
    try:
        with source.open("rb") as handle:
            return handle.read(4) == _LOCAL_HEADER
    except OSError:
        return False


def _zip64_sizes(extra: bytes, csize: int, usize: int) -> tuple[int, int, bool]:
    """Sizes from a local header's ZIP64 extra field, which holds only the ones set to 0xFFFFFFFF."""
    pos = 0
    while pos + 4 <= len(extra):
        tag, length = struct.unpack_from("<HH", extra, pos)
        body = extra[pos + 4: pos + 4 + length]
        if tag == _ZIP64_EXTRA:
            values = [struct.unpack_from("<Q", body, offset)[0] for offset in range(0, len(body) - 7, 8)]
            if usize == 0xFFFFFFFF and values:
                usize = values.pop(0)
            if csize == 0xFFFFFFFF and values:
                csize = values.pop(0)
            return csize, usize, True
        pos += 4 + length
    return csize, usize, False


def _salvage_entry_data(handle, target: Path, method: int, csize: int, sized: bool) -> tuple[int, int, int]:
    """Copy one entry's data from ``handle`` (at its first data byte) into ``target``.

    Returns (crc32, uncompressed size, compressed size); raises _EntryCut when the file ends first.
    Deflate streams mark their own end, so entries whose sizes only come after the data (a data
    descriptor, as streaming writers such as Velociraptor's emit) are still delimited."""
    crc = 0
    written = 0
    consumed = 0
    with target.open("wb") as out:
        if method == zipfile.ZIP_STORED:
            if not sized:
                raise _EntryCut("stored entry without its size")
            remaining = csize
            while remaining:
                chunk = handle.read(min(_SALVAGE_CHUNK, remaining))
                if not chunk:
                    raise _EntryCut("data ends early")
                out.write(chunk)
                crc = zlib.crc32(chunk, crc)
                remaining -= len(chunk)
            return crc, csize, csize
        decompressor = zlib.decompressobj(-15)
        while not decompressor.eof:
            chunk = handle.read(_SALVAGE_CHUNK)
            if not chunk:
                raise _EntryCut("data ends early")
            try:
                data = decompressor.decompress(chunk)
            except zlib.error as exc:
                raise _EntryCut(f"deflate stream broken: {exc}") from exc
            out.write(data)
            crc = zlib.crc32(data, crc)
            written += len(data)
            consumed += len(chunk) - len(decompressor.unused_data)
        handle.seek(-len(decompressor.unused_data), os.SEEK_CUR)
    return crc, written, consumed


def _salvage_truncated_zip(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None) -> list[dict]:
    """Extract the complete entries of a ZIP whose end (the central directory) is missing.

    A ZIP is read from its central directory, written last; an archive cut short -- an interrupted
    copy or download, a collector stopped before it finished -- has none, and zipfile refuses it.
    Every entry also starts with a local header, so the entries are walked from the start, as
    ``zip -FF`` and 7-Zip do: each one is kept only when its data is complete and its CRC matches;
    the walk stops at the first entry that is cut off or unreadable. The manifest ends with an entry
    of status ``truncated`` saying where."""
    manifest_entries: list[dict] = []
    archive_size = source.stat().st_size
    processed_files = 0
    cut: dict | None = None
    with source.open("rb") as handle:
        while True:
            offset = handle.tell()
            header = handle.read(30)
            if len(header) < 30 or header[:4] != _LOCAL_HEADER:
                if header:
                    cut = {"path": None, "offset": offset, "reason": "no further entry header"}
                break
            flags, method, mod_time, mod_date, header_crc, csize, usize, name_len, extra_len = struct.unpack_from("<HHHHIIIHH", header, 6)
            raw_name = handle.read(name_len)
            extra = handle.read(extra_len)
            if len(raw_name) < name_len or len(extra) < extra_len:
                cut = {"path": None, "offset": offset, "reason": "entry header cut off"}
                break
            name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="replace")
            csize, usize, zip64 = _zip64_sizes(extra, csize, usize)
            described_later = bool(flags & 0x08)
            if flags & 0x01 or method not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                cut = {"path": name, "offset": offset, "reason": "encrypted entry or unsupported compression"}
                break
            info = zipfile.ZipInfo(name, date_time=((mod_date >> 9) + 1980, (mod_date >> 5) & 0xF or 1, mod_date & 0x1F or 1, mod_time >> 11, (mod_time >> 5) & 0x3F, (mod_time & 0x1F) * 2))
            is_dir = name.endswith("/")
            target = None if is_dir else _validate_path(dest_dir, name)
            ignored, reason = (True, "directory") if is_dir else should_ignore_path(Path(name), size=usize if not described_later else None, is_dir=False)
            partial = (target.with_name(target.name + ".kairon-partial") if target is not None else dest_dir / ".kairon-salvage-skip")
            partial.parent.mkdir(parents=True, exist_ok=True)
            try:
                crc, written, consumed = _salvage_entry_data(handle, partial, method, csize, not described_later or method == zipfile.ZIP_STORED and csize > 0)
                if described_later:
                    signature = handle.read(4)
                    if signature != _DATA_DESCRIPTOR:
                        handle.seek(-len(signature), os.SEEK_CUR)
                    wide = zip64 or written >= 0xFFFFFFFF or consumed >= 0xFFFFFFFF
                    descriptor = handle.read(20 if wide else 12)
                    if len(descriptor) < (20 if wide else 12):
                        raise _EntryCut("data descriptor cut off")
                    header_crc = struct.unpack_from("<I", descriptor, 0)[0]
                if crc != header_crc:
                    raise _EntryCut("CRC mismatch")
            except _EntryCut as exc:
                partial.unlink(missing_ok=True)
                cut = {"path": name, "offset": offset, "reason": str(exc)}
                break
            processed_files += 1
            if is_dir:
                partial.unlink(missing_ok=True)
                continue
            if ignored:
                partial.unlink(missing_ok=True)
                manifest_entries.append({"path": name, "ignored": True, "reason": reason, "size": written, "status": "ignored", "local_path": None})
            else:
                os.replace(partial, target)
                restore_mtime(target, zip_member_mtime(info))
                manifest_entries.append({"path": name, "ignored": False, "reason": None, "size": written, "status": "extracted", "local_path": str(target)})
            if progress_cb:
                progress_cb({"processed_files": processed_files, "total_files": processed_files, "processed_bytes": handle.tell(), "total_bytes": archive_size, "current_path": name})
    (dest_dir / ".kairon-salvage-skip").unlink(missing_ok=True)
    if cut is None:
        cut = {"path": None, "offset": archive_size, "reason": "archive ends without its central directory"}
    recovered = sum(1 for entry in manifest_entries if entry["status"] == "extracted")
    manifest_entries.append({
        "path": cut["path"] or "(end of archive)",
        "ignored": True,
        "reason": "archive_truncated",
        "size": 0,
        "status": TRUNCATED_STATUS,
        "local_path": None,
        "truncation": {"offset": cut["offset"], "archive_size": archive_size, "recovered_files": recovered, "detail": cut["reason"]},
    })
    _enforce_limits(manifest_entries)
    return manifest_entries


def archive_truncation(manifest_entries: list[dict]) -> dict | None:
    """What a salvaged (truncated) archive lost, from its manifest; None for a complete archive."""
    for entry in manifest_entries:
        if entry.get("status") == TRUNCATED_STATUS:
            path = entry.get("path")
            return {"first_missing_path": None if path in (None, "", "(end of archive)") else path, **(entry.get("truncation") or {})}
    return None


def _extract_zip(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None) -> tuple[list[str], list[dict]]:
    try:
        archive_handle = zipfile.ZipFile(source)
    except zipfile.BadZipFile as exc:
        if not _starts_with_local_header(source):
            _raise_classified(_classify_zip_failure(exc, source), source, exc)
        logger.warning("ZIP without central directory, recovering complete entries source=%s detail=%s", source.name, exc)
        try:
            manifest_entries = _salvage_truncated_zip(source, dest_dir, progress_cb)
        except ValueError as salvage_exc:
            classified = _classify_limit_exceeded(salvage_exc, source) or _classify_zip_failure(salvage_exc, source)
            _raise_classified(classified, source, salvage_exc)
        except OSError as salvage_exc:
            _raise_classified(_classify_zip_failure(salvage_exc, source), source, salvage_exc)
        if not any(entry["status"] == "extracted" for entry in manifest_entries):
            _raise_classified(
                ArchiveExtractionError(
                    "archive_truncated",
                    f"{source.name} is incomplete: the file was cut off before its first file could be read. Upload a complete copy.",
                    detail=str(exc),
                ),
                source,
                exc,
            )
        extracted = [entry["path"] for entry in manifest_entries if entry["status"] == "extracted"]
        return extracted, manifest_entries
    except Exception as exc:  # noqa: BLE001
        _raise_classified(_classify_zip_failure(exc, source), source, exc)
    try:
        with archive_handle as archive:
            manifest_entries = _safe_members_zip(archive, dest_dir, progress_cb=progress_cb)
            extracted = [entry["path"] for entry in manifest_entries if not entry["ignored"]]
            return extracted, manifest_entries
    except ArchiveExtractionError:
        raise
    except ValueError as exc:
        classified = _classify_limit_exceeded(exc, source) or _classify_zip_failure(exc, source)
        _raise_classified(classified, source, exc)
    except Exception as exc:  # noqa: BLE001
        _raise_classified(_classify_zip_failure(exc, source), source, exc)


_SEVEN_ZIP_DANGEROUS_LINK = "dangerous link path was ignored"
_SEVEN_ZIP_ERROR_SUMMARY_PREFIXES = ("sub items errors", "archives with errors", "errors:")


def skipped_dangerous_links(exc: subprocess.CalledProcessError) -> list[str] | None:
    """The links 7-Zip refused to create, when that is the only thing it reported as an error.

    7-Zip will not create a symbolic link whose target climbs out of its directory (``../..``); it
    reports "Dangerous link path was ignored : <link> : <target>" for each, extracts everything
    else and exits with 2. Collections of Unix systems are full of such links (UAC's tar of a Mac
    holds hundreds), so that exit is a complete extraction minus those links -- not a corrupt
    archive. Any other error keeps the archive failed. Returns None when there is another error.
    """
    if exc.returncode != 2:
        return None
    links: list[str] = []
    for line in _decode_process_output(exc).splitlines():
        lowered = line.strip().lower()
        if not lowered.startswith("error"):
            continue
        if _SEVEN_ZIP_DANGEROUS_LINK in lowered:
            parts = line.split(" : ")
            links.append(parts[1].strip() if len(parts) >= 2 else "")
            continue
        if lowered.startswith(_SEVEN_ZIP_ERROR_SUMMARY_PREFIXES):
            continue
        return None
    return links or None


_SEVEN_ZIP_PERCENT_RE = re.compile(r"^\s*(\d{1,3})%")


def _run_seven_zip_with_progress(args: list[str], *, timeout: int, on_percent: Callable[[int], None]) -> None:
    """Runs 7-Zip like ``subprocess.run(..., check=True, capture_output=True)`` while reporting the
    percentage it prints (``-bsp1``). Extracting a multi-gigabyte tar takes minutes, and nothing else
    tells how far it is. Raises CalledProcessError (with the output, progress removed) or
    TimeoutExpired as subprocess.run would."""
    import threading

    process = subprocess.Popen([*args, "-bsp1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    kept: list[bytes] = []
    errors: list[bytes] = []
    last = [-1]

    def read_stdout() -> None:
        assert process.stdout is not None
        buffer = b""
        while True:
            chunk = process.stdout.read(4096)
            if not chunk:
                break
            buffer += chunk
            # Progress is rewritten in place with backspaces; real output ends in newlines.
            parts = re.split(rb"[\b\r\n]", buffer)
            buffer = parts.pop()
            for part in parts:
                text = part.decode("utf-8", "ignore")
                match = _SEVEN_ZIP_PERCENT_RE.match(text)
                if match:
                    percent = min(int(match.group(1)), 100)
                    if percent != last[0]:
                        last[0] = percent
                        try:
                            on_percent(percent)
                        except Exception:  # noqa: BLE001 - progress must never break extraction
                            logger.debug("extraction progress callback failed", exc_info=True)
                elif part.strip():
                    kept.append(part + b"\n")
        if buffer.strip() and not _SEVEN_ZIP_PERCENT_RE.match(buffer.decode("utf-8", "ignore")):
            kept.append(buffer)

    def read_stderr() -> None:
        assert process.stderr is not None
        errors.append(process.stderr.read())

    readers = [threading.Thread(target=read_stdout, daemon=True), threading.Thread(target=read_stderr, daemon=True)]
    for reader in readers:
        reader.start()
    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    finally:
        for reader in readers:
            reader.join(timeout=5)
    if returncode != 0:
        raise subprocess.CalledProcessError(returncode, args, output=b"".join(kept), stderr=b"".join(errors))


def _extract_seven_zip(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None) -> tuple[list[str], list[dict]]:
    manifest_entries: list[dict] = []
    try:
        with tempfile.TemporaryDirectory(dir=settings.backend_temp_dir) as tmp_dir:
            temp_extract_dir = Path(tmp_dir)
            skipped_links: list[str] = []
            try:
                command = ["7z", "x", str(source), f"-o{temp_extract_dir}", "-y"]
                if progress_cb is None:
                    subprocess.run(command, check=True, capture_output=True, timeout=settings.archive_extraction_timeout_seconds)
                else:
                    _run_seven_zip_with_progress(
                        command,
                        timeout=settings.archive_extraction_timeout_seconds,
                        on_percent=lambda percent: progress_cb({"current_action": "extracting_archive", "archive_percent": percent, "current_path": source.name}),
                    )
            except subprocess.CalledProcessError as exc:
                links = skipped_dangerous_links(exc)
                if links is None:
                    raise
                skipped_links = links
                logger.warning("7z skipped %d links pointing outside their directory in %s", len(links), source.name)
            for link in skipped_links:
                # 7-Zip leaves an empty file where it refused the link: it is not the linked file.
                relative = link.removeprefix("./")
                placeholder = temp_extract_dir / relative
                try:
                    ensure_within_directory(temp_extract_dir, placeholder)
                    if placeholder.is_file() and not placeholder.is_symlink() and placeholder.stat().st_size == 0:
                        placeholder.unlink()
                except (OSError, ValueError):
                    continue
                manifest_entries.append({"path": relative, "ignored": True, "reason": "unsafe_link_not_followed", "size": 0, "status": "ignored", "local_path": None})
            paths = [path for path in temp_extract_dir.rglob("*") if path.is_file()]
            total_files = len(paths)
            total_bytes = sum(path.stat().st_size for path in paths)
            processed_files = 0
            processed_bytes = 0
            for path in paths:
                ensure_within_directory(temp_extract_dir, path)
                relative = path.relative_to(temp_extract_dir)
                size = path.stat().st_size
                ignored, reason = should_ignore_path(relative, size=size, is_dir=False)
                manifest_entries.append(
                    {
                        "path": str(relative),
                        "ignored": ignored,
                        "reason": reason,
                        "size": size,
                        "status": "ignored" if ignored else "extracted",
                        "local_path": None if ignored else str(dest_dir / relative),
                    }
                )
                processed_files += 1
                processed_bytes += size
                if ignored:
                    if progress_cb:
                        progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": str(relative)})
                    continue
                target = _validate_path(dest_dir, str(relative))
                target.parent.mkdir(parents=True, exist_ok=True)
                # Moved, not copied: the temporary tree is discarded anyway, and a copy would write
                # every byte twice (tens of gigabytes for a memory capture) and need twice the space.
                shutil.move(path, target)
                if progress_cb:
                    progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": str(relative)})
            _enforce_limits(manifest_entries)
            extracted = [entry["path"] for entry in manifest_entries if not entry["ignored"]]
            return extracted, manifest_entries
    except ArchiveExtractionError:
        raise
    except ValueError as exc:
        classified = _classify_limit_exceeded(exc, source) or _classify_seven_zip_failure(exc, source)
        _raise_classified(classified, source, exc)
    except Exception as exc:  # noqa: BLE001
        _raise_classified(_classify_seven_zip_failure(exc, source), source, exc)


def _is_tar_archive(path: Path) -> bool:
    return any(_matches_suffix_parts(path, suffix_parts) for suffix_parts in TAR_ARCHIVE_SUFFIXES)


class _NotATar(Exception):
    """The file does not start like a tar (a .tar.gz that is only gzip): left to 7-Zip."""


class _TarReadError(Exception):
    """Reading the archive failed (cut short or damaged), as opposed to writing a file."""


class _EndAwareTarInfo(tarfile.TarInfo):
    """Records on the archive whether it ended with tar's end-of-archive block. tarfile stops
    without an error when the data runs out at a header (an archive cut short there), so this is
    the only way to tell that from a complete archive."""

    @classmethod
    def fromtarfile(cls, archive):  # type: ignore[override]
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            archive.kairon_reached_end = True
            raise


_TAR_READ_ERRORS = (tarfile.ReadError, tarfile.CompressionError, EOFError, zlib.error, lzma.LZMAError, _TarReadError)


_TAR_PROGRESS_SECONDS = 0.5
_TAR_LINK_PASSES = 8


def _tar_relative(name: str) -> str | None:
    """A member's path inside the destination, or None when it is absolute or climbs out."""
    normalized = posixpath.normpath(name)
    if name.startswith("/") or normalized in ("", ".") or normalized == ".." or normalized.startswith("../"):
        return None
    return normalized


def _tar_link_target(relative: str, linkname: str) -> str | None:
    """Where a symbolic link inside the archive points, as a path inside the archive; None when it
    is absolute or leaves the archive."""
    if not linkname or linkname.startswith("/"):
        return None
    return _tar_relative(posixpath.join(posixpath.dirname(relative), linkname))


def _extract_tar(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None) -> tuple[list[str], list[dict]]:
    try:
        return _extract_tar_members(source, dest_dir, progress_cb)
    except _NotATar:
        return _extract_seven_zip(source, dest_dir, progress_cb)
    except ArchiveExtractionError:
        raise
    except ValueError as exc:
        classified = _classify_limit_exceeded(exc, source) or _classify_seven_zip_failure(exc, source)
        _raise_classified(classified, source, exc)
    except Exception as exc:  # noqa: BLE001
        _raise_classified(_classify_seven_zip_failure(exc, source), source, exc)


def _extract_tar_members(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None) -> tuple[list[str], list[dict]]:
    """Extracts a tar (plain, gzip, bzip2 or xz) member by member, reading it once as a stream.

    7-Zip used to do this, and whether it went well was guessed from its messages: it refuses any
    symbolic link with ".." in its target, calls the extended headers of macOS's tar a "Headers
    Error" while silently dropping files, and a combination of both read as a corrupt archive, so a
    whole UAC collection of a Mac was thrown away. Here each member is decided on its own:

    - regular files are written (empty files and macOS metadata are listed as ignored, as for ZIPs);
    - symbolic and hard links whose target is a file of the archive get a copy of that file, since
      parsers read the path (a LaunchAgent can be a link into a framework); a link to anything else
      (an absolute path, outside the archive, a directory, a missing file) is listed as ignored;
      no link is ever created on disk;
    - absolute or ".." paths, devices and FIFOs are listed as ignored;
    - a file that cannot be written is listed as ignored and the rest goes on (disk full stops it);
    - an archive cut short keeps what came before the cut, as a truncated ZIP does.
    """
    archive_size = source.stat().st_size
    entries: dict[str, dict] = {}
    links: list[tuple[str, str, bool, float]] = []
    files = 0
    total_bytes = 0
    last_progress = 0.0
    cut: dict | None = None

    def ignore(relative: str, reason: str, size: int = 0) -> None:
        entries[relative] = {"path": relative, "ignored": True, "reason": reason, "size": size, "status": "ignored", "local_path": None}

    with source.open("rb") as handle:
        try:
            archive = tarfile.open(fileobj=handle, mode="r|*", encoding="utf-8", errors="replace", tarinfo=_EndAwareTarInfo)
        except (tarfile.ReadError, tarfile.CompressionError, EOFError, OSError) as exc:
            raise _NotATar(str(exc)) from exc
        member_name: str | None = None
        try:
            for member in archive:
                member_name = member.name
                relative = _tar_relative(member.name)
                if member.isdir():
                    continue
                if relative is None:
                    ignore(member.name, "unsafe_path")
                    continue
                if member.issym() or member.islnk():
                    # A hard link names an earlier member; a symbolic one, a path relative to itself.
                    target = _tar_relative(member.linkname) if member.islnk() else _tar_link_target(relative, member.linkname)
                    links.append((relative, target or "", member.islnk(), float(member.mtime)))
                    continue
                if not member.isfile():
                    ignore(relative, "special_file")
                    continue
                ignored, reason = should_ignore_path(Path(relative), size=member.size, is_dir=False)
                if ignored:
                    ignore(relative, reason or "ignored", member.size)
                    continue
                target_path = _validate_path(dest_dir, relative)
                source_stream = archive.extractfile(member)
                if source_stream is None:
                    ignore(relative, "special_file")
                    continue
                try:
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    with source_stream, target_path.open("wb") as destination:
                        _copy_tar_member(source_stream, destination)
                except OSError as exc:
                    if _is_disk_space_error(exc):
                        raise
                    logger.warning("tar member not written source=%s member=%s error=%s", source.name, relative, exc)
                    if target_path.is_file():
                        target_path.unlink()
                    ignore(relative, "write_failed", member.size)
                    continue
                restore_mtime(target_path, float(member.mtime))
                entries[relative] = {"path": relative, "ignored": False, "reason": None, "size": member.size, "status": "extracted", "local_path": str(target_path)}
                files += 1
                total_bytes += member.size
                if files > settings.backend_max_extracted_files or total_bytes > settings.backend_max_extracted_bytes:
                    _enforce_limits(list(entries.values()))
                now = time.monotonic()
                if progress_cb and now - last_progress >= _TAR_PROGRESS_SECONDS:
                    last_progress = now
                    progress_cb({"processed_files": files, "total_files": files, "processed_bytes": handle.tell(), "total_bytes": archive_size, "current_path": relative})
        except _TAR_READ_ERRORS as exc:
            if not any(entry["status"] == "extracted" for entry in entries.values()):
                raise ArchiveExtractionError(
                    "archive_truncated",
                    f"{source.name} is incomplete or damaged: nothing could be read before the error. Upload a complete copy.",
                    detail=f"{type(exc).__name__}: {exc}",
                ) from exc
            partial = _tar_relative(member_name or "")
            if partial and entries.get(partial, {}).get("status") != "extracted":
                (dest_dir / partial).unlink(missing_ok=True)
            cut = {"path": partial, "offset": handle.tell(), "reason": f"{type(exc).__name__}: {exc}"}
            logger.warning("tar cut short, keeping the complete members source=%s detail=%s", source.name, cut["reason"])
        else:
            if not getattr(archive, "kairon_reached_end", False):
                cut = {"path": None, "offset": handle.tell(), "reason": "the archive ends without tar's end-of-archive block"}
                logger.warning("tar cut short, keeping the complete members source=%s detail=%s", source.name, cut["reason"])
        finally:
            archive.close()

    _materialize_tar_links(dest_dir, links, entries)
    manifest = list(entries.values())
    if cut is not None:
        recovered = sum(1 for entry in manifest if entry["status"] == "extracted")
        manifest.append({
            "path": cut["path"] or "(end of archive)",
            "ignored": True,
            "reason": "archive_truncated",
            "size": 0,
            "status": TRUNCATED_STATUS,
            "local_path": None,
            "truncation": {"offset": cut["offset"], "archive_size": archive_size, "recovered_files": recovered, "detail": cut["reason"]},
        })
    _enforce_limits(manifest)
    if progress_cb:
        progress_cb({"processed_files": files, "total_files": files, "processed_bytes": archive_size, "total_bytes": archive_size, "current_path": source.name})
    extracted = [entry["path"] for entry in manifest if entry["status"] == "extracted"]
    return extracted, manifest


def _copy_tar_member(source_stream, destination) -> None:
    """Copies one member; a failure to read is the archive's (_TarReadError), one to write is the disk's."""
    while True:
        try:
            chunk = source_stream.read(1024 * 1024)
        except OSError as exc:  # bz2 reports damaged data as OSError
            raise _TarReadError(str(exc)) from exc
        if not chunk:
            return
        destination.write(chunk)


def _materialize_tar_links(dest_dir: Path, links: list[tuple[str, str, bool, float]], entries: dict[str, dict]) -> None:
    """Gives each link a copy of the archive file it points to. A link to a link resolves on a later
    pass; what is still unresolved after a few passes is listed as ignored."""
    pending = list(links)
    for _ in range(_TAR_LINK_PASSES):
        progressed = False
        remaining = []
        for relative, target, hard, mtime in pending:
            if not target:
                entries[relative] = {"path": relative, "ignored": True, "reason": "unsafe_link_not_followed", "size": 0, "status": "ignored", "local_path": None}
                continue
            source_entry = entries.get(target)
            if source_entry is None or source_entry.get("status") != "extracted":
                remaining.append((relative, target, hard, mtime))
                continue
            try:
                link_path = _validate_path(dest_dir, relative)
                link_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(dest_dir / target, link_path)
            except OSError as exc:
                if _is_disk_space_error(exc):
                    raise
                entries[relative] = {"path": relative, "ignored": True, "reason": "write_failed", "size": 0, "status": "ignored", "local_path": None}
                continue
            restore_mtime(link_path, mtime)
            entries[relative] = {"path": relative, "ignored": False, "reason": None, "size": source_entry["size"], "status": "extracted", "local_path": str(link_path), "link_to": target}
            progressed = True
        pending = remaining
        if not pending or not progressed:
            break
    for relative, _target, _hard, _mtime in pending:
        entries[relative] = {"path": relative, "ignored": True, "reason": "link_target_not_in_archive", "size": 0, "status": "ignored", "local_path": None}


def _zip_needs_seven_zip(source: Path) -> bool:
    """Whether this .zip uses a compression method Python cannot read.

    Python's zipfile supports stored/deflate/bzip2/lzma and nothing else, so a
    Deflate64 member -- what Windows and several collection tools emit once the
    content gets large -- makes it raise NotImplementedError halfway through.
    7-Zip reads those, and is already a dependency for the other archive
    formats, so the entry is worth checking before committing to zipfile.
    """
    try:
        with zipfile.ZipFile(source) as archive:
            return any(entry.compress_type not in _ZIPFILE_SUPPORTED_COMPRESSION for entry in archive.infolist())
    except Exception:  # noqa: BLE001
        # Unreadable central directory is a different failure; let the normal
        # zip path classify and report it rather than silently rerouting.
        return False


def _extract_ad1(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None) -> tuple[list[str], list[dict]]:
    """An AD1 logical image nested in a collection (e.g. a ZIP holding one
    .ad1): its live files are written out like an archive's members."""
    from app.ingest.ad1_image import AD1ImageError, entry_mtime, iter_ad1_files, open_ad1

    def _ad1_mtime(entry) -> float | None:
        value = entry_mtime(entry)
        return value.timestamp() if value else None

    try:
        files = list(iter_ad1_files(open_ad1(source)))
    except AD1ImageError as exc:
        _raise_classified(ArchiveExtractionError(exc.code, exc.message), source, exc)
    total_files = len(files)
    total_bytes = sum(int(entry.size or 0) for _path, entry in files)
    manifest_entries: list[dict] = []
    processed_bytes = 0
    for index, (relative, entry) in enumerate(files, start=1):
        size = int(entry.size or 0)
        processed_bytes += size
        ignored, reason = should_ignore_path(Path(relative), size=size, is_dir=False)
        record = {"path": relative, "ignored": ignored, "reason": reason, "size": size, "status": "ignored" if ignored else "extracted", "local_path": None}
        if not ignored:
            target = _validate_path(dest_dir, relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with entry.open() as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                restore_mtime(target, _ad1_mtime(entry))
                record["local_path"] = str(target)
            except OSError as exc:
                if _is_disk_space_error(exc):
                    _raise_classified(_classify_zip_failure(exc, source), source, exc)
                target.unlink(missing_ok=True)
                record.update({"status": "failed", "reason": f"{type(exc).__name__}: {exc}"[:300]})
            except Exception as exc:  # noqa: BLE001
                target.unlink(missing_ok=True)
                record.update({"status": "failed", "reason": f"{type(exc).__name__}: {exc}"[:300]})
        manifest_entries.append(record)
        if progress_cb:
            progress_cb({"processed_files": index, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": relative})
    try:
        _enforce_limits(manifest_entries)
    except ValueError as exc:
        _raise_classified(_classify_limit_exceeded(exc, source), source, exc)
    extracted = [entry["path"] for entry in manifest_entries if entry["status"] == "extracted"]
    return extracted, manifest_entries


def extract_archive(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None = None) -> tuple[list[str], list[dict]]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    suffix = source.suffix.lower()
    if suffix == ".ad1":
        extracted, manifest_entries = _extract_ad1(source, dest_dir, progress_cb)
    elif suffix == ".zip" and _zip_needs_seven_zip(source):
        extracted, manifest_entries = _extract_seven_zip(source, dest_dir, progress_cb)
    elif suffix == ".zip":
        extracted, manifest_entries = _extract_zip(source, dest_dir, progress_cb)
    elif _is_tar_archive(source):
        extracted, manifest_entries = _extract_tar(source, dest_dir, progress_cb)
    elif _is_seven_zip_supported_archive(source):
        extracted, manifest_entries = _extract_seven_zip(source, dest_dir, progress_cb)
    else:
        raise ArchiveExtractionError(
            "archive_unsupported_format",
            f"{source.name}'s file type is not a supported archive format.",
            detail=f"suffix={''.join(source.suffixes) or source.suffix!r}",
        )
    return extracted, manifest_entries


def copy_folder(source: Path, dest_dir: Path, progress_cb: Callable[[dict], None] | None = None) -> tuple[list[str], list[dict]]:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    entries = []
    extracted = []
    files = [path for path in source.rglob("*") if path.is_file()]
    total_files = len(files)
    total_bytes = sum(path.stat().st_size for path in files)
    processed_files = 0
    processed_bytes = 0
    for path in files:
        relative = path.relative_to(source)
        size = path.stat().st_size
        ignored, reason = should_ignore_path(relative, size=size, is_dir=False)
        entries.append({"path": str(relative), "ignored": ignored, "reason": reason, "size": size})
        processed_files += 1
        processed_bytes += size
        if ignored:
            if progress_cb:
                progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": str(relative)})
            continue
        target = dest_dir / relative
        ensure_within_directory(dest_dir, target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        extracted.append(str(relative))
        if progress_cb:
            progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": str(relative)})
    _enforce_limits(entries)
    return extracted, entries


def inventory_folder(source: Path, progress_cb: Callable[[dict], None] | None = None) -> tuple[list[str], list[dict]]:
    entries = []
    extracted = []
    files = [path for path in source.rglob("*") if path.is_file()]
    total_files = len(files)
    total_bytes = sum(path.stat().st_size for path in files)
    processed_files = 0
    processed_bytes = 0
    for path in files:
        relative = path.relative_to(source)
        size = path.stat().st_size
        ignored, reason = should_ignore_path(relative, size=size, is_dir=False)
        entries.append({"path": str(relative), "ignored": ignored, "reason": reason, "size": size, "status": "extracted" if not ignored else "ignored", "local_path": str(path)})
        processed_files += 1
        processed_bytes += size
        if not ignored:
            extracted.append(str(relative))
        if progress_cb:
            progress_cb({"processed_files": processed_files, "total_files": total_files, "processed_bytes": processed_bytes, "total_bytes": total_bytes, "current_path": str(relative)})
    _enforce_limits(entries)
    return extracted, entries


def write_tree_metadata(dest_path: Path, files: list[str]) -> None:
    dest_path.write_text(json.dumps({"files": sorted(files)}, indent=2), encoding="utf-8")
