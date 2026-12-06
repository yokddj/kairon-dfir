"""Leads hunted in UAC's bodyfile at ingest: the few lines worth an event among millions.

The bodyfile (app.ingest.uac.bodyfile) lists every file of the collected system with its times. It
is far too large to index line by line, so the full listing stays a search on demand. A few kinds
of file, though, are evidence on their own and must not wait for someone to think of searching
for them (see app.analysis.staging):

* a browser credential store (Login Data, Cookies, Web Data, Local State, key4.db...) copied into a
  temporary or hidden folder: what an infostealer staged before uploading it;
* a browser extension's storage copied the same way (crypto wallets, password managers);
* a hidden program in a temporary folder, or any program in a hidden folder under
  ``~/Library/Application Support``: how macOS loaders and their persistence hide.

Each becomes one row, timed by the file's birth (or modification) time, with the file's four
times kept. Extension copies are reported once per extension and staging folder.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

from app.analysis.staging import hidden_program, staged_credential_store, staged_extension_id
from app.ingest.uac.bodyfile import parse_line

ARTIFACT_FAMILY = "uac_bodyfile"
MAX_ROWS = 2000
# Cheap byte prefilter: a line can only match if it mentions one of these.
_NEEDLES = (
    b"/tmp/", b"/var/folders/", b"/dev/shm/", b"/users/shared/", b"application support/.",
    b"login data", b"cookies", b"web data", b"local state", b"key4.db", b"key3.db", b"logins.json",
    b"formhistory", b"signons", b"keychain", b"/ext/", b"extension settings", b"indexeddb",
)


def _is_regular(mode: str) -> bool:
    mode = mode.split("/", 1)[-1] if "/" in mode else mode
    return mode[:1] in {"-", "r"} if mode else False


def _is_executable(mode: str) -> bool:
    bits = mode.split("/", 1)[-1] if "/" in mode else mode
    return len(bits) >= 10 and any(bits[index] in {"x", "s", "t"} for index in (3, 6, 9))


def _staging_root(path: str, marker: str) -> str:
    index = path.find(marker)
    return path[:index] if index > 0 else path.rsplit("/", 1)[0]


def _row(record: dict[str, Any], *, action: str, indicator: str, message: str, source_path: str, **extra: Any) -> dict[str, Any]:
    timestamp = record.get("crtime") or record.get("mtime")
    return {
        "artifact_family": ARTIFACT_FAMILY,
        "artifact_type": "bodyfile_hunt",
        "event_action": action,
        "source_file": source_path,
        "timestamp": timestamp,
        "timestamp_status": "file_birth" if record.get("crtime") else "file_mtime",
        "file_path": record["path"],
        "file_size": record.get("size"),
        "file_mode": record.get("mode"),
        "file_uid": record.get("uid"),
        "file_atime": record.get("atime"),
        "file_mtime": record.get("mtime"),
        "file_ctime": record.get("ctime"),
        "file_crtime": record.get("crtime"),
        "hunt_indicator": indicator,
        "message": message,
        **extra,
    }


def iter_hunt_rows(path: Path, *, source_path: str) -> Iterator[dict[str, Any]]:
    seen_extensions: set[tuple[str, str]] = set()
    emitted = 0
    with path.open("rb") as handle:
        for raw in handle:
            lowered = raw.lower()
            if not any(needle in lowered for needle in _NEEDLES):
                continue
            record = parse_line(raw.decode("utf-8", errors="replace"))
            if record is None:
                continue
            file_path = record["path"]
            mode = str(record.get("mode") or "")
            row = None
            store = staged_credential_store(file_path) if _is_regular(mode) else None
            if store:
                row = _row(record, action="credential_store_staged", indicator="credential_store_staged", source_path=source_path,
                           message=f"Browser credential store '{store}' copied into a staging folder: {file_path}",
                           credential_store=store)
            else:
                extension = staged_extension_id(file_path)
                if extension:
                    key = (_staging_root(file_path, extension), extension)
                    if key not in seen_extensions:
                        seen_extensions.add(key)
                        row = _row(record, action="extension_data_staged", indicator="extension_data_staged", source_path=source_path,
                                   message=f"Browser extension {extension} storage copied into a staging folder: {key[0]}",
                                   extension_id=extension)
                elif _is_regular(mode):
                    reason = hidden_program(file_path, size=record.get("size"), executable=_is_executable(mode))
                    if reason:
                        row = _row(record, action="hidden_program", indicator="hidden_program", source_path=source_path,
                                   message=f"{reason}: {file_path} ({record.get('size') or 0} bytes)")
            if row is None:
                continue
            yield row
            emitted += 1
            if emitted >= MAX_ROWS:
                return


def parse_bodyfile_hunt(path: Path, source_path: str) -> list[dict[str, Any]]:
    return list(iter_hunt_rows(path, source_path=source_path))
