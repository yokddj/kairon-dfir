"""Hunt a macOS FSEvents journal for an infostealer's staging folder.

Stealers (AMOS, Poseidon, Odyssey, Banshee, Cthulhu and their Windows/Linux kin) copy what they
take into one folder, zip it, upload it and delete the folder. The copies are gone by the time
anyone collects the Mac, but the file system journal (``.fseventsd``) still holds a record for
every file created in that folder and for its removal, with the full path. Finding such a folder
answers the question every victim asks: what exactly was taken.

Two passes over the journal, each reading only the pages that can matter:

1. Pages naming a credential or secret file (``Login Data``, ``Cookies``, ``key4.db``,
   ``id_ed25519``, ``login.keychain-db``...): a record of one created in a temporary or hidden
   folder (app.analysis.staging) marks that folder as a staging root.
2. Pages naming a staging root: every record under it, to list what was put there and whether the
   folder was removed afterwards.

FSEvents records carry no time. A row takes the write time of the page holding the folder's
first record: the latest moment the staging can have started (the journal flushes pages within
seconds to minutes). The event ids order everything exactly and are kept on the row.

When the collection also holds a file listing with birth times (UAC's bodyfile), the time is
narrowed with the files created just before and after in the same pages that still exist: a file's
birth time is the time of its "created" record, so the nearest such neighbours on each side bound
when the folder was filled and when it was removed (see ``_time_anchors``).
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.analysis.staging import CREDENTIAL_STORE_NAMES, SECRET_FILE_NAMES, in_staging_location, staging_root
from app.ingest.macos.fsevents import FseventsRecord, _written, iter_records, page_files, read_page_file

ARTIFACT_FAMILY = "macos_fsevents"
MAX_SAMPLE = 60
MAX_ROOTS = 50
MAX_FILES_PER_ROOT = 20000
# A stealer gathers everything in seconds to minutes. Credential files created in one folder over
# more than this are a working folder (a test suite, a forensic workstation), not a theft.
MAX_GATHERING_SECONDS = 6 * 3600
# Files created in the pages around a staging folder, looked up in the bodyfile for their birth time.
MAX_ANCHOR_CANDIDATES = 50000
# Searched in the raw page bytes: lower-casing gigabytes of journal costs more than the search.
# Each fragment is the part of a name whose case does not vary between browsers and tools
# ("Cookies", "cookies.sqlite", "Cookies.binarycookies"; "Login Data"; "login.keychain-db").
# One file is enough to find the folder (pass 2 lists the rest), so only what every stealer takes
# is searched: browser cookies and passwords, Firefox's key store, keychains, SSH keys, wallets.
_NEEDLES = (b"ookies", b"ogin Data", b"ey4.db", b"ogins.json", b"eychain", b"d_rsa", b"d_ed25519", b"allet.dat")
# What the stealers take besides browsers, named by what the analyst must rotate or check.
_CATEGORIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("browser_credentials", re.compile(r"/(?:login data(?: for account)?|cookies|web data|account web data|local state|key[34]\.db|logins\.json|cookies\.sqlite|formhistory\.sqlite|cookies\.binarycookies|form values)$", re.I)),
    ("keychain", re.compile(r"keychain|/user\.kb$", re.I)),
    ("ssh_keys", re.compile(r"/(?:\.?ssh)/|/id_(?:rsa|dsa|ecdsa|ed25519)[^/]*$", re.I)),
    ("password_text", re.compile(r"/(?:pwd|password|passwords?\.txt|masterpass[^/]*)$", re.I)),
    ("wallets", re.compile(r"wallet|/exodus|/electrum|/atomic|/ledger|/trezor|/metamask|/phantom|/binance|/tonkeeper", re.I)),
    ("messaging", re.compile(r"/telegram|/discord|/signal|/whatsapp", re.I)),
    ("cloud_and_dev_credentials", re.compile(r"/(?:\.?aws|\.?azure|gcloud|\.?kube|\.?docker)/|/config\.json$|/credentials$", re.I)),
    ("notes", re.compile(r"notestore\.sqlite|/notesmedia/", re.I)),
    ("shell_history", re.compile(r"(?:zsh|bash)_?history|/\.?zshrc$", re.I)),
    ("documents", re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|odt|png|jpe?g|heic|kdbx|rdp|ovpn|pem|p12|pfx|key|csv)$", re.I)),
)


@dataclass
class _Root:
    path: str
    first_event_id: int
    first_page_written: str | None
    trigger: str
    last_trigger_written: str | None = None
    files: dict[str, int] = field(default_factory=dict)
    removed: set[str] = field(default_factory=set)
    last_event_id: int = 0
    removal_page_written: str | None = None
    root_removed: bool = False
    removal_event_id: int = 0


def _absolute(path: str) -> str:
    return "/" + path.lstrip("/")


def _category(path: str) -> str | None:
    for name, pattern in _CATEGORIES:
        if pattern.search(path):
            return name
    return None


def _volume_prefix(directory: Path) -> str:
    """The mount point a volume's journal paths are relative to ('' for the Data volume and /)."""
    text = str(directory.parent).replace("\\", "/")
    marker = "[root]"
    index = text.find(marker)
    relative = text[index + len(marker):] if index >= 0 else ""
    # The Data volume is mounted at /System/Volumes/Data but its paths read as the user sees them.
    return "" if relative in {"", "/", "/System/Volumes/Data"} else relative.rstrip("/")


def _records_naming(data: bytes, *, page_file: str, page_written: str | None):
    """Only the records whose path holds a needle, read in place.

    Browsers rewrite their Cookies and Login Data constantly, so nearly every page names one:
    decoding every record of those pages would read the whole journal. A record is its path, a
    NUL, then the event id and flags; the bytes before a path end in the zero high bytes of the
    previous record's ids, so the path starts after the last NUL before the needle.
    """
    seen: set[int] = set()
    for needle in _NEEDLES:
        position = data.find(needle)
        while position >= 0:
            end = data.find(b"\0", position)
            if end < 0 or end + 13 > len(data):
                break
            start = data.rfind(b"\0", 0, position) + 1
            if start not in seen:
                seen.add(start)
                event_id, flags = struct.unpack_from("<QI", data, end + 1)
                yield FseventsRecord(
                    path=data[start:end].decode("utf-8", errors="replace"),
                    event_id=event_id, flags=flags, node_id=None,
                    page_file=page_file, page_written=page_written, version=0,
                )
            position = data.find(needle, end)


def find_staging_roots(directory: Path) -> dict[str, _Root]:
    """Pass 1: folders where a credential or secret file was created."""
    roots: dict[str, _Root] = {}
    prefix = _volume_prefix(directory)
    for page in page_files(directory):
        data = read_page_file(page)
        if data is None:
            continue
        written = _written(page)
        for record in _records_naming(data, page_file=page.name, page_written=written):
            if "created" not in record.changes or record.item_type == "folder":
                continue
            path = prefix + _absolute(record.path)
            name = path.rsplit("/", 1)[-1].lower()
            if name not in CREDENTIAL_STORE_NAMES and name not in SECRET_FILE_NAMES:
                continue
            if not in_staging_location(path):
                continue
            root = staging_root(path)
            if not root:
                continue
            known = roots.get(root.lower())
            if known is None:
                if len(roots) >= MAX_ROOTS:
                    continue
                roots[root.lower()] = _Root(path=root, first_event_id=record.event_id, first_page_written=written, trigger=path, last_trigger_written=written)
                continue
            if record.event_id < known.first_event_id:
                known.first_event_id = record.event_id
                known.first_page_written = written
            known.last_trigger_written = written
    return {key: root for key, root in roots.items() if _gathered_quickly(root)}


def _seconds_between(first: str | None, last: str | None) -> float:
    try:
        return abs((datetime.fromisoformat(str(last)) - datetime.fromisoformat(str(first))).total_seconds())
    except (TypeError, ValueError):
        return 0.0


def _gathered_quickly(root: _Root) -> bool:
    return _seconds_between(root.first_page_written, root.last_trigger_written) <= MAX_GATHERING_SECONDS


def _inventory(directory: Path, roots: dict[str, _Root], anchors: dict[str, tuple[int, str | None]] | None = None) -> None:
    """Pass 2: every record under each staging root, oldest page first.

    A root whose folder already existed long before the first credential file reached it is a
    folder in everyday use (a project, a download cache, an analyst's workspace) that happened to
    receive one: it is dropped as soon as that is seen, and no longer read.
    """
    if not roots:
        return
    prefix = _volume_prefix(directory)
    seen: set[str] = set()

    def needles() -> set[bytes]:
        # The journal writes a path as the file system spells it, which is how the root was found.
        return {root.path[len(prefix):].lstrip("/").encode("utf-8") for root in roots.values()}

    wanted = needles()
    for page in page_files(directory):
        if not roots:
            return
        data = read_page_file(page)
        if data is None:
            continue
        if not any(needle in data for needle in wanted):
            continue
        written = _written(page)
        for record in iter_records(data, page_file=page.name, page_written=written):
            path = prefix + _absolute(record.path)
            lowered_path = path.lower()
            matched = False
            for key, root in list(roots.items()):
                if lowered_path != key and not lowered_path.startswith(key + "/"):
                    continue
                matched = True
                if key not in seen:
                    seen.add(key)
                    if _seconds_between(written, root.first_page_written) > MAX_GATHERING_SECONDS:
                        del roots[key]
                        wanted = needles()
                        break
                    root.first_page_written = written
                root.first_event_id = min(root.first_event_id, record.event_id)
                root.last_event_id = max(root.last_event_id, record.event_id)
                changes = record.changes
                if lowered_path == key:
                    if "removed" in changes:
                        root.root_removed = True
                        root.removal_page_written = written
                        root.removal_event_id = record.event_id
                    break
                relative = path[len(root.path) + 1:]
                if record.item_type != "folder" and ({"created", "modified", "renamed"} & set(changes)) and len(root.files) < MAX_FILES_PER_ROOT:
                    root.files.setdefault(relative, record.event_id)
                if "removed" in changes:
                    root.removed.add(relative)
                    root.removal_page_written = written
                    root.removal_event_id = record.event_id
                break
            if not matched and anchors is not None and record.item_type == "file" and "created" in record.changes:
                if path in anchors or len(anchors) < MAX_ANCHOR_CANDIDATES:
                    # The last creation wins: a file's birth time belongs to its latest "created".
                    anchors[path] = (record.event_id, written)


def _bodyfile_for(directory: Path) -> Path | None:
    """UAC's file listing next to the collected tree the journal was found in (``<uac>/[root]/...``)."""
    for parent in directory.parents:
        if parent.name == "[root]":
            candidate = parent.parent / "bodyfile" / "bodyfile.txt"
            return candidate if candidate.is_file() else None
    return None


def _time_anchors(bodyfile: Path | None, anchors: dict[str, tuple[int, str | None]]) -> list[tuple[int, datetime]]:
    """(event id, time) pairs: files whose "created" record is in the journal and whose birth time
    is in the listing. A birth time later than the page holding the record means the file was made
    again afterwards (its birth belongs to a later record): it is not an anchor."""
    if bodyfile is None or not anchors:
        return []
    wanted: dict[bytes, str] = {}
    for path in anchors:
        encoded = path.encode("utf-8")
        wanted[encoded] = path
        wanted[b"/System/Volumes/Data" + encoded] = path
    found: list[tuple[int, datetime]] = []
    try:
        with bodyfile.open("rb") as handle:
            for line in handle:
                first = line.find(b"|")
                if first < 0:
                    continue
                fields = line[first + 1:].rstrip(b"\r\n").rsplit(b"|", 9)
                if len(fields) != 10:
                    continue
                path = wanted.get(fields[0])
                if path is None:
                    continue
                try:
                    seconds = int(float(fields[9]))
                except ValueError:
                    continue
                if seconds <= 0:
                    continue
                event_id, page_written = anchors[path]
                born = datetime.fromtimestamp(seconds, tz=timezone.utc)
                try:
                    if page_written and born > datetime.fromisoformat(page_written) + timedelta(seconds=1):
                        continue
                except ValueError:
                    continue
                found.append((event_id, born))
    except OSError:
        return []
    found.sort()
    return found


def _bounds(anchors: list[tuple[int, datetime]], event_id: int, latest: str | None) -> tuple[datetime | None, datetime | None]:
    """When the record with this event id was written: after the nearest anchor before it, before
    the nearest anchor after it (or the page's write time)."""
    upper: datetime | None = None
    try:
        upper = datetime.fromisoformat(latest) if latest else None
    except ValueError:
        upper = None
    lower: datetime | None = None
    for anchor_id, born in anchors:
        if anchor_id <= event_id:
            lower = born if lower is None or born > lower else lower
        elif upper is None or born < upper:
            upper = born
            break
    if lower is not None and upper is not None and lower > upper:
        lower = None
    return lower, upper


def _clock(value: datetime | None) -> str:
    return value.strftime("%H:%M:%S") if value else "?"


def _span(lower: datetime, upper: datetime | None) -> str:
    if upper is None or upper == lower:
        return f"at {_clock(lower)} UTC" if upper == lower else f"after {_clock(lower)} UTC"
    return f"between {_clock(lower)} and {_clock(upper)} UTC"


def hunt_directory(directory: Path, source_path: str) -> list[dict[str, Any]]:
    roots = find_staging_roots(directory)
    anchor_candidates: dict[str, tuple[int, str | None]] = {}
    _inventory(directory, roots, anchor_candidates)
    roots = {key: root for key, root in roots.items() if root.files}
    anchors = _time_anchors(_bodyfile_for(directory), anchor_candidates) if roots else []
    rows: list[dict[str, Any]] = []
    for root in sorted(roots.values(), key=lambda item: item.first_event_id):
        files = sorted(root.files, key=lambda name: root.files[name])
        categories: dict[str, int] = {}
        for name in files:
            category = _category("/" + name)
            if category:
                categories[category] = categories.get(category, 0) + 1
        removed_all = root.root_removed or (bool(files) and all(name in root.removed for name in files))
        credential_files = sorted({name.rsplit("/", 1)[-1] for name in files if name.rsplit("/", 1)[-1].lower() in CREDENTIAL_STORE_NAMES | SECRET_FILE_NAMES})
        summary = ", ".join(f"{name.replace('_', ' ')} ({count})" for name, count in sorted(categories.items(), key=lambda item: -item[1]))
        started_after, started_before = _bounds(anchors, root.first_event_id, root.first_page_written)
        removed_after, removed_before = (
            _bounds(anchors, root.removal_event_id, root.removal_page_written) if removed_all and root.removal_event_id else (None, None)
        )
        timing = ""
        if started_after:
            timing = f"; first written {_span(started_after, started_before)}"
            if removed_after:
                timing += f", removed {_span(removed_after, removed_before)}"
            timing += " (estimated from neighbouring files' birth times)"
        message = (
            f"Staging folder {root.path}: {len(files)} files put there"
            + (f" - {summary}" if summary else "")
            + ("; the folder was removed afterwards" if removed_all else "")
            + timing
        )
        rows.append({
            "artifact_family": ARTIFACT_FAMILY,
            "artifact_type": "fsevents_hunt",
            "event_action": "credential_staging_folder",
            "source_file": source_path,
            # The earliest moment the folder can have been filled when the neighbours tell it,
            # otherwise the latest (the page's write time).
            "timestamp": started_after.isoformat() if started_after else root.first_page_written,
            "timestamp_status": "estimated_from_neighbours" if started_after else "fsevents_page_written",
            "estimated_start_after": started_after.isoformat() if started_after else None,
            "estimated_start_before": started_before.isoformat() if started_before else None,
            "estimated_removal_after": removed_after.isoformat() if removed_after else None,
            "estimated_removal_before": removed_before.isoformat() if removed_before else None,
            "time_anchor_count": len(anchors),
            "file_path": root.path,
            "trigger_path": root.trigger,
            "staged_file_count": len(files),
            "staged_files": files[:MAX_SAMPLE],
            "staged_categories": categories,
            "staged_category_list": [f"{name}:{count}" for name, count in sorted(categories.items())],
            "credential_files": credential_files[:MAX_SAMPLE],
            "staging_removed": removed_all,
            "removal_page_written": root.removal_page_written,
            "first_event_id": root.first_event_id,
            "last_event_id": root.last_event_id,
            "message": message[:2000],
        })
    return rows


def parse_fsevents_hunt(path: Path, *, source_path: str) -> list[dict[str, Any]]:
    """Entry point for the artifact row standing for one volume's journal (a file inside it)."""
    directory = path if path.is_dir() else path.parent
    if directory.name != ".fseventsd":
        return []
    folder_source = source_path.rsplit("/", 1)[0] if "/" in source_path else source_path
    return hunt_directory(directory, folder_source)
