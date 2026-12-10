"""Apply a registry hive's transaction logs before it is read.

Windows writes a hive's changes to `<hive>.LOG1` / `<hive>.LOG2` first and into the hive later. A
hive copied from a running system is usually "dirty": its base block's two sequence numbers differ,
and the latest keys and values are only in the logs. python-registry, which the native parsers use,
reads the hive as written. When the logs sit beside the hive, regipy replays them (old-format dirty
vectors and the newer HvLE entries) into a recovered copy, and that copy is read instead. The
evidence's own files are never changed.
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
import struct

from app.core.config import get_settings


logger = logging.getLogger(__name__)

_LOG_SUFFIXES = (".LOG1", ".LOG2", ".LOG")


def hive_is_dirty(path: Path) -> bool:
    """The base block's primary and secondary sequence numbers differ (a write was not completed)."""
    try:
        with Path(path).open("rb") as handle:
            header = handle.read(12)
    except OSError:
        return False
    if len(header) < 12 or header[:4] != b"regf":
        return False
    primary, secondary = struct.unpack_from("<II", header, 4)
    return primary != secondary


def transaction_logs_for(path: Path) -> list[Path]:
    """`<hive>.LOG1`, `<hive>.LOG2` (or a single `<hive>.LOG`) next to the hive, any case."""
    path = Path(path)
    if not path.parent.is_dir():
        return []
    siblings = {child.name.lower(): child for child in path.parent.iterdir() if child.is_file()}
    logs = []
    for suffix in _LOG_SUFFIXES:
        log = siblings.get(f"{path.name}{suffix}".lower())
        if log is not None and log.stat().st_size > 0:
            logs.append(log)
    return logs


def _recovery_dir(path: Path) -> Path:
    stat = path.stat()
    digest = hashlib.sha1(f"{path.resolve()}|{stat.st_size}|{stat.st_mtime_ns}".encode("utf-8", "ignore")).hexdigest()[:20]
    return Path(get_settings().backend_temp_dir) / "hive-recovery" / digest


def recovered_hive(path: Path) -> tuple[Path, dict]:
    """The file to read for this hive, and what was done.

    Returns the hive itself when it is clean, has no logs beside it, or the replay fails (the
    failure is reported, the hive is still read as written); otherwise a recovered copy.
    """
    path = Path(path)
    if not hive_is_dirty(path):
        return path, {"transaction_logs": "clean"}
    logs = transaction_logs_for(path)
    if not logs:
        return path, {"transaction_logs": "dirty_without_logs"}
    target = _recovery_dir(path) / path.name
    if target.is_file():
        return target, {"transaction_logs": "applied", "logs": [log.name for log in logs], "cached": True}
    try:
        from regipy.recovery import apply_transaction_logs

        target.parent.mkdir(parents=True, exist_ok=True)
        primary = logs[0]
        secondary = logs[1] if len(logs) > 1 else None
        restored, pages = apply_transaction_logs(str(path), str(primary), secondary_log_path=str(secondary) if secondary else None, restored_hive_path=str(target), verbose=False)
        return Path(restored), {"transaction_logs": "applied", "logs": [log.name for log in logs], "dirty_pages_applied": int(pages or 0)}
    except Exception as exc:  # noqa: BLE001 - the hive is still readable as written
        logger.warning("Could not apply transaction logs to %s: %s", path, exc)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        return path, {"transaction_logs": "replay_failed", "logs": [log.name for log in logs], "error": str(exc)[:300]}


def note_hive_recovery(result, info: dict) -> None:
    """Record on a parser result what was done with the hive's transaction logs."""
    result.metadata["hive_recovery"] = dict(info)
    if info.get("transaction_logs") == "replay_failed":
        result.warnings.append(f"hive_transaction_log_replay_failed: {info.get('error') or ''}".strip())
