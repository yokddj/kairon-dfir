"""Bash/ZSH history parser."""
from __future__ import annotations
import re
from datetime import datetime, timezone
from pathlib import Path

_ZSH_EXTENDED_RE = re.compile(r"^:\s*(\d+):\d+;(.*)$", re.DOTALL)
# bash writes "#<epoch seconds>" before each command when HISTTIMEFORMAT is set; bash itself reads a
# comment line starting with a digit as the next command's time.
_BASH_TIMESTAMP_RE = re.compile(r"^#(\d{1,12})$")

_MONTH_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

# BSD systems (seen on a FreeBSD-based appliance) can audit-log every
# interactive shell command through syslog, writing to a dedicated file
# (bash.log/sh.log) rather than the shell's own ~/.bash_history -- each
# line is a normal BSD-syslogd envelope ("<facility> host process[pid]:
# ...", see app.ingest.linux.syslog._SYSLOG_RE) whose message is this
# specific "<user> on <tty> shell_command=\"<command>\"" shape. Previously
# unrecognized by any filename pattern at all, so these files were
# misclassified as generic_csv and produced zero events -- every command
# run on the box was invisible to search.
_BSD_SHELL_AUDIT_ENVELOPE_RE = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?:<([\w.]+)>\s+)?(\S+)\s+(\S+?)(?:\[(\d+)\])?\s*:\s+(.*)$"
)
_BSD_SHELL_AUDIT_MESSAGE_RE = re.compile(r'^(\S+)\s+on\s+(\S+)\s+shell_command="(.*)"\s*$')


def _parse_bsd_syslog_timestamp(ts_str: str) -> str | None:
    match = re.match(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", ts_str.strip())
    if not match:
        return None
    month_str, day_str, hour_str, minute_str, second_str = match.groups()
    month = _MONTH_MAP.get(month_str.lower())
    if month is None:
        return None
    try:
        year = datetime.now(tz=timezone.utc).year
        return datetime(year, month, int(day_str), int(hour_str), int(minute_str), int(second_str), tzinfo=timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return None


def _bsd_audit_other_line(source_path: str, line_number: int, raw: str, *, timestamp: str | None, host: str | None = None,
                          process: str | None = None, pid: int | None = None, message: str | None = None) -> dict:
    """A line of a shell audit log that is not a recorded command."""
    return {
        "artifact_family": "linux_shell_history",
        "artifact_type": "bsd_shell_audit",
        "source_file": source_path,
        "line_number": line_number,
        "hostname": host,
        "process": process,
        "pid": pid,
        "timestamp": timestamp,
        "timestamp_status": "assumed_year_utc" if timestamp else "missing",
        "message": (message or raw)[:2000],
        "raw_excerpt": raw[:2000],
    }


def parse_bsd_shell_audit_log(content: str, *, source_path: str = "") -> list[dict]:
    results: list[dict] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        envelope_match = _BSD_SHELL_AUDIT_ENVELOPE_RE.match(stripped)
        if not envelope_match:
            # Never drop a line: whatever the file holds stays searchable, undated.
            results.append(_bsd_audit_other_line(source_path, line_number, stripped, timestamp=None))
            continue
        ts_str, _facility, host, process_raw, pid_str, message = envelope_match.groups()
        audit_match = _BSD_SHELL_AUDIT_MESSAGE_RE.match(message.strip())
        if not audit_match:
            # Not every line is a command (start-up and rotation notices, other programs logging to
            # the same file, a different command format): kept with its time and text.
            results.append(_bsd_audit_other_line(
                source_path, line_number, stripped, timestamp=_parse_bsd_syslog_timestamp(ts_str),
                host=host, process=(process_raw or "").rstrip(":") or None, pid=int(pid_str) if pid_str else None, message=message,
            ))
            continue
        username, tty, command = audit_match.groups()
        results.append({
            "artifact_family": "linux_shell_history",
            "artifact_type": "bsd_shell_audit",
            "source_file": source_path,
            "line_number": line_number,
            "username": username,
            "process": (process_raw or "").rstrip(":") or None,
            "terminal": tty,
            "hostname": host,
            "pid": int(pid_str) if pid_str else None,
            "command": command[:4000],
            "timestamp": _parse_bsd_syslog_timestamp(ts_str),
            "timestamp_status": "assumed_year_utc",
            "message": command[:2000],
            "raw_excerpt": stripped[:2000],
        })
    return results


def _epoch_iso(value: str) -> str | None:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def _infer_username(source_path: str) -> str | None:
    path_str = str(source_path).replace("\\", "/")
    # /home/<user> on Linux, /Users/<user> on macOS.
    match = re.search(r"/(?:home|Users)/([^/]+)/", path_str)
    if match and match.group(1) != "Shared":
        return match.group(1)
    match = re.search(r"/root/", path_str)
    if match:
        return "root"
    return None


def _detect_shell_type(source_path: str) -> str:
    lower = str(source_path).lower()
    if "zsh_history" in lower or ".zsh" in lower:
        return "zsh"
    return "bash"


_ZSH_META = 0x83


def unmetafy_zsh(raw: bytes) -> bytes:
    """Undo zsh's history encoding: bytes 0x83-0xA2 and NUL are stored as 0x83 then byte ^ 0x20.

    Read as plain UTF-8, every accented letter or emoji of a zsh history turns into mojibake
    ("está" -> "estÃ\ufffd"), and searches for the real text fail.
    """
    if bytes([_ZSH_META]) not in raw:
        return raw
    out = bytearray()
    index = 0
    length = len(raw)
    while index < length:
        byte = raw[index]
        if byte == _ZSH_META and index + 1 < length:
            out.append(raw[index + 1] ^ 0x20)
            index += 2
            continue
        out.append(byte)
        index += 1
    return bytes(out)


def _continues(line: str) -> bool:
    """A history line ending in an odd number of backslashes goes on in the next line."""
    stripped = line.rstrip("\r")
    trailing = len(stripped) - len(stripped.rstrip("\\"))
    return trailing % 2 == 1


def _logical_lines(content: str, shell_type: str) -> list[tuple[int, str]]:
    """(first line number, text) of each history entry, multi-line commands joined.

    Both shells store a command typed over several lines (``cmd \\`` then Enter) as several file
    lines, each but the last ending in a backslash; zsh's extended format stamps only the first.
    Read one by one, each piece became its own "command" (a lone ``\\``, a stray pipe), the time
    was lost for all but the first, and nothing could match the command as it ran.
    """
    entries: list[tuple[int, str]] = []
    pending: list[str] = []
    start = 0
    for line_number, line in enumerate(content.splitlines(), start=1):
        if pending:
            new_entry = shell_type == "zsh" and _ZSH_EXTENDED_RE.match(line.strip())
            if not new_entry:
                pending.append(line)
                if not _continues(line):
                    entries.append((start, "\n".join(pending)))
                    pending = []
                continue
            entries.append((start, "\n".join(pending)))
            pending = []
        if _continues(line):
            pending = [line]
            start = line_number
            continue
        entries.append((line_number, line))
    if pending:
        entries.append((start, "\n".join(pending)))
    return entries


def parse_shell_history(
    content: str | bytes,
    *,
    source_path: str = "",
    username: str | None = None,
) -> list[dict]:
    results: list[dict] = []
    inferred_user = username or _infer_username(source_path)
    shell_type = _detect_shell_type(source_path)
    if isinstance(content, bytes):
        content = (unmetafy_zsh(content) if shell_type == "zsh" else content).decode("utf-8", errors="replace")
    current_timestamp = None

    for line_number, line in _logical_lines(content, shell_type):
        stripped = line.strip()
        if not stripped:
            current_timestamp = None
            continue

        if shell_type == "zsh":
            zsh_match = _ZSH_EXTENDED_RE.match(stripped)
            if zsh_match:
                epoch_str = zsh_match.group(1)
                command = zsh_match.group(2).strip()
                try:
                    epoch = int(epoch_str)
                    current_timestamp = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
                except (ValueError, OverflowError, OSError):
                    current_timestamp = None
            else:
                if stripped.startswith(":"):
                    current_timestamp = None
                    continue
                command = stripped
        else:
            bash_match = _BASH_TIMESTAMP_RE.match(stripped)
            if bash_match:
                current_timestamp = _epoch_iso(bash_match.group(1))
                continue
            command = stripped

        if not command:
            continue

        truncated = command[:4000] if len(command) > 4000 else command
        raw_excerpt = truncated[:2000]
        timestamp = current_timestamp
        if shell_type == "bash":
            # A bash time belongs to the one command after it.
            current_timestamp = None

        results.append({
            "artifact_family": "linux_shell_history",
            "artifact_type": f"{shell_type}_history",
            "source_file": source_path,
            "line_number": line_number,
            "username": inferred_user,
            "shell_type": shell_type,
            "command": truncated,
            "timestamp": timestamp,
            "message": truncated[:2000],
            "raw_excerpt": raw_excerpt,
        })

    return results
