"""Windows Mail (the Mail and Calendar app) stores.

Two generations exist:

* **Unistore** (Windows 8 and early Windows 10): ``AppData\\Local\\Comms\\UnistoreDB\\store.vol``,
  an ESE database. Its Message, Recipient, Attachment and Folders tables name their columns by
  MAPI property tag ("0037001f" is PR_SUBJECT, [MS-OXPROPS]), so they are read by tag here.
* **Hx** (Windows 10/11 from about 2019 until the app was retired in 2024):
  ``AppData\\Local\\Packages\\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\\LocalState\\HxStore.hxd``,
  a proprietary undocumented format. It is listed, never parsed.

Validated against a real store.vol whose mail tables were empty (folders and accounts only); the
message, recipient and attachment reading has only been exercised on synthetic records. The column
that links a recipient or attachment to its message (20030013) is not a documented MAPI tag: it is
used only when its values match message ids, otherwise recipients and attachments stay unlinked.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.ingest.email.helpers import normalize_windows_path, parse_email_domain
from app.ingest.identity_extraction import extract_user_from_path

HX_STORE_PATTERN = re.compile(
    r"users\\[^\\]+\\appdata\\local\\packages\\microsoft\.windowscommunicationsapps_[^\\]+\\localstate\\hxstore\.hxd$",
    re.IGNORECASE,
)
UNISTORE_DB_PATTERN = re.compile(r"\\comms\\unistoredb\\store\.vol$", re.IGNORECASE)

MAX_MESSAGES = 50_000

# MAPI property tags as Unistore names its columns.
_ID = "00010003"
_PARENT_FOLDER = "0e090013"
_FOLDER_NAME = "3001001f"
_SUBJECT = "0037001f"
_SUBJECT_PREFIX = "003d001f"
_SENDER_NAME = "0c1a001f"
_SENDER_ADDRESS = "0c1f001f"
_SENT_REPRESENTING_NAME = "0042001f"
_SENT_REPRESENTING_ADDRESS = "0065001f"
_CLIENT_SUBMIT_TIME = "00390040"
_DELIVERY_TIME = "0e060040"
_CREATION_TIME = "30070040"
_MESSAGE_FLAGS = "0e070013"
_MESSAGE_SIZE = "0e080013"
_RECIPIENT_TYPE = "0c150013"
_RECIPIENT_NAME = "3001001f"
_RECIPIENT_ADDRESS = "3003001f"
_ATTACH_FILENAME = "3704001f"
_ATTACH_EXTENSION = "3703001f"
_ATTACH_MIME = "370e001f"
_ATTACH_SIZE = "0e200013"
_PARENT_MESSAGE = "20030013"

_MSGFLAG_READ = 0x1
_MSGFLAG_UNSENT = 0x8
_MSGFLAG_HASATTACH = 0x10


def is_hx_store_path(path: str | None) -> bool:
    normalized = normalize_windows_path(path)
    return bool(normalized and HX_STORE_PATTERN.search(normalized))


def is_unistore_db_path(path: str | None) -> bool:
    normalized = normalize_windows_path(path)
    return bool(normalized and UNISTORE_DB_PATTERN.search(normalized))


def _get(record, column: str):
    try:
        return record.get(column)
    except Exception:  # noqa: BLE001 - columns vary between builds
        return None


def _text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-16-le", errors="replace")
    text = str(value).replace("\x00", "").strip()
    return text or None


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _filetime(value) -> str | None:
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")
    ticks = _int(value)
    if not ticks or ticks <= 0:
        return None
    try:
        moment = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None
    if moment.year < 1990 or moment.year > 2100:
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _records(db, name: str) -> list:
    try:
        return list(db.table(name).records())
    except Exception:  # noqa: BLE001 - a missing or damaged table reads as empty
        return []


def _count(db, name: str) -> int:
    try:
        return sum(1 for _ in db.table(name).records())
    except Exception:  # noqa: BLE001
        return 0


def _folder_paths(folders: list) -> dict[int, str]:
    names: dict[int, str] = {}
    parents: dict[int, int | None] = {}
    for record in folders:
        folder_id = _int(_get(record, _ID))
        if folder_id is None:
            continue
        names[folder_id] = _text(_get(record, _FOLDER_NAME)) or ""
        parents[folder_id] = _int(_get(record, _PARENT_FOLDER))
    paths: dict[int, str] = {}
    for folder_id in names:
        parts: list[str] = []
        current: int | None = folder_id
        seen: set[int] = set()
        while current is not None and current in names and current not in seen:
            seen.add(current)
            name = names[current]
            if name and name not in {"\\", "IPM.Root"}:
                parts.append(name)
            current = parents.get(current)
        paths[folder_id] = "/".join(reversed(parts))
    return paths


def _linked(records: list, message_ids: set[int]) -> dict[int, list]:
    """Group recipients/attachments by message, only when the link column really points at messages."""
    grouped: dict[int, list] = {}
    if not records or not message_ids:
        return grouped
    values = [_int(_get(record, _PARENT_MESSAGE)) for record in records]
    matching = sum(1 for value in values if value in message_ids)
    if matching * 2 < len(records):
        return grouped
    for record, value in zip(records, values):
        if value in message_ids:
            grouped.setdefault(value, []).append(record)
    return grouped


def _message_row(record, *, folder: str, recipients: list, attachments: list, source: str, user: str | None) -> dict:
    to, cc, bcc = [], [], []
    for recipient in recipients:
        address = _text(_get(recipient, _RECIPIENT_ADDRESS)) or _text(_get(recipient, _RECIPIENT_NAME))
        if not address:
            continue
        kind = _int(_get(recipient, _RECIPIENT_TYPE))
        (cc if kind == 2 else bcc if kind == 3 else to).append(address)
    attachment_items = []
    for attachment in attachments:
        name = _text(_get(attachment, _ATTACH_FILENAME))
        if not name:
            continue
        attachment_items.append(
            {
                "file_name": name,
                "content_type": _text(_get(attachment, _ATTACH_MIME)),
                "size": _int(_get(attachment, _ATTACH_SIZE)),
                "extension": (_text(_get(attachment, _ATTACH_EXTENSION)) or Path(name).suffix or "").lower() or None,
                "is_suspicious": False,
                "risk_reasons": [],
            }
        )
    flags = _int(_get(record, _MESSAGE_FLAGS)) or 0
    sender_address = _text(_get(record, _SENDER_ADDRESS)) or _text(_get(record, _SENT_REPRESENTING_ADDRESS))
    sender_name = _text(_get(record, _SENDER_NAME)) or _text(_get(record, _SENT_REPRESENTING_NAME))
    subject = _text(_get(record, _SUBJECT))
    # The prefix keeps its trailing space ("RE: "): PR_SUBJECT_PREFIX is joined to the subject as is.
    raw_prefix = _get(record, _SUBJECT_PREFIX)
    prefix = str(raw_prefix).replace("\x00", "") if raw_prefix not in (None, "") else None
    if subject and prefix and not subject.startswith(prefix):
        subject = f"{prefix}{subject}"
    delivered = _filetime(_get(record, _DELIVERY_TIME))
    submitted = _filetime(_get(record, _CLIENT_SUBMIT_TIME))
    created = _filetime(_get(record, _CREATION_TIME))
    tags = ["windows_mail"]
    if flags & _MSGFLAG_UNSENT:
        tags.append("email_unsent")
    domains = sorted({domain for domain in [parse_email_domain(sender_address), *[parse_email_domain(item) for item in to + cc + bcc]] if domain})
    message_id = _int(_get(record, _ID))
    return {
        "EventType": "email_message",
        "Timestamp": delivered or submitted or created,
        "Date": delivered or submitted or created,
        "ClientSubmitTime": submitted,
        "Subject": subject,
        "FromAddress": sender_address,
        "FromDisplayName": sender_name,
        "ToAddresses": to,
        "CcAddresses": cc,
        "BccAddresses": bcc,
        "Attachments": attachment_items,
        "Domains": domains,
        "RiskScore": 15,
        "SuspiciousReasons": [],
        "Tags": tags,
        "MessageSize": _int(_get(record, _MESSAGE_SIZE)),
        "MailboxName": folder or None,
        "MailboxType": "windows_mail_unistore",
        "MessageIndex": message_id,
        "SourceFile": source,
        "FilePath": source,
        "SourceKind": "windows_mail_unistore",
        "ParserStatus": "parsed",
        "User": user,
        "IsRead": bool(flags & _MSGFLAG_READ),
        "HasAttachments": bool(flags & _MSGFLAG_HASATTACH) or bool(attachment_items),
    }


def parse_unistore_store(path: Path, *, source_path: str | None = None) -> tuple[list[dict], dict]:
    """Messages of a Unistore store.vol, plus one row describing the store itself."""
    from dissect.esedb.esedb import EseDB

    source = normalize_windows_path(source_path or str(path)) or str(path)
    user = extract_user_from_path(source)
    with path.open("rb") as handle:
        db = EseDB(handle)
        folders = _records(db, "Folders")
        folder_paths = _folder_paths(folders)
        messages = []
        truncated = False
        try:
            for record in db.table("Message").records():
                if len(messages) >= MAX_MESSAGES:
                    truncated = True
                    break
                messages.append(record)
        except Exception:  # noqa: BLE001 - not a mail store: no Message table
            messages = []
        message_ids = {value for value in (_int(_get(record, _ID)) for record in messages) if value is not None}
        recipients = _linked(_records(db, "Recipient"), message_ids)
        attachments = _linked(_records(db, "Attachment"), message_ids)
        counts = {
            "messages": len(messages),
            "contacts": _count(db, "Contact"),
            "appointments": _count(db, "Appointment"),
            "accounts": len({_int(_get(record, "00020003")) for record in folders} - {None}),
        }
    rows = [
        _message_row(
            record,
            folder=folder_paths.get(_int(_get(record, _PARENT_FOLDER)) or -1, ""),
            recipients=recipients.get(_int(_get(record, _ID)) or -1, []),
            attachments=attachments.get(_int(_get(record, _ID)) or -1, []),
            source=source,
            user=user,
        )
        for record in messages
    ]
    summary = (
        f"Windows Mail store: {counts['messages']} messages, {counts['contacts']} contacts, "
        f"{counts['appointments']} calendar items, {counts['accounts']} accounts"
    )
    rows.append(
        {
            "EventType": "email_mailbox_observed",
            "FilePath": source,
            "FileSize": path.stat().st_size,
            "SourceFile": source,
            "SourceKind": "windows_mail_unistore",
            "MailboxType": "windows_mail_unistore",
            "MailboxName": summary,
            "ParserStatus": "parsed",
            "RiskScore": 5,
            "SuspiciousReasons": [],
            "Tags": ["windows_mail", "windows_mail_store"],
            "User": user,
            "StoreCounts": counts,
        }
    )
    warnings = ["windows_mail_messages_truncated"] if truncated else []
    audit = {
        "records_read": len(rows),
        "records_parsed": len(rows),
        "records_indexed": len(rows),
        "message_count": len(messages),
        "attachment_count": sum(len(row.get("Attachments") or []) for row in rows),
        "mailbox_inventory_count": 1,
        "windows_mail_store_counts": counts,
        "warnings": warnings,
        "parser_errors": [],
    }
    return rows, audit


def parse_hx_store(path: Path, *, source_path: str | None = None) -> tuple[list[dict], dict]:
    """The Hx store is listed with its size and time; its format is not parsed."""
    source = normalize_windows_path(source_path or str(path)) or str(path)
    stat = path.stat()
    row = {
        "EventType": "email_mailbox_observed",
        "FilePath": source,
        "FileSize": stat.st_size,
        "SourceFile": source,
        "SourceKind": "windows_mail_hx",
        "MailboxType": "windows_mail_hx",
        "MailboxName": "Windows Mail store (Hx format, not parsed)",
        "ParserStatus": "inventory_only",
        "UnsupportedReason": "windows_mail_hx_format_not_parsed",
        "RiskScore": 5,
        "SuspiciousReasons": [],
        "Tags": ["windows_mail", "windows_mail_store"],
        "User": extract_user_from_path(source),
    }
    audit = {
        "records_read": 1,
        "records_parsed": 1,
        "records_indexed": 1,
        "mailbox_inventory_count": 1,
        "unsupported_counts": {"windows_mail_hx": 1},
        "warnings": ["windows_mail_hx_format_not_parsed"],
        "parser_errors": [],
    }
    return [row], audit
