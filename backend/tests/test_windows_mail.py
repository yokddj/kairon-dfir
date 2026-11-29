"""Windows Mail stores: Unistore store.vol (read) and Hx HxStore.hxd (listed). Synthetic data only."""

from pathlib import Path

import dissect.esedb.esedb as esedb_module

from app.ingest.detector import classify_artifact
from app.ingest.email.helpers import is_windows_mail_inventory_path
from app.ingest.email.parser import parse_email_artifact_file
from app.ingest.normalizer import normalize_row

# 2024-03-05T10:20:30Z as a FILETIME.
_FT = 133541076300000000
_STORE_SOURCE = r"C:\Users\analyst01\AppData\Local\Comms\UnistoreDB\store.vol"
_HX_SOURCE = r"C:\Users\analyst01\AppData\Local\Packages\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState\HxStore.hxd"


class _Record:
    def __init__(self, values: dict):
        self._values = values

    def get(self, column):
        return self._values.get(column)


class _Table:
    def __init__(self, rows: list[dict]):
        self._rows = rows

    def records(self):
        return (_Record(row) for row in self._rows)


def _fake_db(tables: dict[str, list[dict]]):
    class FakeEseDB:
        def __init__(self, handle):
            pass

        def table(self, name):
            if name not in tables:
                raise KeyError(name)
            return _Table(tables[name])

    return FakeEseDB


_FOLDERS = [
    {"00010003": 0, "00020003": 5, "0e090013": 4294967295, "3001001f": "\\"},
    {"00010003": 1, "00020003": 5, "0e090013": 0, "3001001f": "IPM.Root"},
    {"00010003": 2, "00020003": 5, "0e090013": 1, "3001001f": "Inbox"},
    {"00010003": 4, "00020003": 5, "0e090013": 1, "3001001f": "Sent items"},
]


def _store_file(tmp_path: Path) -> Path:
    path = tmp_path / "store.vol"
    path.write_bytes(b"\x00" * 64)
    return path


def _parse(path: Path, source: str) -> tuple[list[dict], dict]:
    return parse_email_artifact_file(path, {"parser": "email_windows_mail_inventory", "source_path": source})


def test_unistore_messages_recipients_and_attachments(tmp_path, monkeypatch):
    tables = {
        "Folders": _FOLDERS,
        "Message": [
            {
                "00010003": 100, "00020003": 5, "0e090013": 2, "0037001f": "Quarterly report", "003d001f": "RE: ",
                "0c1a001f": "Sender Example", "0c1f001f": "sender@example.com", "0e060040": _FT, "00390040": _FT - 600_000_000,
                "0e070013": 0x1 | 0x10, "0e080013": 2048,
            },
            {"00010003": 101, "00020003": 5, "0e090013": 4, "0037001f": "Draft reply", "0065001f": "analyst01@example.org", "30070040": _FT, "0e070013": 0x8},
        ],
        "Recipient": [
            {"00010003": 1, "20030013": 100, "0c150013": 1, "3001001f": "Analyst", "3003001f": "analyst01@example.org"},
            {"00010003": 2, "20030013": 100, "0c150013": 2, "3003001f": "copy@example.net"},
            {"00010003": 3, "20030013": 101, "0c150013": 1, "3003001f": "someone@example.com"},
        ],
        "Attachment": [
            {"00010003": 1, "20030013": 100, "3704001f": "report.xlsm", "3703001f": ".xlsm", "370e001f": "application/vnd.ms-excel.sheet.macroEnabled.12", "0e200013": 4096},
        ],
        "Contact": [{"00010003": 1}],
        "Appointment": [],
    }
    monkeypatch.setattr(esedb_module, "EseDB", _fake_db(tables))
    rows, audit = _parse(_store_file(tmp_path), _STORE_SOURCE)

    messages = [row for row in rows if row["EventType"] == "email_message"]
    summary = [row for row in rows if row["EventType"] == "email_mailbox_observed"]
    assert len(messages) == 2 and len(summary) == 1
    first = next(row for row in messages if row["MessageIndex"] == 100)
    assert first["Subject"] == "RE: Quarterly report"
    assert first["FromAddress"] == "sender@example.com"
    assert first["ToAddresses"] == ["analyst01@example.org"]
    assert first["CcAddresses"] == ["copy@example.net"]
    assert first["MailboxName"] == "Inbox"
    assert first["Date"] == "2024-03-05T10:20:30Z"
    assert first["IsRead"] is True
    assert first["Attachments"][0]["file_name"] == "report.xlsm"
    assert first["User"] == "analyst01"
    draft = next(row for row in messages if row["MessageIndex"] == 101)
    assert draft["MailboxName"] == "Sent items"
    assert draft["FromAddress"] == "analyst01@example.org"
    assert "email_unsent" in draft["Tags"]
    assert summary[0]["MailboxName"] == "Windows Mail store: 2 messages, 1 contacts, 0 calendar items, 1 accounts"
    assert audit["message_count"] == 2

    meta = {"artifact_type": "email", "parser": "email_windows_mail_inventory", "source_path": _STORE_SOURCE, "name": "store.vol"}
    doc = normalize_row("c", "e", "a", first, dict(meta))
    assert doc["artifact"]["type"] == "email"
    assert doc["artifact"]["parser"] == "email_windows_mail_unistore"
    assert doc["email"]["subject"] == "RE: Quarterly report"
    assert doc["email"]["mailbox_name"] == "Inbox"
    assert doc["@timestamp"].startswith("2024-03-05T10:20:30")
    summary_doc = normalize_row("c", "e", "a", summary[0], dict(meta))
    assert summary_doc["event"]["message"].startswith("Windows Mail store: 2 messages")


def test_empty_store_says_it_has_no_messages(tmp_path, monkeypatch):
    monkeypatch.setattr(esedb_module, "EseDB", _fake_db({"Folders": _FOLDERS, "Message": [], "Recipient": [], "Attachment": [], "Contact": [], "Appointment": []}))
    rows, _ = _parse(_store_file(tmp_path), _STORE_SOURCE)
    assert [row["EventType"] for row in rows] == ["email_mailbox_observed"]
    assert rows[0]["MailboxName"] == "Windows Mail store: 0 messages, 0 contacts, 0 calendar items, 1 accounts"


def test_recipients_are_not_guessed_when_the_link_column_does_not_match(tmp_path, monkeypatch):
    tables = {
        "Folders": _FOLDERS,
        "Message": [{"00010003": 100, "0e090013": 2, "0037001f": "Hello"}],
        "Recipient": [{"00010003": 1, "20030013": 7, "0c150013": 1, "3003001f": "x@example.com"}],
        "Attachment": [],
    }
    monkeypatch.setattr(esedb_module, "EseDB", _fake_db(tables))
    rows, _ = _parse(_store_file(tmp_path), _STORE_SOURCE)
    message = next(row for row in rows if row["EventType"] == "email_message")
    assert message["ToAddresses"] == []


def test_unreadable_store_stays_listed(tmp_path, monkeypatch):
    class Broken:
        def __init__(self, handle):
            raise ValueError("not an ESE database")

    monkeypatch.setattr(esedb_module, "EseDB", Broken)
    rows, audit = _parse(_store_file(tmp_path), _STORE_SOURCE)
    assert rows[0]["ParserStatus"] == "inventory_only"
    assert "store.vol could not be read" in audit["parser_errors"][0]


def test_hx_store_is_detected_and_listed(tmp_path):
    assert is_windows_mail_inventory_path(_HX_SOURCE)
    classified = classify_artifact(Path("C/Users/analyst01/AppData/Local/Packages/microsoft.windowscommunicationsapps_8wekyb3d8bbwe/LocalState/HxStore.hxd"))
    assert classified["artifact_type"] == "email"
    assert classified["parser"] == "email_windows_mail_inventory"

    path = tmp_path / "HxStore.hxd"
    path.write_bytes(b"Nostromoh" + b"\x00" * 100)
    rows, audit = _parse(path, _HX_SOURCE)
    assert rows[0]["SourceKind"] == "windows_mail_hx"
    assert rows[0]["UnsupportedReason"] == "windows_mail_hx_format_not_parsed"
    doc = normalize_row("c", "e", "a", rows[0], {"artifact_type": "email", "parser": "email_windows_mail_inventory", "source_path": _HX_SOURCE, "name": "HxStore.hxd"})
    assert doc["event"]["message"] == "Windows Mail store (Hx format, not parsed)"
    assert doc["artifact"]["parser"] == "email_windows_mail_hx"


def test_velociraptor_upload_path_gives_the_user(tmp_path):
    path = tmp_path / "HxStore.hxd"
    path.write_bytes(b"Nostromoh" + b"\x00" * 100)
    rows, _ = parse_email_artifact_file(
        path,
        {
            "parser": "email_windows_mail_inventory",
            "source_path": "uploads/auto/C%3A/Users/analyst01/AppData/Local/Packages/microsoft.windowscommunicationsapps_8wekyb3d8bbwe/LocalState/HxStore.hxd",
            "velociraptor_normalized_windows_path": _HX_SOURCE,
        },
    )
    assert rows[0]["User"] == "analyst01"
    assert rows[0]["SourceKind"] == "windows_mail_hx"
