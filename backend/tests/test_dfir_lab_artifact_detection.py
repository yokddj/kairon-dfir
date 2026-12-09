"""Artifacts of the dfir-lab samples that were classified as something else.

Each case comes from a real sample: a binary $MFT exported as "MFT" read as a CSV, a prefetch export
whose "Executable" column sent it to jump lists, and LogFileParser's "|"-separated transactions
taken for WMI because their header was read as one column.
"""

from __future__ import annotations

from pathlib import Path

from app.ingest.csv_json import _read_structured_headers
from app.ingest.detector import classify_artifact, is_raw_mft_file
from app.ingest.eztools.base import header_line_delimiter


def test_a_raw_mft_without_its_dollar_sign_is_recognised_by_its_signature(tmp_path: Path) -> None:
    mft = tmp_path / "MFT"
    mft.write_bytes(b"FILE0\x03\x00" + b"\x00" * 1017)
    assert is_raw_mft_file(mft)
    assert classify_artifact(mft, [])["parser"] == "mft_raw"

    not_mft = tmp_path / "MFT_notes"
    not_mft.write_bytes(b"just some text")
    assert not is_raw_mft_file(not_mft)
    assert classify_artifact(not_mft, [])["parser"] != "mft_raw"


def test_a_raw_logfile_copy_is_recognised_by_its_signature(tmp_path: Path) -> None:
    logfile = tmp_path / "LogFile.bin"
    logfile.write_bytes(b"RSTR" + b"\x00" * 1020)
    assert classify_artifact(logfile, [])["parser"] == "ntfs_generic_raw"


def test_a_prefetch_export_with_an_executable_column_is_prefetch(tmp_path: Path) -> None:
    path = tmp_path / "pf.csv"
    path.write_text(
        "SourceFile,Executable,RunCount,LastRun,AllRunTimes,FilesLoaded\n"
        "AM_DELTA.EXE-78CA83B0.pf,AM_DELTA.EXE,1,2020-09-18 22:44:32.551352,2020-09-18 22:44:32.551352; 1601-01-01 00:00:00,13\n",
        encoding="utf-8",
    )
    result = classify_artifact(path, _read_structured_headers(path))
    assert result["artifact_type"] == "prefetch"


def test_pipe_separated_headers_are_split(tmp_path: Path) -> None:
    path = tmp_path / "LogFile_transactions.csv"
    path.write_text("lf_Offset|lf_MFTReference|lf_LSN|lf_FileName|lf_FN_Namespace\n0x1|42|100|evil.exe|1\n", encoding="utf-8")
    headers = _read_structured_headers(path)
    assert headers == ["lf_Offset", "lf_MFTReference", "lf_LSN", "lf_FileName", "lf_FN_Namespace"]
    result = classify_artifact(path, headers)
    assert result["artifact_type"] == "ntfs"
    assert result["parser"] == "ntfs_logfile"


def test_the_delimiter_is_the_one_the_header_uses_most() -> None:
    assert header_line_delimiter("a,b,c\n") == ","
    assert header_line_delimiter("a|b|c\n") == "|"
    assert header_line_delimiter("a;b;c\n") == ";"
    assert header_line_delimiter("a\tb\tc\n") == "\t"
    # A comma file whose header also holds a stray pipe stays a comma file.
    assert header_line_delimiter("name,path|alias,size\n") == ","


def test_generic_rows_of_a_pipe_file_are_split_into_columns(tmp_path: Path) -> None:
    from app.ingest.normalizer import read_records

    path = tmp_path / "LogFile_FileNames.csv"
    path.write_text("Offset|lf_LSN|MftRef|MftRefSeqNo|FileName\n0x10|99|42|3|coreupdater.exe\n", encoding="utf-8")
    assert read_records(path) == [{"Offset": "0x10", "lf_LSN": "99", "MftRef": "42", "MftRefSeqNo": "3", "FileName": "coreupdater.exe"}]


def test_logfileparser_rows_become_file_events(tmp_path: Path) -> None:
    """dfir-lab's anti-forensics $LogFile: a file created, renamed, its $SI times zeroed, an ADS
    added, another file deleted. Each LogFileParser operation is read as what it is."""
    from app.ingest.normalizer import normalize_file

    header = "lf_Offset|lf_LSN|lf_RedoOperation|lf_UndoOperation|lf_FileName|lf_CurrentAttribute|lf_SI_CTime|lf_SI_MTime|lf_FN_CTime"
    rows = [
        "0x1|1075049|InitializeFileRecordSegment|Noop|report.txt|$STANDARD_INFORMATION(1)+$FILE_NAME(1)+$DATA(1)|2026-07-16 09:30:45.7805579|2026-07-16 09:30:45.7805579|2026-07-16 09:30:45.7805579",
        "0x2|1075724|DeleteindexEntryRoot|AddindexEntryRoot|report.txt|$INDEX_ROOT|2026-07-16 09:30:45.7805579||",
        "0x3|1075773|CreateAttribute|DeleteAttribute|report_final.txt|$FILE_NAME||2026-07-16 09:30:45.7805579|",
        "0x4|1075900|UpdateResidentValue|UpdateResidentValue|report_final.txt|$STANDARD_INFORMATION|1601-01-01 00:00:00.0000000|1601-01-01 00:00:00.0000000|",
        "0x5|1075961|CreateAttribute|DeleteAttribute|notes.txt|$DATA:hidden|||",
        "0x6|1076158|DeallocateFileRecordSegment|InitializeFileRecordSegment|temp.log||||",
    ]
    path = tmp_path / "LogFile_transactions.csv"
    path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")
    meta = {**classify_artifact(path, _read_structured_headers(path)), "name": path.name, "source_path": path.name}
    docs = normalize_file("case-1", "ev-1", "art-1", path, meta)

    by_lsn = {doc["file"]["name"] + ":" + doc["event"]["action"]: doc for doc in docs}
    assert "report.txt:created" in by_lsn
    # A name leaving a folder index is part of a rename, not a deletion.
    assert not any(doc["event"]["type"] == "file_deleted_observed" and doc["file"]["name"] == "report.txt" for doc in docs)
    assert "report_final.txt:renamed" in by_lsn
    # A partial $SI write shows the times it did not write as 1601; that is not timestomping.
    partial = by_lsn["report_final.txt:timestamps_changed"]
    assert "timestomp_suspected" not in partial["tags"]
    assert not (partial.get("filesystem") or {}).get("timestomp_suspected")
    assert "ads" in by_lsn["notes.txt:ads_created"]["tags"]
    assert by_lsn["temp.log:deleted"]["event"]["type"] == "file_deleted_observed"
