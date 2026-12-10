from __future__ import annotations

import subprocess
from pathlib import Path

from app.ingest.detector import classify_artifact
from app.ingest.normalizer import normalize_file
from app.ingest.raw_parsers import usn_backend
from app.services.indexing_profiles import automatic_follow_up_steps, build_indexing_plan


# The header and row shape MFTECmd 1.3 writes for `-f $J -m $MFT`.
MFTECMD_J_HEADER = "Name,Extension,EntryNumber,SequenceNumber,ParentEntryNumber,ParentSequenceNumber,ParentPath,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,FileAttributes,OffsetToData,SourceFile"
MFTECMD_J_ROWS = [
    "case,,39,1,5,5,.,0,2026-07-16 08:36:27.5000403,FileCreate,Directory,0,UsnJrnl_J",
    "payroll.csv,.csv,41,1,39,1,.\\case,216,2026-07-16 08:36:27.5020000,FileCreate|Close,Archive,216,UsnJrnl_J",
    "payroll.csv,.csv,41,1,39,1,.\\case,288,2026-07-16 08:37:00.1000000,DataOverwrite|DataExtend,Archive,288,UsnJrnl_J",
    "old.txt,.txt,42,1,39,1,.\\case,360,2026-07-16 08:38:00.0000000,RenameOldName,Archive,360,UsnJrnl_J",
    "secret_plans.txt,.txt,40,1,39,1,.\\case,432,2026-07-16 08:39:00.0000000,FileDelete|Close,Archive,432,UsnJrnl_J",
]


def _write_j_csv(path: Path) -> Path:
    path.write_text("\n".join([MFTECMD_J_HEADER, *MFTECMD_J_ROWS]) + "\n", encoding="utf-8")
    return path


def test_mftecmd_j_output_is_classified_as_usn_not_mft(tmp_path: Path) -> None:
    csv_path = _write_j_csv(tmp_path / "20260716_MFTECmd_$J_Output.csv")
    result = classify_artifact(csv_path, MFTECMD_J_HEADER.split(","))
    assert result["artifact_type"] == "usn"


def test_mftecmd_j_output_is_normalized_with_reasons_references_and_paths(tmp_path: Path) -> None:
    csv_path = _write_j_csv(tmp_path / "journal.csv")
    docs = normalize_file("case-1", "ev-1", "art-1", csv_path, {"artifact_type": "usn", "name": "USN", "source_path": "UsnJrnl_J", "parser": "zimmerman"})

    assert [doc["event"]["type"] for doc in docs] == ["file_created", "file_created", "file_modified", "file_rename_old_name", "file_deleted"]
    assert all(doc["artifact"]["type"] == "usn" for doc in docs)
    created = docs[1]
    assert created["@timestamp"].startswith("2026-07-16T08:36:27")
    assert created["file"]["path"] == ".\\case\\payroll.csv"
    assert created["usn"]["usn"] == "216"
    assert created["usn"]["file_reference"] == "41-1"
    assert created["usn"]["parent_file_reference"] == "39-1"
    assert created["usn"]["reason"] == "FileCreate,Close"
    assert docs[4]["file"]["deleted"] == "true"


def test_usn_journal_names_collectors_use() -> None:
    for name in ["C/$Extend/$UsnJrnl:$J", "C/$Extend/$UsnJrnl%3A$J", "UsnJrnl_J", "$J", "$UsnJrnl_$J", "disk/$Extend/$UsnJrnl"]:
        assert usn_backend.is_usn_journal_path(name), name
    for name in ["UsnJrnl_J.csv", "$MFT", "journal.csv", "$J.txt", "C/Users/a/$J/file"]:
        assert not usn_backend.is_usn_journal_path(name), name


def test_raw_usn_journal_is_an_automatic_follow_up_step() -> None:
    metadata = {"velociraptor_discovery": {"candidates": [{"id": "1", "original_path": "C/$Extend/$UsnJrnl:$J", "supported": False}]}, "ingest_mode": "full_forensic"}
    assert "usn_journal" in [step["id"] for step in automatic_follow_up_steps(metadata)]

    # A plain ZIP records its files in the tree.
    plain = {"tree": ["MFT", "UsnJrnl_J"], "ingest_mode": "full_forensic"}
    step = next(step for step in build_indexing_plan(profile="recommended", metadata=plain, indexed_docs=1)["steps"] if step["id"] == "usn_journal")
    assert step["status"] == "ready" and step["endpoint"] == "usn-index"

    assert "usn_journal" not in [step["id"] for step in automatic_follow_up_steps({**metadata, "usn_journal_records_indexed": 120})]
    assert "usn_journal" not in [step["id"] for step in build_indexing_plan(profile="recommended", metadata={"tree": ["C/$MFT"]}, indexed_docs=1)["steps"]]


def test_usn_batches_run_mftecmd_with_the_mft_beside_the_journal(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "evidence"
    extracted = root / "extracted"
    (extracted / "C" / "$Extend").mkdir(parents=True)
    (extracted / "C" / "$Extend" / "$UsnJrnl:$J").write_bytes(b"\x00" * 64)
    (extracted / "C" / "$MFT").write_bytes(b"FILE0" + b"\x00" * 1019)
    monkeypatch.setattr(usn_backend, "build_evidence_root", lambda case_id, evidence_id: root)
    monkeypatch.setattr(usn_backend, "evidence_staging_dir", lambda case_id, evidence_id: root / "staging")
    monkeypatch.setattr(usn_backend, "_archives", lambda case_id, evidence_id: [])
    monkeypatch.setattr(usn_backend, "detect_mftecmd_backend", lambda: {"available": True, "version": "1.3.0"})
    calls: list[tuple[Path, Path | None]] = []

    def fake_run(journal: Path, mft: Path | None, output_dir: Path, output_name: str):
        calls.append((journal, mft))
        _write_j_csv(output_dir / output_name)
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(usn_backend, "_run_mftecmd_usn", fake_run)

    batches = list(usn_backend.iter_usn_batches(case_id="c", evidence_id="e", artifact_id="a", artifact_meta={}, batch_size=2))
    docs = [doc for batch, _ in batches for doc in batch]
    progress = batches[-1][1]

    assert calls == [(extracted / "C" / "$Extend" / "$UsnJrnl:$J", extracted / "C" / "$MFT")]
    assert len(docs) == 5
    assert {doc["artifact"]["parser"] for doc in docs} == {usn_backend.USN_BACKEND_CSV}
    assert {doc["artifact"]["type"] for doc in docs} == {"usn"}
    assert progress["sources_parsed"] == 1 and progress["sources_with_mft"] == 1
    assert progress["records_by_source"] == {"C/$Extend/$UsnJrnl:$J": 5}
