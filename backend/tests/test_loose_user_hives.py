from __future__ import annotations

from pathlib import Path

from app.ingest.raw_parsers import recmd_backend
from app.ingest.user_hives import is_user_hive_path, profile_user_for_hive, profile_user_from_hive_path
from app.services.indexing_profiles import automatic_follow_up_steps


def test_user_hives_in_profiles_and_exported_on_their_own() -> None:
    for path in [
        "C/Users/alice/NTUSER.DAT",
        "Users/alice/NTUSER.DAT",
        "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat",
        "NTUSER.DAT",
        "UsrClass.dat",
        "artifacts/UsrClass.dat",
        "Administrator_NTUSER.DAT",
        "hives/bob-usrclass.dat",
    ]:
        assert is_user_hive_path(path), path
    for path in [
        "C/Windows/ServiceProfiles/LocalService/NTUSER.DAT",
        "C/Windows/System32/config/systemprofile/NTUSER.DAT",
        "C/Windows/System32/config/SYSTEM",
        "C/Users/alice/Documents/NTUSER.DAT.bak",
        "Administrator_ntuser.dat.LOG1",
        "notes_ntuser.txt",
    ]:
        assert not is_user_hive_path(path), path


def test_profile_user_from_path_or_exported_name() -> None:
    assert profile_user_from_hive_path("C/Users/alice/NTUSER.DAT") == "alice"
    assert profile_user_from_hive_path("Administrator_NTUSER.DAT") == "Administrator"
    assert profile_user_from_hive_path("export/bob-UsrClass.dat") == "bob"
    assert profile_user_from_hive_path("NTUSER.DAT") is None
    # A file that is not a hive names nobody.
    assert profile_user_for_hive("NTUSER.DAT", Path(__file__)) is None


def test_loose_hives_of_a_plain_zip_start_the_user_activity_steps() -> None:
    plain_zip = {"tree": ["Administrator_NTUSER.DAT", "Administrator_ntuser.dat.LOG1", "NTUSER.DAT", "UsrClass.dat"], "ingest_mode": "full_forensic"}
    assert sorted(step["id"] for step in automatic_follow_up_steps(plain_zip)) == ["shellbags", "user_activity"]


def test_loose_hive_on_disk_needs_the_registry_signature(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "evidence"
    extracted = root / "extracted"
    extracted.mkdir(parents=True)
    (extracted / "Administrator_NTUSER.DAT").write_bytes(b"regf" + b"\x00" * 60)
    (extracted / "UsrClass.dat").write_bytes(b"regf" + b"\x00" * 60)
    (extracted / "notes_ntuser.dat").write_bytes(b"not a hive")
    monkeypatch.setattr(recmd_backend, "build_evidence_root", lambda case_id, evidence_id: root)
    monkeypatch.setattr(recmd_backend, "evidence_staging_dir", lambda case_id, evidence_id: root / "staging")

    hives = recmd_backend.find_user_activity_hives("c", "e", {})

    assert {(Path(item["source_path"]).name, item["profile_user"]) for item in hives} == {("Administrator_NTUSER.DAT", "Administrator"), ("UsrClass.dat", None)}


def test_a_hive_unpacked_and_still_in_its_archive_is_read_once(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "evidence"
    (root / "extracted").mkdir(parents=True)
    (root / "extracted" / "NTUSER.DAT").write_bytes(b"regf" + b"\x00" * 60)
    (root / "original").mkdir()
    (root / "original" / "upload.zip").write_bytes(b"PK")
    monkeypatch.setattr(recmd_backend, "build_evidence_root", lambda case_id, evidence_id: root)
    monkeypatch.setattr(recmd_backend, "evidence_staging_dir", lambda case_id, evidence_id: root / "staging")
    monkeypatch.setattr(recmd_backend, "_archive_paths", lambda archive: ["NTUSER.DAT", "UsrClass.dat"])

    hives = recmd_backend.find_user_activity_hives("c", "e", {})

    assert [(item["source_path"], item["from_archive"]) for item in hives] == [("UsrClass.dat", True), ("extracted/NTUSER.DAT", False)]
