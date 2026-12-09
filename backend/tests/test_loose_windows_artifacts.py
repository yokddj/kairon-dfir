"""Windows artifacts a ZIP holds on their own, outside a Windows folder tree.

A folder of .pf files, a few .lnk and Jump Lists, or hives exported next to their logs used to be
dropped by the generic archive listing, which only read CSV/JSON/EVTX-like files. Files here are
synthetic: only the first bytes (the format's signature) matter to the listing.
"""
from __future__ import annotations

from pathlib import Path

from app.ingest.csv_json import list_generic_artifacts
from app.ingest.detector import _windows_config_registry_hive_kind, classify_artifact, is_loose_user_hive

REGF = b"regf" + b"\x00" * 60


def _write(root: Path, relative: str, data: bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _listing(root: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for artifact in list_generic_artifacts(root):
        out.setdefault(artifact["source_path"], []).append(artifact["parser"])
    return out


def test_loose_binary_artifacts_are_listed(tmp_path: Path) -> None:
    _write(tmp_path, "prefetch/CMD.EXE-0BD30981.pf", b"MAM\x04" + b"\x00" * 60)
    _write(tmp_path, "prefetch/POWERSHELL.EXE-CA1AE517.pf", b"MAM\x04" + b"\x00" * 60)
    _write(tmp_path, "artifacts/Windows PowerShell.lnk", b"L\x00\x00\x00" + b"\x00" * 60)
    _write(tmp_path, "artifacts/f01b4d95cf55d32a.automaticDestinations-ms", b"\xd0\xcf\x11\xe0" + b"\x00" * 60)
    _write(tmp_path, "Amcache.hve", REGF)
    _write(tmp_path, "notes.bin", b"\x00" * 64)
    listing = _listing(tmp_path)
    assert listing["prefetch/CMD.EXE-0BD30981.pf"] == ["prefetch_raw"]
    # The name hint "powershell" must not turn a Prefetch file or a shortcut into a PowerShell log.
    assert listing["prefetch/POWERSHELL.EXE-CA1AE517.pf"] == ["prefetch_raw"]
    assert listing["artifacts/Windows PowerShell.lnk"] == ["lnk_raw"]
    assert listing["artifacts/f01b4d95cf55d32a.automaticDestinations-ms"] == ["raw_automatic_destinations"]
    assert listing["Amcache.hve"] == ["amcache_raw"]
    assert "notes.bin" not in listing


def test_loose_machine_hives_are_read_like_a_collection(tmp_path: Path) -> None:
    _write(tmp_path, "SYSTEM", REGF)
    _write(tmp_path, "SYSTEM.LOG1", REGF)
    _write(tmp_path, "SAM", REGF)
    listing = _listing(tmp_path)
    assert sorted(listing["SYSTEM"]) == ["shimcache_raw", "windows_service_registry", "windows_system_hive_facts"]
    assert listing["SAM"] == ["windows_sam_identity"]
    assert "SYSTEM.LOG1" not in listing


def test_a_file_named_system_without_the_signature_is_not_a_hive(tmp_path: Path) -> None:
    text = _write(tmp_path, "system", b"just some notes\n")
    assert _windows_config_registry_hive_kind(text) is None
    assert "system" not in _listing(tmp_path)


def test_prefixed_user_hives(tmp_path: Path) -> None:
    hive = _write(tmp_path, "Administrator_NTUSER.DAT", REGF)
    log = _write(tmp_path, "Administrator_ntuser.dat.LOG1", REGF)
    other = _write(tmp_path, "backup_ntuser.dat", b"not a hive")
    assert is_loose_user_hive(hive)
    assert not is_loose_user_hive(log)
    assert not is_loose_user_hive(other)
    assert classify_artifact(hive)["parser"] == "user_activity_registry_raw"


def test_hives_under_a_windows_tree_still_match_by_path(tmp_path: Path) -> None:
    hive = _write(tmp_path, "C/Windows/System32/config/SOFTWARE", b"no signature needed here")
    assert _windows_config_registry_hive_kind(hive) == "software"


def test_hive_parsers_accept_a_loose_hive_the_ingest_named(tmp_path: Path) -> None:
    import pytest

    from app.ingest.raw_parsers.errors import RawParserUnsupportedError
    from app.ingest.raw_parsers.router import route_raw_parser

    system = _write(tmp_path, "SYSTEM", REGF)
    sam = _write(tmp_path, "SAM", REGF)
    for hint in ("shimcache_raw", "windows_service_registry", "windows_system_hive_facts"):
        assert route_raw_parser(system, parser_name_hint=hint).parser_name == hint
    assert route_raw_parser(sam, parser_name_hint="windows_sam_identity").parser_name == "windows_sam_identity"
    # The hive kind must match the parser, and a file that is not a hive is still refused.
    with pytest.raises(RawParserUnsupportedError):
        route_raw_parser(sam, parser_name_hint="shimcache_raw")
    notes = _write(tmp_path / "other", "SYSTEM", b"plain text")
    with pytest.raises(RawParserUnsupportedError):
        route_raw_parser(notes, parser_name_hint="shimcache_raw")
