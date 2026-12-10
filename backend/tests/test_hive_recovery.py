from __future__ import annotations

import struct
import sys
import types
from pathlib import Path

from app.ingest.raw_parsers import hive_recovery
from app.ingest.raw_parsers.models import RawParserResult


def _hive(path: Path, primary: int, secondary: int) -> Path:
    path.write_bytes(b"regf" + struct.pack("<II", primary, secondary) + b"\x00" * 500)
    return path


def _fake_regipy(monkeypatch, calls: list, *, fail: bool = False) -> None:
    def apply_transaction_logs(hive_path, primary_log_path, secondary_log_path=None, restored_hive_path=None, verbose=False):
        calls.append((Path(hive_path).name, Path(primary_log_path).name, Path(secondary_log_path).name if secondary_log_path else None))
        if fail:
            raise ValueError("bad log entry")
        Path(restored_hive_path).write_bytes(b"regf" + struct.pack("<II", 9, 9))
        return restored_hive_path, 7

    recovery = types.ModuleType("regipy.recovery")
    recovery.apply_transaction_logs = apply_transaction_logs
    monkeypatch.setitem(sys.modules, "regipy", types.ModuleType("regipy"))
    monkeypatch.setitem(sys.modules, "regipy.recovery", recovery)


def test_clean_hive_is_read_as_it_is(tmp_path: Path) -> None:
    hive = _hive(tmp_path / "SYSTEM", 5, 5)
    (tmp_path / "SYSTEM.LOG1").write_bytes(b"x")
    assert hive_recovery.recovered_hive(hive) == (hive, {"transaction_logs": "clean"})


def test_dirty_hive_without_logs_is_read_as_written(tmp_path: Path) -> None:
    hive = _hive(tmp_path / "SYSTEM", 6, 5)
    assert hive_recovery.recovered_hive(hive) == (hive, {"transaction_logs": "dirty_without_logs"})


def test_dirty_hive_gets_its_logs_applied_into_a_copy(tmp_path: Path, monkeypatch) -> None:
    hive = _hive(tmp_path / "SYSTEM", 268, 267)
    (tmp_path / "system.log1").write_bytes(b"log1")
    (tmp_path / "SYSTEM.LOG2").write_bytes(b"log2")
    (tmp_path / "SOFTWARE.LOG1").write_bytes(b"other hive")
    monkeypatch.setattr(hive_recovery, "get_settings", lambda: types.SimpleNamespace(backend_temp_dir=tmp_path / "tmp"))
    calls: list = []
    _fake_regipy(monkeypatch, calls)

    used, info = hive_recovery.recovered_hive(hive)

    assert calls == [("SYSTEM", "system.log1", "SYSTEM.LOG2")]
    assert used != hive and used.name == "SYSTEM" and used.is_relative_to(tmp_path / "tmp" / "hive-recovery")
    assert info == {"transaction_logs": "applied", "logs": ["system.log1", "SYSTEM.LOG2"], "dirty_pages_applied": 7}
    assert hive.read_bytes()[4:12] == struct.pack("<II", 268, 267), "the evidence's own hive is not changed"
    # A second read of the same hive reuses the recovered copy.
    assert hive_recovery.recovered_hive(hive)[0] == used and len(calls) == 1


def test_failed_replay_falls_back_to_the_hive_and_says_so(tmp_path: Path, monkeypatch) -> None:
    hive = _hive(tmp_path / "Amcache.hve", 33, 32)
    (tmp_path / "Amcache.hve.LOG1").write_bytes(b"log1")
    monkeypatch.setattr(hive_recovery, "get_settings", lambda: types.SimpleNamespace(backend_temp_dir=tmp_path / "tmp"))
    _fake_regipy(monkeypatch, [], fail=True)

    used, info = hive_recovery.recovered_hive(hive)
    assert used == hive and info["transaction_logs"] == "replay_failed"

    result = RawParserResult(parser_name="amcache_raw", artifact_type="amcache", source_path="Amcache.hve")
    hive_recovery.note_hive_recovery(result, info)
    assert result.metadata["hive_recovery"]["transaction_logs"] == "replay_failed"
    assert result.warnings == ["hive_transaction_log_replay_failed: bad log entry"]
