"""Tar archives are extracted member by member with Python's tarfile (not 7-Zip): links, macOS's
extended headers, unsafe paths and archives cut short. Synthetic archives only."""

from __future__ import annotations

import gzip
import io
import random
import shutil
import tarfile
from pathlib import Path

import pytest

from app.ingest.archive import ArchiveExtractionError, archive_truncation, extract_archive


def _add_file(archive: tarfile.TarFile, name: str, data: bytes, *, mtime: int = 1_700_000_000, pax: dict | None = None) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = mtime
    if pax:
        info.pax_headers = pax
    archive.addfile(info, io.BytesIO(data))


def _add_link(archive: tarfile.TarFile, name: str, target: str, *, hard: bool = False) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
    info.linkname = target
    archive.addfile(info)


def _tar(path: Path, build, *, mode: str = "w:gz", format: int = tarfile.PAX_FORMAT) -> Path:
    with tarfile.open(path, mode, format=format) as archive:
        build(archive)
    return path


def _by_path(entries: list[dict]) -> dict[str, dict]:
    return {entry["path"]: entry for entry in entries}


def test_links_get_a_copy_of_the_file_they_point_to_and_unsafe_ones_are_listed(tmp_path: Path) -> None:
    def build(archive: tarfile.TarFile) -> None:
        _add_file(archive, "uac.log", b"log\n")
        _add_file(archive, "[root]/Library/Frameworks/Thing.framework/Resources/agent.plist", b"<plist/>\n")
        # A LaunchAgent that is a link into a framework, written with ".." (7-Zip refused these).
        _add_link(archive, "[root]/Library/LaunchAgents/com.example.agent.plist", "../Frameworks/Thing.framework/Resources/agent.plist")
        _add_link(archive, "[root]/Library/LaunchAgents/chained.plist", "com.example.agent.plist")
        _add_link(archive, "[root]/etc/hard-copy", "uac.log", hard=True)
        _add_link(archive, "[root]/etc/localtime", "/var/db/timezone/zoneinfo/UTC")
        _add_link(archive, "[root]/escape", "../../../../etc/passwd")
        _add_link(archive, "[root]/dangling", "missing.txt")

    source = _tar(tmp_path / "uac-host-macos.tar.gz", build)
    dest = tmp_path / "out"
    extracted, entries = extract_archive(source, dest)
    by_path = _by_path(entries)

    assert (dest / "[root]/Library/LaunchAgents/com.example.agent.plist").read_bytes() == b"<plist/>\n"
    assert (dest / "[root]/Library/LaunchAgents/chained.plist").read_bytes() == b"<plist/>\n"
    assert (dest / "[root]/etc/hard-copy").read_bytes() == b"log\n"
    assert "[root]/Library/LaunchAgents/com.example.agent.plist" in extracted
    assert by_path["[root]/etc/localtime"]["reason"] == "unsafe_link_not_followed"
    assert by_path["[root]/escape"]["reason"] == "unsafe_link_not_followed"
    assert by_path["[root]/dangling"]["reason"] == "link_target_not_in_archive"
    # No link is ever created on disk.
    assert not any(path.is_symlink() for path in dest.rglob("*"))


def test_macos_extended_headers_and_long_names_lose_nothing(tmp_path: Path) -> None:
    long_dir = "/".join(["very-long-directory-name-" + str(index) for index in range(8)])
    names = [f"[root]/Users/someone/{long_dir}/file{index}.txt" for index in range(30)]

    def build(archive: tarfile.TarFile) -> None:
        for index, name in enumerate(names):
            pax = {"LIBARCHIVE.xattr.com.apple.quarantine": "MDA4MTs2NTAwMDAwMDtTYWZhcmk7", "SCHILY.xattr.com.apple.provenance": "AQI="} if index % 2 else None
            _add_file(archive, name, f"data {index}\n".encode(), pax=pax)

    source = _tar(tmp_path / "collection.tar.gz", build)
    extracted, entries = extract_archive(source, tmp_path / "out")
    assert sorted(extracted) == sorted(names)
    assert archive_truncation(entries) is None
    assert (tmp_path / "out" / names[7]).read_text() == "data 7\n"


def test_unsafe_paths_and_special_files_are_listed_not_written(tmp_path: Path) -> None:
    def build(archive: tarfile.TarFile) -> None:
        _add_file(archive, "../evil.txt", b"x")
        _add_file(archive, "/etc/evil.txt", b"x")
        _add_file(archive, "./ok/file.txt", b"fine\n")
        _add_file(archive, "ok/empty.txt", b"")
        fifo = tarfile.TarInfo("ok/pipe")
        fifo.type = tarfile.FIFOTYPE
        archive.addfile(fifo)

    source = _tar(tmp_path / "c.tar", build, mode="w")
    dest = tmp_path / "sandbox" / "out"
    extracted, entries = extract_archive(source, dest)
    by_path = _by_path(entries)
    assert extracted == ["ok/file.txt"]
    assert by_path["../evil.txt"]["reason"] == "unsafe_path"
    assert by_path["/etc/evil.txt"]["reason"] == "unsafe_path"
    assert by_path["ok/pipe"]["reason"] == "special_file"
    assert by_path["ok/empty.txt"]["reason"] == "ignored_zero_size"
    assert not (tmp_path / "sandbox" / "evil.txt").exists()
    assert sorted(path.name for path in (tmp_path / "sandbox").rglob("*") if path.is_file()) == ["file.txt"]


def test_extracted_files_keep_the_time_the_archive_recorded(tmp_path: Path) -> None:
    source = _tar(tmp_path / "c.tar.gz", lambda archive: _add_file(archive, "a.txt", b"a", mtime=1_600_000_000))
    extract_archive(source, tmp_path / "out")
    assert int((tmp_path / "out" / "a.txt").stat().st_mtime) == 1_600_000_000


@pytest.mark.parametrize("mode,suffix", [("w:gz", ".tar.gz"), ("w", ".tar"), ("w:xz", ".tar.xz"), ("w:bz2", ".tar.bz2")])
def test_a_tar_cut_short_keeps_what_came_before_the_cut(tmp_path: Path, mode: str, suffix: str) -> None:
    # Not compressible, so the cut falls well inside the data whatever the compression.
    contents = {index: random.Random(index).randbytes(40_000) for index in range(40)}

    def build(archive: tarfile.TarFile) -> None:
        for index, data in contents.items():
            _add_file(archive, f"logs/file{index:02d}.log", data)

    complete = _tar(tmp_path / f"complete{suffix}", build, mode=mode)
    data = complete.read_bytes()
    cut = tmp_path / f"cut{suffix}"
    cut.write_bytes(data[: int(len(data) * 0.6)])

    extracted, entries = extract_archive(cut, tmp_path / "out")
    truncation = archive_truncation(entries)
    assert truncation is not None and truncation["recovered_files"] == len(extracted)
    assert 5 < len(extracted) < 40
    # Every file kept is whole; the one the cut fell in is not left half-written.
    for name in extracted:
        index = int(name[len("logs/file"):-len(".log")])
        assert (tmp_path / "out" / name).read_bytes() == contents[index]
    assert sorted(path.relative_to(tmp_path / "out").as_posix() for path in (tmp_path / "out").rglob("*") if path.is_file()) == sorted(extracted)


def test_a_tar_cut_before_its_first_file_is_an_error(tmp_path: Path) -> None:
    complete = _tar(tmp_path / "c.tar", lambda archive: _add_file(archive, "big.bin", b"x" * 200_000), mode="w")
    cut = tmp_path / "cut.tar"
    cut.write_bytes(complete.read_bytes()[:5000])
    with pytest.raises(ArchiveExtractionError) as error:
        extract_archive(cut, tmp_path / "out")
    assert error.value.code == "archive_truncated"


@pytest.mark.skipif(shutil.which("7z") is None, reason="7z not installed")
def test_a_tar_gz_that_is_only_gzip_is_left_to_seven_zip(tmp_path: Path) -> None:
    source = tmp_path / "notes.tar.gz"
    source.write_bytes(gzip.compress(b"plain text, not a tar\n"))
    extracted, _entries = extract_archive(source, tmp_path / "out")
    assert extracted  # 7-Zip writes the decompressed file
