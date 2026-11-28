from pathlib import Path

from app.schemas.evidence import _source_available


def test_source_available_reflects_the_original_on_disk(tmp_path: Path):
    present = tmp_path / "image.raw"
    present.write_bytes(b"x")
    assert _source_available(str(present)) is True
    assert _source_available(str(tmp_path / "gone.raw")) is False
    assert _source_available("") is None
    assert _source_available(None) is None
