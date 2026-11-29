"""Native parser for Windows Error Reporting Report.wer files (see app.ingest.windows.wer)."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path

from app.ingest.raw_parsers.audit import build_raw_parser_audit
from app.ingest.raw_parsers.base import BaseRawParser
from app.ingest.raw_parsers.models import RawParserResult
from app.ingest.velociraptor.path_utils import normalize_velociraptor_path
from app.ingest.windows.wer import MAX_REPORT_BYTES, decode_report_bytes, is_wer_report_path, parse_wer_report, report_row


class WerReportRawParser(BaseRawParser):
    parser_name = "wer_report"
    artifact_type = "wer"

    def can_parse(self, candidate_or_path: object) -> bool:
        path = getattr(candidate_or_path, "original_path", candidate_or_path)
        return is_wer_report_path(str(path or ""))

    def parse(self, path: Path, *, case_id: str, evidence_id: str, artifact_id: str, artifact_meta: dict, progress_cb=None) -> RawParserResult:
        from app.ingest.normalizer import normalize_row

        start = time.perf_counter()
        original_source_path = str(artifact_meta.get("source_path") or path)
        source_path = str(
            artifact_meta.get("velociraptor_normalized_windows_path")
            or normalize_velociraptor_path(original_source_path)
            or original_source_path
        )
        warnings: list[str] = []
        errors: list[str] = []
        events: list[dict] = []
        records_read = 0
        try:
            if path.stat().st_size > MAX_REPORT_BYTES:
                warnings.append("wer_report_too_large")
                raise ValueError(f"Report larger than {MAX_REPORT_BYTES} bytes; not a WER report")
            parsed = parse_wer_report(decode_report_bytes(path.read_bytes()))
            if parsed is None:
                warnings.append("not_a_wer_report")
            else:
                records_read = 1
                document = normalize_row(
                    case_id,
                    evidence_id,
                    artifact_id,
                    report_row(parsed, source_path=source_path),
                    {
                        **artifact_meta,
                        "artifact_type": "wer",
                        "parser": "wer_report",
                        "source_tool": "native_wer",
                        "source_format": "wer",
                        "source_path": source_path,
                        "velociraptor_original_path": original_source_path,
                        "parser_processed_at": datetime.now(tz=UTC).isoformat(),
                    },
                )
                if document:
                    events.append(document)
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
        if events:
            status = "parsed_native"
        elif "not_a_wer_report" in warnings:
            status = "parsed_empty"
        else:
            status = "failed"
        result = RawParserResult(
            parser_name=self.parser_name,
            artifact_type="wer",
            source_path=source_path,
            records_read=records_read,
            events=events,
            warnings=warnings,
            errors=errors,
            parser_status=status,
            metadata={"parse_duration_ms": int((time.perf_counter() - start) * 1000)},
        )
        result.metadata["audit"] = build_raw_parser_audit(result)
        return result
