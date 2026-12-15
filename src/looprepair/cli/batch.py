from __future__ import annotations

import json
import uuid
from pathlib import Path

from pydantic import BaseModel, Field


class BatchRow(BaseModel):
    project: str
    vul_id: str
    bug_json: Path
    work_dir: Path | None = None
    run_id: str | None = None
    source_hash: str | None = None
    source_paths: list[Path] = Field(default_factory=list)


def load_batch_rows(path: Path) -> list[BatchRow]:
    rows: list[BatchRow] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            rows.append(BatchRow.model_validate(json.loads(text)))
        except Exception as exc:  # noqa: BLE001 — include line number
            raise ValueError(f"batch line {line_no}: {exc}") from exc
    if not rows:
        raise ValueError(f"batch file has no rows: {path}")
    return rows


def assign_row_isolation(row: BatchRow, batch_root: Path, index: int) -> BatchRow:
    run_id = row.run_id or f"run-{uuid.uuid4().hex[:12]}"
    work_dir = row.work_dir or (batch_root / f"work-{index:04d}-{run_id}")
    return row.model_copy(update={"run_id": run_id, "work_dir": work_dir})