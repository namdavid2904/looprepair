from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pydantic import BaseModel, Field


class BatchRow(BaseModel):
    project: str
    vul_id: str
    bug_json: Path
    repair_input: Path | None = None
    work_dir: Path | None = None
    run_id: str | None = None
    source_hash: str | None = None
    source_paths: list[Path] = Field(default_factory=list)


def load_batch_rows(path: Path) -> list[BatchRow]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read batch file {path}: {exc}") from exc
    rows: list[BatchRow] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            rows.append(BatchRow.model_validate(json.loads(stripped)))
        except Exception as exc:  # noqa: BLE001 — include line number
            raise ValueError(f"batch line {line_no}: {exc}") from exc
    if not rows:
        raise ValueError(f"batch file has no rows: {path}")
    return rows


def deterministic_run_id(
    *,
    project: str,
    vul_id: str,
    fingerprint: str,
    salt: str = "",
) -> str:
    """Stable run_id so `--resume` can find the same artifact root across invocations."""
    material = f"{project}\0{vul_id}\0{fingerprint}\0{salt}".encode()
    return f"run-{hashlib.sha256(material).hexdigest()[:12]}"


def assign_row_isolation(
    row: BatchRow,
    batch_root: Path,
    index: int,
    *,
    fingerprint: str,
) -> BatchRow:
    run_id = row.run_id or deterministic_run_id(
        project=row.project,
        vul_id=row.vul_id,
        fingerprint=fingerprint,
        salt=f"{index}\0{row.bug_json.resolve()}",
    )
    work_dir = row.work_dir or (batch_root / f"work-{index:04d}-{run_id}")
    return row.model_copy(update={"run_id": run_id, "work_dir": work_dir})
