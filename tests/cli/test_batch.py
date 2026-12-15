import os
from pathlib import Path

import pytest

from looprepair.cli.batch import (
    BatchRow,
    assign_row_isolation,
    deterministic_run_id,
    load_batch_rows,
)


def test_assign_row_isolation_distinct(tmp_path: Path) -> None:
    a = BatchRow(project="p", vul_id="v1", bug_json=tmp_path / "a.json")
    b = BatchRow(project="p", vul_id="v2", bug_json=tmp_path / "b.json")
    a2 = assign_row_isolation(a, tmp_path / "batch", 0, fingerprint="fp")
    b2 = assign_row_isolation(b, tmp_path / "batch", 1, fingerprint="fp")
    assert a2.run_id != b2.run_id
    assert a2.work_dir != b2.work_dir
    assert a2.work_dir is not None and b2.work_dir is not None


def test_assign_row_isolation_same_vul_id_distinct(tmp_path: Path) -> None:
    batch_root = tmp_path / "batch"
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    a = BatchRow(project="libtiff", vul_id="CVE-SAME", bug_json=bug)
    b = BatchRow(project="libtiff", vul_id="CVE-SAME", bug_json=bug)
    a2 = assign_row_isolation(a, batch_root, 0, fingerprint="fp")
    b2 = assign_row_isolation(b, batch_root, 1, fingerprint="fp")
    assert a2.run_id != b2.run_id
    assert a2.work_dir != b2.work_dir


def test_assign_row_isolation_stable_across_invocations(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    row = BatchRow(project="libtiff", vul_id="CVE-1", bug_json=bug)
    first = assign_row_isolation(row, tmp_path / "batch", 0, fingerprint="fp-a")
    second = assign_row_isolation(row, tmp_path / "batch", 0, fingerprint="fp-a")
    assert first.run_id == second.run_id
    other_fp = assign_row_isolation(row, tmp_path / "batch", 0, fingerprint="fp-b")
    assert other_fp.run_id != first.run_id


def test_deterministic_run_id_is_single_segment() -> None:
    run_id = deterministic_run_id(project="p", vul_id="v", fingerprint="fp", salt="0")
    assert run_id.startswith("run-")
    assert "/" not in run_id
    assert "\\" not in run_id


def test_load_batch_rows_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "batch.jsonl"
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    path.write_text(
        f'{{"project":"libtiff","vul_id":"CVE-1","bug_json":"{bug.as_posix()}"}}\n',
        encoding="utf-8",
    )
    rows = load_batch_rows(path)
    assert len(rows) == 1
    assert rows[0].project == "libtiff"


def test_load_batch_rows_unreadable(tmp_path: Path) -> None:
    path = tmp_path / "batch.jsonl"
    path.write_text("{}\n", encoding="utf-8")
    os.chmod(path, 0)
    try:
        with pytest.raises(ValueError, match="cannot read batch file"):
            load_batch_rows(path)
    finally:
        os.chmod(path, 0o644)
