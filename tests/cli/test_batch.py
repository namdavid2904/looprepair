from pathlib import Path

from looprepair.cli.batch import BatchRow, assign_row_isolation, load_batch_rows


def test_assign_row_isolation_distinct(tmp_path: Path) -> None:
    a = BatchRow(project="p", vul_id="v1", bug_json=tmp_path / "a.json")
    b = BatchRow(project="p", vul_id="v2", bug_json=tmp_path / "b.json")
    a2 = assign_row_isolation(a, tmp_path / "batch", 0)
    b2 = assign_row_isolation(b, tmp_path / "batch", 1)
    assert a2.run_id != b2.run_id
    assert a2.work_dir != b2.work_dir
    assert a2.work_dir is not None and b2.work_dir is not None


def test_assign_row_isolation_same_vul_id_distinct(tmp_path: Path) -> None:
    batch_root = tmp_path / "batch"
    bug = tmp_path / "bug.json"
    a = BatchRow(project="libtiff", vul_id="CVE-SAME", bug_json=bug)
    b = BatchRow(project="libtiff", vul_id="CVE-SAME", bug_json=bug)
    a2 = assign_row_isolation(a, batch_root, 0)
    b2 = assign_row_isolation(b, batch_root, 1)
    assert a2.run_id != b2.run_id
    assert a2.work_dir != b2.work_dir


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