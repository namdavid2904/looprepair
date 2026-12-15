from pathlib import Path

from typer.testing import CliRunner

from looprepair.cli.main import app

runner = CliRunner()


def test_smoke_status_exits_zero() -> None:
    result = runner.invoke(app, ["smoke-status"])
    assert result.exit_code == 0, result.output
    assert "ok" in result.output.lower()


def test_repair_runs_with_fakes(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    result = runner.invoke(
        app,
        [
            "repair",
            "--project",
            "libtiff",
            "--vul-id",
            "CVE-2016-3186",
            "--bug-json",
            str(bug),
            "--work-dir",
            str(work),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--run-id",
            "run-1",
            "--source-hash",
            "src1",
            "--no-resume",
            "--lab",
            "fake",
            "--repair",
            "fake",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "run-1" in result.output
    assert (tmp_path / "runs" / "libtiff" / "CVE-2016-3186" / "run-1" / "report.json").is_file()


def test_repair_unknown_lab_exits_nonzero(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    result = runner.invoke(
        app,
        [
            "repair",
            "--project",
            "libtiff",
            "--vul-id",
            "CVE-2016-3186",
            "--bug-json",
            str(bug),
            "--work-dir",
            str(work),
            "--lab",
            "docker",
        ],
    )
    assert result.exit_code != 0
    assert "lab adapter" in result.output.lower() or "lab adapter" in (result.stderr or "").lower()


def test_repair_invalid_run_id_exits_two(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    bad_run_id = "../escape"
    result = runner.invoke(
        app,
        [
            "repair",
            "--project",
            "libtiff",
            "--vul-id",
            "CVE-2016-3186",
            "--bug-json",
            str(bug),
            "--work-dir",
            str(work),
            "--run-id",
            bad_run_id,
            "--no-resume",
            "--lab",
            "fake",
            "--repair",
            "fake",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert bad_run_id in err or "path segment" in err.lower()