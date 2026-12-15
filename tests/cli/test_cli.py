import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from looprepair.cli.adapters import KNOWN_LABS
from looprepair.cli.main import app
from looprepair.contracts.models import RunReport, ValidateOutcome
from looprepair.control.artifacts import ArtifactStore, compute_source_hash
from looprepair.control.errors import ConfigError
from looprepair.control.fakes import FakeLab

runner = CliRunner()


def test_smoke_status_exits_zero() -> None:
    result = runner.invoke(app, ["smoke-status"])
    assert result.exit_code == 0, result.output
    assert "ok" in result.output.lower()


def test_smoke_status_fails_on_error_outcome(monkeypatch) -> None:
    def _bad_run(self, scenario, *, source_hash=None, resume=None):  # noqa: ANN001
        return RunReport(
            project=scenario.project,
            vul_id=scenario.vul_id,
            run_id=scenario.run_id,
            attempts=0,
            final_outcome=ValidateOutcome.ERROR,
            errors=["forced failure"],
            llm_calls=0,
        )

    monkeypatch.setattr(
        "looprepair.cli.main.Orchestrator.run",
        _bad_run,
    )
    result = runner.invoke(app, ["smoke-status"])
    err = (result.stderr or "") + result.output
    assert result.exit_code == 1, err
    assert "smoke-status failed" in err.lower()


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
    assert "llm_calls=1" in result.output
    assert (tmp_path / "runs" / "libtiff" / "CVE-2016-3186" / "run-1" / "report.json").is_file()


def test_repair_runs_with_mock_engine(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text(
        json.dumps(
            {
                "source": "int total(int a, int b) { return a - b; }",
                "expected_behavior": "Return the sum of the two operands.",
                "first_line": 1,
                "source_file": "src/total.c",
                "patched_function": "int total(int a, int b) { return a + b; }",
            }
        ),
        encoding="utf-8",
    )
    work = tmp_path / "work"
    work.mkdir()
    result = runner.invoke(
        app,
        [
            "repair",
            "--project",
            "example",
            "--vul-id",
            "sum-regression",
            "--bug-json",
            str(bug),
            "--work-dir",
            str(work),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--run-id",
            "run-mock-1",
            "--source-hash",
            "src1",
            "--no-resume",
            "--lab",
            "fake",
            "--repair",
            "mock",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "run-mock-1" in result.output
    assert "final_outcome=accept" in result.output
    assert "validation=synthetic" in result.output
    report = tmp_path / "runs" / "example" / "sum-regression" / "run-mock-1" / "report.json"
    assert report.is_file()


def test_no_resume_reanalyzes_even_if_cache_present(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    runs = tmp_path / "runs"
    args = [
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
        str(runs),
        "--run-id",
        "run-1",
        "--source-hash",
        "src1",
        "--lab",
        "fake",
        "--repair",
        "fake",
    ]
    assert runner.invoke(app, args + ["--no-resume"]).exit_code == 0
    second = runner.invoke(app, args + ["--no-resume"])
    assert second.exit_code == 0, second.output
    report_path = runs / "libtiff" / "CVE-2016-3186" / "run-1" / "report.json"
    assert report_path.is_file()
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload.get("resumed") is False


def test_resume_flag_reaches_orchestrator(tmp_path: Path, monkeypatch) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    seen: dict[str, object] = {}

    def _capture(self, scenario, *, source_hash=None, resume=None):  # noqa: ANN001
        seen["resume"] = resume
        seen["source_hash"] = source_hash
        return RunReport(
            project=scenario.project,
            vul_id=scenario.vul_id,
            run_id=scenario.run_id,
            attempts=1,
            final_outcome=ValidateOutcome.ACCEPT,
            plausible=True,
            llm_calls=1,
        )

    monkeypatch.setattr("looprepair.cli.main.Orchestrator.run", _capture)
    base = [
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
        "run-resume",
        "--lab",
        "fake",
        "--repair",
        "fake",
    ]
    assert runner.invoke(app, base + ["--resume"]).exit_code == 0
    assert seen["resume"] is True
    assert runner.invoke(app, base + ["--no-resume"]).exit_code == 0
    assert seen["resume"] is False


def test_source_path_computes_hash_for_orchestrator(
    tmp_path: Path, monkeypatch
) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    src = tmp_path / "prog.c"
    src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    seen: dict[str, object] = {}

    def _capture(self, scenario, *, source_hash=None, resume=None):  # noqa: ANN001
        seen["source_hash"] = source_hash
        return RunReport(
            project=scenario.project,
            vul_id=scenario.vul_id,
            run_id=scenario.run_id,
            attempts=1,
            final_outcome=ValidateOutcome.ACCEPT,
            plausible=True,
            llm_calls=1,
        )

    monkeypatch.setattr("looprepair.cli.main.Orchestrator.run", _capture)
    expected = compute_source_hash([src])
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
            "run-hash",
            "--source-path",
            str(src),
            "--no-resume",
            "--lab",
            "fake",
            "--repair",
            "fake",
        ],
    )
    assert result.exit_code == 0, result.output
    assert seen["source_hash"] == expected


def test_repair_unknown_lab_exits_two(tmp_path: Path) -> None:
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
            "not-a-backend",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "unknown lab adapter" in err.lower()


def test_repair_invalid_max_attempts_exits_two(tmp_path: Path) -> None:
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
            "--max-attempts",
            "0",
            "--no-resume",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err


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
    assert not (work / ".." / "escape").exists()
    assert not any(tmp_path.glob("**/escape"))


def test_repair_error_outcome_exits_one(tmp_path: Path, monkeypatch) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()

    def _bad_run(self, scenario, *, source_hash=None, resume=None):  # noqa: ANN001
        return RunReport(
            project=scenario.project,
            vul_id=scenario.vul_id,
            run_id=scenario.run_id,
            attempts=0,
            final_outcome=ValidateOutcome.ERROR,
            errors=["adapter boom"],
            llm_calls=0,
        )

    monkeypatch.setattr("looprepair.cli.main.Orchestrator.run", _bad_run)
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
            "run-err",
            "--no-resume",
            "--lab",
            "fake",
            "--repair",
            "fake",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 1, err
    assert "adapter boom" in err


def test_repair_model_name_mismatch_exits_two(tmp_path: Path) -> None:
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
            "--repair",
            "fake",
            "--model-name",
            "gpt-4o-mini-2024-07-18",
            "--no-resume",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "incompatible" in err.lower()


def test_batch_two_rows_isolated(tmp_path: Path, monkeypatch) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    vul_id = "CVE-2016-3186"
    batch = tmp_path / "batch.jsonl"
    batch.write_text(
        "\n".join(
            [
                f'{{"project":"libtiff","vul_id":"{vul_id}","bug_json":"{bug.as_posix()}"}}',
                f'{{"project":"libtiff","vul_id":"{vul_id}","bug_json":"{bug.as_posix()}"}}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    batch_root = tmp_path / "works"
    adapters: list[FakeLab] = []

    def build_lab(ctx: object) -> FakeLab:
        lab = FakeLab()
        adapters.append(lab)
        return lab

    monkeypatch.setitem(KNOWN_LABS, "fake", build_lab)
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--batch-root",
            str(batch_root),
            "--no-resume",
            "--source-hash",
            "src1",
        ],
    )
    assert result.exit_code == 0, result.output
    assert [lab.rebuild_calls for lab in adapters] == [1, 1]
    assert result.stdout.splitlines()[-1] == "batch summary: ok=2 error=0 unprocessed=0"
    vul_runs = tmp_path / "runs" / "libtiff" / vul_id
    run_leaf_dirs = sorted(p.name for p in vul_runs.iterdir() if p.is_dir())
    assert len(run_leaf_dirs) == 2
    assert run_leaf_dirs[0] != run_leaf_dirs[1]
    for run_id in run_leaf_dirs:
        assert (vul_runs / run_id / "report.json").is_file()
    work_dirs = sorted(p for p in batch_root.iterdir() if p.is_dir())
    assert len(work_dirs) == 2
    assert work_dirs[0] != work_dirs[1]


def test_batch_duplicate_run_id_exits_two_without_partial_runs(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    batch = tmp_path / "batch.jsonl"
    dup = "run-dup-1"
    batch.write_text(
        "\n".join(
            [
                f'{{"project":"libtiff","vul_id":"CVE-A","bug_json":"{bug.as_posix()}","run_id":"{dup}"}}',
                f'{{"project":"libtiff","vul_id":"CVE-B","bug_json":"{bug.as_posix()}","run_id":"{dup}"}}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    runs = tmp_path / "runs"
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--batch-root",
            str(tmp_path / "works"),
            "--runs-dir",
            str(runs),
            "--no-resume",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "duplicate run_id" in err.lower()
    assert dup in err
    assert not runs.exists() or not any(runs.rglob("report.json"))


def test_batch_missing_bug_json_exits_two(tmp_path: Path) -> None:
    batch = tmp_path / "batch.jsonl"
    missing = tmp_path / "missing.json"
    batch.write_text(
        f'{{"project":"libtiff","vul_id":"CVE-A","bug_json":"{missing.as_posix()}"}}\n',
        encoding="utf-8",
    )
    runs = tmp_path / "runs"
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--batch-root",
            str(tmp_path / "works"),
            "--runs-dir",
            str(runs),
            "--no-resume",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "bug_json not found" in err.lower()
    assert not runs.exists() or not any(runs.rglob("report.json"))


def test_batch_bad_mid_row_preflight_without_partial_runs(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text(
        json.dumps(
            {
                "source": "int total(int a, int b) { return a - b; }",
                "expected_behavior": "Return the sum of the two operands.",
                "first_line": 1,
                "source_file": "src/total.c",
                "patched_function": "int total(int a, int b) { return a + b; }",
            }
        ),
        encoding="utf-8",
    )
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    batch = tmp_path / "batch.jsonl"
    batch.write_text(
        "\n".join(
            [
                (
                    f'{{"project":"example","vul_id":"sum-regression",'
                    f'"bug_json":"{good.as_posix()}","run_id":"run-ok"}}'
                ),
                (
                    f'{{"project":"example","vul_id":"sum-regression",'
                    f'"bug_json":"{bad.as_posix()}","run_id":"run-bad"}}'
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    runs = tmp_path / "runs"
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--batch-root",
            str(tmp_path / "works"),
            "--runs-dir",
            str(runs),
            "--no-resume",
            "--lab",
            "fake",
            "--repair",
            "mock",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert not runs.exists() or not any(runs.rglob("report.json"))


def test_batch_resume_reuses_deterministic_run_id(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    batch = tmp_path / "batch.jsonl"
    batch.write_text(
        f'{{"project":"libtiff","vul_id":"CVE-2016-3186","bug_json":"{bug.as_posix()}"}}\n',
        encoding="utf-8",
    )
    runs = tmp_path / "runs"
    args = [
        "batch",
        "--input",
        str(batch),
        "--batch-root",
        str(tmp_path / "works"),
        "--runs-dir",
        str(runs),
        "--resume",
        "--source-hash",
        "src1",
        "--experiment-id",
        "exp-1",
    ]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert "batch summary: ok=1 error=0" in first.output
    second = runner.invoke(app, args)
    assert second.exit_code == 0, second.output
    vul_runs = runs / "libtiff" / "CVE-2016-3186"
    assert sorted(p.name for p in vul_runs.iterdir() if p.is_dir()) == [
        p.name for p in vul_runs.iterdir() if p.is_dir()
    ]
    assert len([p for p in vul_runs.iterdir() if p.is_dir()]) == 1


def test_repair_omitted_run_id_is_stable(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    runs = tmp_path / "runs"
    args = [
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
        str(runs),
        "--source-hash",
        "src1",
        "--experiment-id",
        "exp-stable",
        "--no-resume",
        "--lab",
        "fake",
        "--repair",
        "fake",
    ]
    first = runner.invoke(app, args)
    second = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert second.exit_code == 0, second.output
    leaves = sorted(p.name for p in (runs / "libtiff" / "CVE-2016-3186").iterdir())
    assert len(leaves) == 1


def test_batch_unreadable_input_exits_two(tmp_path: Path) -> None:
    import os

    batch = tmp_path / "batch.jsonl"
    batch.write_text("{}\n", encoding="utf-8")
    os.chmod(batch, 0)
    try:
        result = runner.invoke(
            app,
            [
                "batch",
                "--input",
                str(batch),
                "--batch-root",
                str(tmp_path / "works"),
                "--runs-dir",
                str(tmp_path / "runs"),
                "--no-resume",
            ],
        )
        err = (result.stderr or "") + result.output
        assert result.exit_code == 2, err
        assert "cannot read batch file" in err.lower()
    finally:
        os.chmod(batch, 0o644)


def test_batch_traversal_run_id_exits_two(tmp_path: Path) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    batch = tmp_path / "batch.jsonl"
    batch.write_text(
        (
            f'{{"project":"libtiff","vul_id":"CVE-A",'
            f'"bug_json":"{bug.as_posix()}","run_id":"../../escape"}}\n'
        ),
        encoding="utf-8",
    )
    batch_root = tmp_path / "works"
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--batch-root",
            str(batch_root),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--no-resume",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "path segment" in err.lower() or "run_id" in err.lower()
    assert not (tmp_path / "escape").exists()


@pytest.fixture
def repair_args(tmp_path: Path) -> list[str]:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    return [
        "repair",
        "--project",
        "example",
        "--vul-id",
        "arithmetic",
        "--bug-json",
        str(bug),
        "--work-dir",
        str(tmp_path / "work"),
        "--runs-dir",
        str(tmp_path / "runs"),
    ]


def test_repair_missing_source_path_leaves_no_directories(tmp_path: Path, repair_args) -> None:
    result = runner.invoke(app, repair_args + ["--source-path", str(tmp_path / "missing.c")])
    assert result.exit_code == 2, result.output
    assert "cannot read source path" in result.stderr
    assert not (tmp_path / "work").exists()
    assert not (tmp_path / "runs").exists()


def test_repair_bad_encoding_is_an_input_error(tmp_path: Path, repair_args) -> None:
    (tmp_path / "bug.json").write_bytes(b"\xff")
    result = runner.invoke(app, repair_args + ["--repair", "mock"])
    assert result.exit_code == 2, result.output
    assert "not valid UTF-8 JSON" in result.stderr
    assert not (tmp_path / "work").exists()
    assert not (tmp_path / "runs").exists()


def test_repair_report_storage_failure_is_an_infrastructure_error(tmp_path: Path, repair_args):
    (tmp_path / "runs").write_text("fixture file", encoding="utf-8")
    result = runner.invoke(app, repair_args + ["--no-resume"])
    assert result.exit_code == 1, result.output
    assert "infrastructure error" in result.stderr
    assert "final_outcome=accept" not in result.output
    assert (tmp_path / "runs").read_text() == "fixture file"


@pytest.mark.parametrize(
    ("failure", "exit_code", "summary", "diagnostic"),
    [
        ("report", 1, "ok=1 error=1 unprocessed=1", "infrastructure error"),
        ("work-dir", 2, "ok=1 error=1 unprocessed=1", "cannot create work_dir"),
        ("row-setup", 2, "ok=1 error=1 unprocessed=1", "fixture setup storage failure"),
        ("batch-root", 2, "ok=0 error=0 unprocessed=3", "cannot create batch-root"),
    ],
    ids=["report", "work-dir", "row-setup", "batch-root"],
)
def test_batch_storage_failure_summarizes_processed_rows(
    tmp_path: Path, monkeypatch, failure: str, exit_code: int, summary: str, diagnostic: str
) -> None:
    bug = tmp_path / "bug.json"
    bug.write_text("{}", encoding="utf-8")
    batch = tmp_path / "batch.jsonl"
    batch_root = tmp_path / "batch-work"
    runs = tmp_path / "runs"
    run_dir = runs / "example" / "arithmetic"
    work_dirs = {run_id: tmp_path / run_id for run_id in ("first", "second", "third")}
    rows = [
        {
            "project": "example",
            "vul_id": "arithmetic",
            "bug_json": str(bug),
            "run_id": run_id,
            "work_dir": str(work_dir),
        }
        for run_id, work_dir in work_dirs.items()
    ]
    batch.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")

    if failure == "report":
        save_report = ArtifactStore.save_report

        def fail_second(self, project, vul_id, run_id, report):
            if run_id == "second":
                raise OSError("fixture report storage failure")
            return save_report(self, project, vul_id, run_id, report)

        monkeypatch.setattr(ArtifactStore, "save_report", fail_second)
    elif failure == "work-dir":
        work_dirs["second"].write_text("blocks directory creation", encoding="utf-8")
    elif failure == "row-setup":

        def build_lab(_ctx: object) -> FakeLab:
            if (run_dir / "first" / "report.json").is_file():
                raise ConfigError("fixture setup storage failure") from OSError("fixture storage")
            return FakeLab()

        monkeypatch.setitem(KNOWN_LABS, "fake", build_lab)
    else:
        batch_root.write_text("blocks directory creation", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--batch-root",
            str(batch_root),
            "--runs-dir",
            str(runs),
            "--lab",
            "fake",
        ],
    )
    assert result.exit_code == exit_code, result.output
    assert diagnostic in result.stderr
    assert result.stdout.rstrip().endswith(f"batch summary: {summary}")
    assert (run_dir / "first" / "report.json").is_file() == (failure != "batch-root")
    assert not (run_dir / "second" / "report.json").exists()
    assert not (run_dir / "third").exists()
    assert not work_dirs["third"].exists()


@pytest.mark.parametrize("bad_input", ["encoding", "source-path"])
def test_batch_input_failure_precedes_directory_creation(tmp_path: Path, bad_input: str) -> None:
    batch = tmp_path / "batch.jsonl"
    if bad_input == "encoding":
        batch.write_bytes(b"\xff")
        diagnostic = "cannot read batch file"
    else:
        bug = tmp_path / "bug.json"
        bug.write_text("{}", encoding="utf-8")
        first = {"project": "example", "vul_id": "first", "bug_json": str(bug)}
        second = dict(first, vul_id="second", source_paths=[str(tmp_path / "missing.c")])
        batch.write_text(f"{json.dumps(first)}\n{json.dumps(second)}\n", encoding="utf-8")
        diagnostic = "cannot read source path"

    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--batch-root",
            str(tmp_path / "works"),
            "--runs-dir",
            str(tmp_path / "runs"),
        ],
    )
    assert result.exit_code == 2, result.output
    assert diagnostic in result.stderr
    assert not (tmp_path / "works").exists()
    assert not (tmp_path / "runs").exists()


# --- docker lab wiring (no Docker: the registry entry is swapped for a recording fake)

CONTAINER_BUG = "/data/vulnloc/example/sum-regression/bug.json"


def _approved_input(tmp_path: Path) -> Path:
    path = tmp_path / "approved.json"
    path.write_text(
        json.dumps(
            {
                "source": "int total(int a, int b) { return a - b; }",
                "expected_behavior": "Return the sum of the two operands.",
                "first_line": 1,
                "source_file": "src/total.c",
                "patched_function": "int total(int a, int b) { return a + b; }",
            }
        ),
        encoding="utf-8",
    )
    return path


def _record_docker_builds(monkeypatch) -> list:  # noqa: ANN001
    from looprepair.cli import adapters
    from looprepair.control.fakes import FakeLab

    seen: list = []

    def _factory(ctx):  # noqa: ANN001, ANN202
        seen.append(ctx)
        return FakeLab()

    monkeypatch.setitem(adapters.KNOWN_LABS, "docker", _factory)
    return seen


def _docker_repair_args(tmp_path: Path, *extra: str) -> list[str]:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return [
        "repair",
        "--project",
        "example",
        "--vul-id",
        "sum-regression",
        "--bug-json",
        CONTAINER_BUG,
        "--work-dir",
        str(work),
        "--runs-dir",
        str(tmp_path / "runs"),
        "--run-id",
        "run-docker-1",
        "--no-resume",
        "--lab",
        "docker",
        *extra,
    ]


def test_repair_docker_lab_accepts_container_bug_json(tmp_path: Path, monkeypatch) -> None:
    seen = _record_docker_builds(monkeypatch)
    approved = _approved_input(tmp_path)
    result = runner.invoke(
        app,
        _docker_repair_args(
            tmp_path,
            "--repair",
            "mock",
            "--repair-input",
            str(approved),
            "--container",
            "lr-test",
        ),
    )
    assert result.exit_code == 0, (result.stderr or "") + result.output
    assert "final_outcome=accept" in result.output
    assert len(seen) == 1
    assert seen[0].container == "lr-test"
    assert seen[0].settings.runs_dir == tmp_path / "runs"
    assert (tmp_path / "runs" / "example" / "sum-regression" / "run-docker-1").is_dir()


def test_repair_docker_lab_mock_without_repair_input_exits_two(
    tmp_path: Path, monkeypatch
) -> None:
    seen = _record_docker_builds(monkeypatch)
    result = runner.invoke(app, _docker_repair_args(tmp_path, "--repair", "mock"))
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "--repair-input" in err
    assert not (tmp_path / "runs").exists()
    assert seen == []


def test_repair_docker_lab_relative_bug_json_exits_two(tmp_path: Path, monkeypatch) -> None:
    _record_docker_builds(monkeypatch)
    args = _docker_repair_args(tmp_path)
    args[args.index(CONTAINER_BUG)] = "relative/bug.json"
    result = runner.invoke(app, args)
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "absolute container path" in err


def test_repair_fake_lab_still_requires_host_bug_json(tmp_path: Path) -> None:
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
            str(tmp_path / "missing.json"),
            "--work-dir",
            str(work),
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "bug_json not found" in err


def test_batch_docker_lab_rows_use_repair_input(tmp_path: Path, monkeypatch) -> None:
    seen = _record_docker_builds(monkeypatch)
    approved = _approved_input(tmp_path).as_posix()
    row = (
        '{"project":"example","vul_id":"sum-regression",'
        f'"bug_json":"{CONTAINER_BUG}","repair_input":"{approved}"}}'
    )
    batch = tmp_path / "batch.jsonl"
    batch.write_text(f"{row}\n{row}\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--batch-root",
            str(tmp_path / "works"),
            "--no-resume",
            "--lab",
            "docker",
            "--repair",
            "mock",
            "--container",
            "lr-test",
        ],
    )
    assert result.exit_code == 0, (result.stderr or "") + result.output
    assert "batch summary: ok=2 error=0" in result.output
    # One fresh lab per row, all bound to the requested container.
    assert [ctx.container for ctx in seen] == ["lr-test", "lr-test"]


def test_batch_docker_lab_missing_repair_input_file_exits_two(
    tmp_path: Path, monkeypatch
) -> None:
    seen = _record_docker_builds(monkeypatch)
    missing = (tmp_path / "nope.json").as_posix()
    batch = tmp_path / "batch.jsonl"
    batch.write_text(
        '{"project":"example","vul_id":"sum-regression",'
        f'"bug_json":"{CONTAINER_BUG}","repair_input":"{missing}"}}\n',
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [
            "batch",
            "--input",
            str(batch),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--batch-root",
            str(tmp_path / "works"),
            "--lab",
            "docker",
            "--repair",
            "mock",
        ],
    )
    err = (result.stderr or "") + result.output
    assert result.exit_code == 2, err
    assert "repair_input not found" in err
    assert seen == []
