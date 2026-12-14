import json

from validation_fakes import ORIGINAL, SOURCE, FakeLab

from looprepair.contracts.models import Candidate, ValidateOutcome
from looprepair.validation.engine import ValidationEngine
from looprepair.validation.runner import CommandResult

FIX = "line 3 FIXED\n"


def cand(text=FIX, start=3, end=3, attempt=1, **meta):
    meta.setdefault("file", "gif2tiff.c")
    return Candidate(
        patched_function=text, start_line=start, end_line=end, attempt=attempt, metadata=meta
    )


def engine(tmp_path, lab):
    return ValidationEngine(lab, runs_root=str(tmp_path))


def test_accept_writes_artifacts_and_restores(tmp_path, scenario):
    lab = FakeLab(pov=lambda f: CommandResult(0 if "FIXED" in f[SOURCE] else 1))
    result = engine(tmp_path, lab).validate(scenario, cand())

    assert result.outcome == ValidateOutcome.ACCEPT
    meta = result.metadata
    assert meta["baseline_crash_confirmed"] is True
    assert meta["all_original_povs_passed"] is True and meta["compiled"] is True
    assert lab.files[SOURCE] == ORIGINAL  # restored
    assert not any(p.endswith(".looprepair.bak") for p in lab.files)

    vdir = tmp_path / "libtiff" / "CVE-2016-3186" / "run-1" / "validation"
    assert json.loads((vdir / "baseline.json").read_text())["crash_confirmed"] is True
    assert meta["validation"].startswith("libtiff/CVE-2016-3186/run-1/validation/attempt_1/")
    record = json.loads((tmp_path / meta["validation"]).read_text())
    assert record["outcome"] == "accept" and record["patch_sha256"] == meta["patch_sha256"]
    diff = (tmp_path / meta["patch"]).read_text()
    assert "-line 3\n+line 3 FIXED" in diff and diff.startswith("--- a/tools/gif2tiff.c")
    assert (tmp_path / meta["build_log"]).exists() and (tmp_path / meta["pov_log"]).exists()
    assert len(meta["candidate_id"]) == 16  # content hash when repair gives no id
    assert record["run_id"] == "run-1"


def test_baseline_runs_once_and_before_any_patch(tmp_path, scenario):
    lab = FakeLab()
    eng = engine(tmp_path, lab)
    eng.validate(scenario, cand())
    eng.validate(scenario, cand("line 4 FIXED\n", 4, 4, attempt=2))
    pov_runs = [c for c in lab.commands() if "gif2tiff ./exploit" in c]
    assert len(pov_runs) == 3  # 1 baseline + 2 candidates
    first_write = next(i for i, c in enumerate(lab.commands()) if c.startswith("cat > "))
    first_pov = next(i for i, c in enumerate(lab.commands()) if "gif2tiff ./exploit" in c)
    assert first_pov < first_write


def test_build_failure_is_compile_fail(tmp_path, scenario):
    lab = FakeLab(build=lambda f: CommandResult(2, stderr="error: expected ';'"))
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.COMPILE_FAIL
    assert "expected ';'" in result.message and lab.files[SOURCE] == ORIGINAL


def test_build_timeout(tmp_path, scenario):
    lab = FakeLab(build=lambda f: CommandResult(137, timed_out=True))
    assert engine(tmp_path, lab).validate(scenario, cand()).outcome == ValidateOutcome.TIMEOUT


def test_pov_still_crashes(tmp_path, scenario):
    lab = FakeLab(pov=lambda f: CommandResult(1))
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.STILL_CRASHES
    assert result.metadata["all_original_povs_passed"] is False


def test_pov_timeout(tmp_path, scenario):
    lab = FakeLab(
        pov=lambda f: (
            CommandResult(None, timed_out=True) if "FIXED" in f[SOURCE] else CommandResult(1)
        )
    )
    assert engine(tmp_path, lab).validate(scenario, cand()).outcome == ValidateOutcome.TIMEOUT


def test_baseline_that_does_not_crash_is_flagged(tmp_path, scenario):
    lab = FakeLab(pov=lambda f: CommandResult(0))
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.ACCEPT
    assert result.metadata["baseline_crash_confirmed"] is False
    assert "not trustworthy" in result.message


def test_bad_line_range_is_compile_fail_and_nothing_touched(tmp_path, scenario):
    lab = FakeLab()
    result = engine(tmp_path, lab).validate(scenario, cand(start=9, end=40))
    assert result.outcome == ValidateOutcome.COMPILE_FAIL and "bad line range" in result.message
    assert result.metadata["applied"] is False
    assert not any(c.startswith("cat > ") for c in lab.commands())


def test_missing_file_metadata(tmp_path, scenario):
    c = Candidate(patched_function=FIX, start_line=3, end_line=3, attempt=1)
    result = engine(tmp_path, FakeLab()).validate(scenario, c)
    assert result.outcome == ValidateOutcome.COMPILE_FAIL and "metadata['file']" in result.message


def test_ambiguous_file_name(tmp_path, scenario):
    lab = FakeLab()
    lab.files["/data/vulnloc/libtiff/CVE-2016-3186/src/other/gif2tiff.c"] = "x\n"
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.COMPILE_FAIL and "found 2" in result.message


def test_failed_restore_is_reported(tmp_path, scenario):
    lab = FakeLab()
    lab.fail_restore = True
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert result.metadata["restored"] is False and "RESTORE FAILED" in result.message


def test_lab_down_is_error_not_crash(tmp_path, scenario):
    class DownLab:
        def run(self, *a, **k):
            return CommandResult(1, stderr="Cannot connect to the Docker daemon")

    result = engine(tmp_path, DownLab()).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.ERROR and "Docker daemon" in result.message


def test_given_candidate_id_is_kept_and_cleaned(tmp_path, scenario):
    result = engine(tmp_path, FakeLab()).validate(scenario, cand(candidate_id="round 1/c#2"))
    assert result.metadata["candidate_id"] == "round-1-c-2"


def test_every_failure_still_writes_validation_json(tmp_path, scenario):
    result = engine(tmp_path, FakeLab()).validate(scenario, cand(start=9, end=40))
    record = json.loads((tmp_path / result.metadata["validation"]).read_text())
    assert record["outcome"] == "compile_fail" and "bad line range" in record["message"]

    class DownLab:
        def run(self, *a, **k):
            return CommandResult(1, stderr="Cannot connect to the Docker daemon")

    down = engine(tmp_path, DownLab()).validate(scenario, cand(attempt=2))
    assert json.loads((tmp_path / down.metadata["validation"]).read_text())["outcome"] == "error"


def test_same_candidate_id_in_two_attempts_does_not_overwrite(tmp_path, scenario):
    eng = engine(tmp_path, FakeLab())
    first = eng.validate(scenario, cand(attempt=1, candidate_id="same"))
    second = eng.validate(scenario, cand("line 4 FIXED\n", 4, 4, attempt=2, candidate_id="same"))
    assert first.metadata["validation"] != second.metadata["validation"]
    assert (tmp_path / first.metadata["validation"]).exists()
    assert (tmp_path / second.metadata["validation"]).exists()


def test_two_runs_of_the_same_bug_are_isolated(tmp_path, scenario):
    eng = engine(tmp_path, FakeLab())
    run2 = scenario.model_copy(update={"run_id": "run-2"})
    a = eng.validate(scenario, cand())
    b = eng.validate(run2, cand())
    assert "/run-1/" in a.metadata["validation"] and "/run-2/" in b.metadata["validation"]
    base = tmp_path / "libtiff" / "CVE-2016-3186"
    assert (base / "run-1" / "validation" / "baseline.json").exists()
    assert (base / "run-2" / "validation" / "baseline.json").exists()


def test_unsafe_candidate_id_cannot_escape_the_run_folder(tmp_path, scenario):
    result = engine(tmp_path, FakeLab()).validate(scenario, cand(candidate_id="../../etc"))
    assert result.metadata["candidate_id"] == "etc"
    assert result.metadata["validation"].startswith("libtiff/CVE-2016-3186/run-1/")


def test_build_and_pov_use_right_folder_env_and_timeouts(tmp_path, scenario):
    lab = FakeLab()
    engine(tmp_path, lab).validate(scenario, cand())
    build = next(c for c in lab.calls if c["command"] == "make -j4")
    pov = [c for c in lab.calls if "gif2tiff ./exploit" in c["command"]][-1]
    assert build["cwd"].endswith("/src") and "INJECT_CFLAGS" in build["env"]
    assert build["timeout"] == 900 and pov["timeout"] == 30
    assert pov["cwd"] == "/data/vulnloc/libtiff/CVE-2016-3186" and "ASAN_OPTIONS" in pov["env"]
