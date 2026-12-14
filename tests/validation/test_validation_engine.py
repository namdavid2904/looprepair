import json

import pytest
from validation_fakes import ORIGINAL, SOURCE, FakeLab, make_scenario

from looprepair.contracts.models import Candidate, ValidateOutcome
from looprepair.validation.engine import BaselineNotReady, ValidationEngine
from looprepair.validation.runner import CommandResult

FIX = "line 3 FIXED\n"


def cand(text=FIX, start=3, end=3, attempt=1, **meta):
    meta.setdefault("file", "gif2tiff.c")
    return Candidate(
        patched_function=text, start_line=start, end_line=end, attempt=attempt, metadata=meta
    )


def engine(tmp_path, lab, rebuilt=True):
    eng = ValidationEngine(lab, runs_root=str(tmp_path))
    if rebuilt:
        eng.mark_rebuilt(make_scenario())  # the lab rebuilt the unpatched bug
    return eng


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


def test_baseline_that_does_not_crash_blocks_accept(tmp_path, scenario):
    lab = FakeLab(pov=lambda f: CommandResult(0))  # "patched" or not, the PoV never crashes
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert (
        result.outcome == ValidateOutcome.ERROR and "invalid baseline (no_crash)" in result.message
    )
    assert result.metadata["baseline_crash_confirmed"] is False
    assert result.metadata["applied"] is False
    assert not any(c.startswith("cat > ") for c in lab.commands())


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
    eng.mark_rebuilt(run2)  # a new run starts from a clean rebuild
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


def test_baseline_needs_a_clean_build(tmp_path, scenario):
    result = engine(tmp_path, FakeLab(), rebuilt=False).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.ERROR and "clean build" in result.message
    assert (tmp_path / result.metadata["validation"]).exists()


def test_new_run_after_a_candidate_must_rebuild_first(tmp_path, scenario):
    eng = engine(tmp_path, FakeLab())
    eng.validate(scenario, cand())  # binary now holds a patched build
    run2 = scenario.model_copy(update={"run_id": "run-2"})
    assert eng.validate(run2, cand()).outcome == ValidateOutcome.ERROR
    eng.mark_rebuilt(run2)
    assert eng.validate(run2, cand()).outcome == ValidateOutcome.ACCEPT


def test_prepare_marks_clean_build(tmp_path, scenario):
    eng = engine(tmp_path, FakeLab(), rebuilt=False)
    assert eng.prepare(scenario).returncode == 0
    assert eng.validate(scenario, cand()).outcome == ValidateOutcome.ACCEPT


def test_line_numbers_ignore_form_feeds(tmp_path, scenario):
    lab = FakeLab()
    lab.files[SOURCE] = "a\n\x0c\nb\u2028c\nd\n"  # 4 lines when split on \\n only
    eng = engine(tmp_path, lab)
    eng.validate(scenario, cand("D FIXED\n", 4, 4))
    vdir = eng.store.validation_dir("libtiff", "CVE-2016-3186", "run-1")
    patch = next(vdir.glob("attempt_1/*/patch.diff"))
    assert "-d\n+D FIXED" in patch.read_text()


def test_paths_outside_the_source_directory_are_rejected(tmp_path, scenario):
    eng = engine(tmp_path, FakeLab())
    for bad in ("../../etc/passwd", "/etc/passwd", "tools/../../bug.json"):
        result = eng.validate(scenario, cand(file=bad))
        assert result.outcome == ValidateOutcome.COMPILE_FAIL, bad
        assert "outside the source directory" in result.message
    ok = eng.validate(scenario, cand(file=SOURCE))  # absolute but inside: fine
    assert ok.outcome == ValidateOutcome.ACCEPT


def test_restore_exception_is_caught_and_record_written(tmp_path, scenario):
    class DiesOnRestore(FakeLab):
        def run(self, command, **kw):
            if "&& rm -f" in command:
                raise OSError("container stopped")
            return super().run(command, **kw)

    result = engine(tmp_path, DiesOnRestore()).validate(scenario, cand())
    assert result.metadata["restored"] is False
    assert "RESTORE FAILED" in result.message and "container stopped" in result.message
    record = json.loads((tmp_path / result.metadata["validation"]).read_text())
    assert record["restored"] is False


def pov_count(lab):
    return sum("gif2tiff ./exploit" in c for c in lab.commands())


def test_baseline_timeout_is_not_a_confirmed_crash_and_is_retried(tmp_path, scenario):
    lab = FakeLab(pov=lambda f: CommandResult(None, timed_out=True))
    eng = engine(tmp_path, lab)
    first = eng.validate(scenario, cand())
    assert first.outcome == ValidateOutcome.ERROR and "timeout" in first.message
    assert eng.baseline(scenario)["status"] == "timeout"
    assert pov_count(lab) == 2  # not cached: tried again


def test_baseline_that_cannot_run_is_an_error_not_a_crash(tmp_path, scenario):
    lab = FakeLab(pov=lambda f: CommandResult(127, stderr="gif2tiff: not found"))
    eng = engine(tmp_path, lab)
    base = eng.baseline(scenario)
    assert base["status"] == "error" and base["crash_confirmed"] is False
    assert eng.validate(scenario, cand()).outcome == ValidateOutcome.ERROR


def test_pov_that_cannot_run_after_patch_is_error_not_still_crashes(tmp_path, scenario):
    lab = FakeLab(
        pov=lambda f: (
            CommandResult(125, stderr="docker: Error") if "FIXED" in f[SOURCE] else CommandResult(1)
        )
    )
    result = engine(tmp_path, lab).validate(scenario, cand())
    assert result.outcome == ValidateOutcome.ERROR and "did not run" in result.message


def test_failed_restore_invalidates_result_and_blocks_next_candidates(tmp_path, scenario):
    lab = FakeLab()
    lab.fail_restore = True
    eng = engine(tmp_path, lab)
    first = eng.validate(scenario, cand())
    assert first.outcome == ValidateOutcome.ERROR
    assert first.metadata["outcome_before_restore_failure"] == "accept"
    marker = eng.store.validation_dir("libtiff", "CVE-2016-3186", "run-1") / "contaminated.json"
    assert marker.exists()

    lab.fail_restore = False
    writes = sum(c.startswith("cat > ") for c in lab.commands())
    second = eng.validate(scenario, cand(attempt=2))
    assert second.outcome == ValidateOutcome.ERROR and "contaminated" in second.message
    assert sum(c.startswith("cat > ") for c in lab.commands()) == writes  # nothing applied
    # a fresh engine (resumed process) is blocked too, through the marker file
    assert engine(tmp_path, lab).validate(scenario, cand(attempt=2)).outcome == "error"

    lab.files[SOURCE] = ORIGINAL  # someone restored /data
    eng.clear_contamination(scenario)
    eng.mark_rebuilt(scenario)
    assert eng.validate(scenario, cand(attempt=3)).outcome == ValidateOutcome.ACCEPT


def test_baseline_cache_is_keyed_by_config(tmp_path, scenario):
    lab = FakeLab()
    eng = engine(tmp_path, lab)
    eng.baseline(scenario)
    eng.baseline(scenario)
    assert pov_count(lab) == 1  # same config: cached

    other = ValidationEngine(lab, runs_root=str(tmp_path), config_fingerprint="ablation-no-rank")
    with pytest.raises(BaselineNotReady):  # different config: no reuse, needs its own build
        other.baseline(scenario)
    other.mark_rebuilt(scenario)
    assert other.baseline(scenario)["status"] == "crash" and pov_count(lab) == 2


def test_prepare_matches_upstream_rebuild(tmp_path, scenario):
    lab = FakeLab()
    eng = engine(tmp_path, lab, rebuilt=False)
    eng.prepare(scenario)
    eng.prepare(scenario, prebuild=True)
    full = [c for c in lab.commands() if c.startswith("make clean")]
    assert full[0] == "make clean; make -j4"  # upstream rebuild(clean=True, prebuild=False)
    assert full[1] == "make clean; ./configure && make -j4"
    assert eng.needs_full_rebuild(scenario) is True  # bug.json sets sanitizerflags
