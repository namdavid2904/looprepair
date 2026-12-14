import pytest
from validation_fakes import BUG_DIR, BUG_JSON

from looprepair.contracts.models import ValidateOutcome
from looprepair.validation.bug import BugSpec
from looprepair.validation.oracle import CrashTestFailure, judge_crash_test, outcome_from_test
from looprepair.validation.runner import CommandResult, DockerRunner


@pytest.fixture
def bug() -> BugSpec:
    return BugSpec.from_dict(BUG_JSON, BUG_DIR)


def test_paths_are_resolved_against_bug_folder(bug):
    assert bug.binary_path == f"{BUG_DIR}/src/tools/gif2tiff"
    assert bug.source_directory == bug.build_directory == f"{BUG_DIR}/src"


def test_crash_command_matches_upstream(bug):
    assert bug.crash_command == f"{BUG_DIR}/src/tools/gif2tiff ./exploit /tmp/out.tiff"


def test_build_env_has_upstream_flags(bug):
    cflags = bug.build_env()["INJECT_CFLAGS"]
    assert cflags.startswith("-g -O0 -Wno-error")
    assert "-lkleeRuntest" in cflags and "-lcrepair_runtime" in cflags
    assert cflags.endswith("-fsanitize=address")


def test_default_asan_options(bug):
    expected = "detect_odr_violation=0:detect_leaks=0:halt_on_error=true"
    assert bug.test_env()["ASAN_OPTIONS"] == expected


def test_missing_field_is_a_clear_error():
    broken = {k: v for k, v in BUG_JSON.items() if k != "crash"}
    with pytest.raises(ValueError, match="crash"):
        BugSpec.from_dict(broken, "/x")


def judge(rc, err="", timed_out=False, expected=0, bad=None, strict=False):
    result = CommandResult(rc, stderr=err, timed_out=timed_out)
    return judge_crash_test(result, expected_exit_code=expected, bad_output=bad, strict=strict)


def test_clean_exit_passes():
    assert outcome_from_test(judge(0)) == ValidateOutcome.ACCEPT


def test_wrong_exit_code_still_crashes():
    test = judge(1)
    assert test.failure is CrashTestFailure.BAD_EXIT_CODE
    assert outcome_from_test(test) == ValidateOutcome.STILL_CRASHES


def test_exit_code_ignored_unless_expected_is_0_or_1():
    assert judge(5, expected=2).passed  # upstream quirk, kept on purpose


def test_bad_output_fails_even_with_right_exit_code():
    test = judge(0, err="ERROR: AddressSanitizer: heap-buffer-overflow", bad="AddressSanitizer")
    assert test.failure is CrashTestFailure.BAD_OUTPUT


def test_timeout():
    assert outcome_from_test(judge(None, timed_out=True)) == ValidateOutcome.TIMEOUT


def test_sanitizer_text_only_counts_in_strict_mode():
    assert judge(0, err="AddressSanitizer").passed
    assert judge(0, err="AddressSanitizer", strict=True).failure is CrashTestFailure.SANITIZER_ERROR


def test_docker_argv_kills_inside_container():
    argv = DockerRunner("LoopRepair").build_argv(
        "make -j4", cwd="/src", env={"A": "1"}, timeout_seconds=30
    )
    assert argv[:2] == ["docker", "exec"]
    assert argv[2:6] == ["-w", "/src", "-e", "A=1"] and argv[6] == "LoopRepair"
    assert argv[-1] == "timeout --signal=KILL 30s bash -c 'make -j4'"
