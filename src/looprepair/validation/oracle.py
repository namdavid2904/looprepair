"""Decide whether the crash test passed, using upstream's rules.

judge_crash_test() copies upstream Test.run() (test.py), so a patch we call
plausible is one the paper would also call plausible:

1. timeout                                  -> fail (timeout)
2. bad_output substring in stdout or stderr -> fail (bad-output)
3. exit code differs from expected, ONLY when expected is 0 or 1
                                            -> fail (bad-exit-code)
Otherwise the test passes.

Upstream does not look for "AddressSanitizer" text unless bug.json sets
bad_output. strict=True adds that check; it is off by default so the
replication matches the paper.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from looprepair.contracts.models import ValidateOutcome
from looprepair.validation.runner import CommandResult

SANITIZER_ERROR_STRINGS = ("AddressSanitizer", "runtime error")
# docker exec / bash codes for "could not run at all", not program behaviour:
# 125 docker failed, 126 not executable, 127 command not found
LAB_FAILURE_EXIT_CODES = (125, 126, 127)


class CrashTestFailure(StrEnum):
    TIMEOUT = "timeout"
    BAD_OUTPUT = "bad-output"
    BAD_EXIT_CODE = "bad-exit-code"
    SANITIZER_ERROR = "sanitizer-error"  # strict mode only; not in upstream


@dataclass
class CrashTestOutcome:
    name: str
    passed: bool
    duration: float
    return_code: int | None = None
    failure: CrashTestFailure | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "duration": round(self.duration, 3),
            "return_code": self.return_code,
            "failure": self.failure.value if self.failure else None,
        }


def judge_crash_test(
    result: CommandResult,
    *,
    expected_exit_code: int | None,
    bad_output: str | None,
    strict: bool = False,
    name: str = "crash",
) -> CrashTestOutcome:
    failure: CrashTestFailure | None = None
    stdout, stderr = result.stdout or "", result.stderr or ""

    if result.timed_out:
        failure = CrashTestFailure.TIMEOUT
    if bad_output and (bad_output in stdout or bad_output in stderr):
        failure = failure or CrashTestFailure.BAD_OUTPUT
    if expected_exit_code is not None and int(expected_exit_code) in (0, 1):
        if result.returncode != expected_exit_code:
            failure = failure or CrashTestFailure.BAD_EXIT_CODE
    if strict and any(s in stdout or s in stderr for s in SANITIZER_ERROR_STRINGS):
        failure = failure or CrashTestFailure.SANITIZER_ERROR

    return CrashTestOutcome(name, failure is None, result.duration, result.returncode, failure)


def lab_failure(result: CommandResult) -> str | None:
    """Why a command result says nothing about the program, or None if it is usable."""
    if result.timed_out:
        return None  # a timeout is a real (if inconclusive) program outcome
    if result.returncode is None:
        return "no exit code (lab did not answer)"
    if result.returncode in LAB_FAILURE_EXIT_CODES:
        return f"exit {result.returncode}: PoV could not be started"
    return None


def baseline_status(result: CommandResult, test: CrashTestOutcome) -> str:
    """crash | no_crash | timeout | error. Only "crash" confirms the vulnerability."""
    if lab_failure(result):
        return "error"
    if test.failure is CrashTestFailure.TIMEOUT:
        return "timeout"
    return "no_crash" if test.passed else "crash"


def outcome_from_test(test: CrashTestOutcome) -> ValidateOutcome:
    if test.passed:
        return ValidateOutcome.ACCEPT
    if test.failure is CrashTestFailure.TIMEOUT:
        return ValidateOutcome.TIMEOUT
    return ValidateOutcome.STILL_CRASHES
