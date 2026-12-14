"""Pure policy helper tests."""

from __future__ import annotations

from looprepair.contracts.models import ValidateOutcome
from looprepair.control.policy import should_refine, should_stop_after_validate


def test_accept_stops_no_refine() -> None:
    assert should_refine(ValidateOutcome.ACCEPT, 1, 3) is False
    assert should_stop_after_validate(ValidateOutcome.ACCEPT, 1, 3) is True


def test_timeout_and_error_early_stop() -> None:
    for outcome in (ValidateOutcome.TIMEOUT, ValidateOutcome.ERROR):
        assert should_refine(outcome, 1, 3) is False
        assert should_stop_after_validate(outcome, 1, 3) is True


def test_compile_fail_and_still_crashes_refine_until_cap() -> None:
    assert should_refine(ValidateOutcome.COMPILE_FAIL, 1, 3) is True
    assert should_refine(ValidateOutcome.STILL_CRASHES, 2, 3) is True
    assert should_refine(ValidateOutcome.COMPILE_FAIL, 3, 3) is False
    assert should_stop_after_validate(ValidateOutcome.COMPILE_FAIL, 3, 3) is True
