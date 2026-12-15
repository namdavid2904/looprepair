"""Pure stop / refine decisions for the repair loop."""

from __future__ import annotations

from looprepair.contracts.models import ValidateOutcome


def should_refine(outcome: ValidateOutcome, attempt: int, max_attempts: int) -> bool:
    """True when another generate/refine cycle should run after this validate."""
    if outcome in (
        ValidateOutcome.ACCEPT,
        ValidateOutcome.TIMEOUT,
        ValidateOutcome.ERROR,
    ):
        return False
    return attempt < max_attempts


def should_stop_after_validate(
    outcome: ValidateOutcome, attempt: int, max_attempts: int
) -> bool:
    """True when the attempt loop should end after this validate."""
    return not should_refine(outcome, attempt, max_attempts)
