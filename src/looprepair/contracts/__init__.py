"""Shared schemas exchanged across packages. Treat as a stable API."""

from looprepair.contracts.ids import assert_artifact_id
from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    RunReport,
    Scenario,
    StageTiming,
    ValidateOutcome,
    ValidateResult,
)

__all__ = [
    "AnalyzeResult",
    "Candidate",
    "GuideSignals",
    "RunReport",
    "Scenario",
    "StageTiming",
    "ValidateOutcome",
    "ValidateResult",
    "assert_artifact_id",
]
