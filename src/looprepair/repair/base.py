"""Repair adapter Protocol for generate and refine operations."""

from __future__ import annotations

from typing import Protocol

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    Scenario,
    ValidateResult,
)


class RepairAdapter(Protocol):
    """LLM generate / refine operations behind a stable interface."""

    def generate(
        self, scenario: Scenario, analyze: AnalyzeResult, *, attempt: int = 1
    ) -> Candidate:
        """Produce a patch candidate at the scheduled attempt, starting at one."""

    def refine(
        self,
        scenario: Scenario,
        analyze: AnalyzeResult,
        prev_candidate: Candidate,
        prev_validate: ValidateResult,
        guide: GuideSignals,
        *,
        attempt: int | None = None,
    ) -> Candidate:
        """Refine at a later scheduled attempt, defaulting to the prior attempt plus one."""
