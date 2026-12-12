"""Repair adapter Protocol for generate and refine operations."""

from __future__ import annotations

from typing import Protocol

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    Scenario,
    ValidateResult,
)


class RepairAdapter(Protocol):
    """LLM generate / refine operations behind a stable interface."""

    def generate(self, scenario: Scenario, analyze: AnalyzeResult) -> Candidate:
        """Produce the first patch candidate for this scenario."""

    def refine(
        self,
        scenario: Scenario,
        analyze: AnalyzeResult,
        prev_candidate: Candidate,
        prev_validate: ValidateResult,
    ) -> Candidate:
        """Produce a refined candidate after a non-accept validation."""
