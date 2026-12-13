"""Lab adapter Protocol for rebuild, analyze, and validate operations."""

from __future__ import annotations

from typing import Protocol

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    Scenario,
    ValidateResult,
)


class LabAdapter(Protocol):
    """Docker / KLEE / PoV operations behind a stable interface."""

    def rebuild(self, scenario: Scenario) -> None:
        """Rebuild the project worktree for this scenario."""

    def analyze(self, scenario: Scenario) -> AnalyzeResult:
        """Run localization / taint analysis for the scenario."""

    def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
        """Apply candidate and run the crash / PoV check."""

    def analyze_for_guide(
        self, scenario: Scenario, candidate: Candidate
    ) -> GuideSignals:
        """Gather compact CWE / sink / taint signals used for ranking."""
