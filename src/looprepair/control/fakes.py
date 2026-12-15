"""Deterministic lab/repair stand-ins for CLI smoke and offline tests (no Docker / LLM)."""

from __future__ import annotations

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    Scenario,
    ValidateOutcome,
    ValidateResult,
)


class FakeLab:
    def __init__(
        self,
        validate_outcomes: list[ValidateOutcome] | None = None,
        *,
        guide_error: Exception | None = None,
    ) -> None:
        self.validate_outcomes = list(validate_outcomes or [ValidateOutcome.ACCEPT])
        self.guide_error = guide_error
        self.rebuild_calls = 0
        self.analyze_calls = 0
        self.validate_calls = 0
        self.guide_calls = 0

    def rebuild(self, scenario: Scenario) -> None:
        self.rebuild_calls += 1

    def analyze(self, scenario: Scenario) -> AnalyzeResult:
        self.analyze_calls += 1
        return AnalyzeResult(ok=True, bug_type="test")

    def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
        self.validate_calls += 1
        idx = min(candidate.attempt - 1, len(self.validate_outcomes) - 1)
        return ValidateResult(outcome=self.validate_outcomes[idx])

    def analyze_for_guide(self, scenario: Scenario, candidate: Candidate) -> GuideSignals:
        self.guide_calls += 1
        if self.guide_error is not None:
            raise self.guide_error
        return GuideSignals(cwe="CWE-119", sink="memcpy")


class FakeRepair:
    def __init__(self) -> None:
        self.generate_calls = 0
        self.refine_calls = 0
        self.last_guide: GuideSignals | None = None

    def generate(
        self, scenario: Scenario, analyze: AnalyzeResult, *, attempt: int = 1
    ) -> Candidate:
        self.generate_calls += 1
        return Candidate(patched_function=f"patch-{attempt}", attempt=attempt)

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
        self.refine_calls += 1
        self.last_guide = guide
        nxt = prev_candidate.attempt + 1 if attempt is None else attempt
        return Candidate(patched_function=f"patch-{nxt}", attempt=nxt)