"""Stage machine: rebuild → analyze → generate/validate/refine → report."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TypeVar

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
from looprepair.control.artifacts import ArtifactStore, analysis_cache_key
from looprepair.control.config import Settings
from looprepair.control.policy import should_refine, should_stop_after_validate
from looprepair.lab.base import LabAdapter
from looprepair.repair.base import RepairAdapter

T = TypeVar("T")


class Orchestrator:
    """Drive one scenario through lab/repair adapters with checkpoints."""

    def __init__(
        self,
        lab: LabAdapter,
        repair: RepairAdapter,
        store: ArtifactStore,
        settings: Settings,
    ) -> None:
        self.lab = lab
        self.repair = repair
        self.store = store
        self.settings = settings

    def run(
        self,
        scenario: Scenario,
        *,
        source_hash: str | None = None,
        resume: bool | None = None,
    ) -> RunReport:
        do_resume = self.settings.resume_by_default if resume is None else resume
        fingerprint = self.settings.config_fingerprint()
        report = RunReport(
            project=scenario.project,
            vul_id=scenario.vul_id,
            run_id=scenario.run_id,
            experiment_id=self.settings.experiment_id,
            model_name=self.settings.model_name,
            config_fingerprint=fingerprint,
            attempts=0,
            resumed=False,
            analysis_cache_hit=False,
        )
        wall_start = time.perf_counter()
        prior_wall = 0.0
        last_candidate: Candidate | None = None
        last_validate: ValidateResult | None = None

        try:
            if do_resume:
                prior_wall = self._seed_from_prior_report(scenario, report)

            self._timed(report, "rebuild", lambda: self.lab.rebuild(scenario))
            analyze, hit = self._analyze(scenario, source_hash, fingerprint, do_resume, report)
            report.analysis_cache_hit = hit

            start_attempt, pending, seed_cand, seed_val, terminal = self._resume_attempt_state(
                scenario, do_resume, report
            )

            if terminal:
                assert seed_val is not None
                report.attempts = start_attempt
                self._apply_final(report, seed_val)
                return self._finish(report, wall_start, scenario, prior_wall)

            attempt = start_attempt
            while attempt <= self.settings.max_attempts:
                if pending is not None:
                    candidate, validate = pending
                    pending = None
                    seed_cand, seed_val = None, None
                elif seed_cand is not None and seed_val is not None:
                    refined = self._refine_attempt(
                        scenario, analyze, seed_cand, seed_val, attempt, report
                    )
                    seed_cand, seed_val = None, None
                    if refined is None:
                        report.final_outcome = ValidateOutcome.ERROR
                        report.plausible = False
                        report.attempts = max(0, attempt - 1)
                        break
                    candidate, validate = refined
                elif attempt == 1:
                    candidate, validate = self._generate_attempt(
                        scenario, analyze, attempt, report
                    )
                else:
                    assert last_candidate is not None and last_validate is not None
                    refined = self._refine_attempt(
                        scenario, analyze, last_candidate, last_validate, attempt, report
                    )
                    if refined is None:
                        report.final_outcome = ValidateOutcome.ERROR
                        report.plausible = False
                        report.attempts = max(0, attempt - 1)
                        break
                    candidate, validate = refined

                last_candidate, last_validate = candidate, validate
                report.attempts = attempt
                self._apply_final(report, validate)
                if should_stop_after_validate(
                    validate.outcome, attempt, self.settings.max_attempts
                ):
                    break
                if not should_refine(validate.outcome, attempt, self.settings.max_attempts):
                    break
                attempt += 1

        except Exception as exc:  # noqa: BLE001 — batch-friendly: record and return
            report.errors.append(f"orchestrator: {type(exc).__name__}: {exc}")
            report.final_outcome = ValidateOutcome.ERROR
            report.plausible = False

        return self._finish(report, wall_start, scenario, prior_wall)

    def _seed_from_prior_report(self, scenario: Scenario, report: RunReport) -> float:
        """Load cumulative metrics from an existing report.json for this run_id.

        Missing report → start fresh. Corrupt report → raise ArtifactError (fail loud).
        """
        path = (
            self.store.run_dir(scenario.project, scenario.vul_id, scenario.run_id) / "report.json"
        )
        if not path.is_file():
            return 0.0
        prev = self.store.load_report(scenario.project, scenario.vul_id, scenario.run_id)
        report.llm_calls = prev.llm_calls
        report.timings = list(prev.timings)
        report.errors = list(prev.errors)
        return prev.wall_clock_seconds

    def _finish(
        self,
        report: RunReport,
        wall_start: float,
        scenario: Scenario,
        prior_wall: float,
    ) -> RunReport:
        process_seconds = time.perf_counter() - wall_start
        report.wall_clock_seconds = round(prior_wall + process_seconds, 6)
        self.store.save_report(scenario.project, scenario.vul_id, scenario.run_id, report)
        return report

    def _timed(self, report: RunReport, stage: str, fn: Callable[[], T]) -> T:
        start = time.perf_counter()
        try:
            return fn()
        finally:
            report.timings.append(
                StageTiming(stage=stage, seconds=round(time.perf_counter() - start, 6))
            )

    def _analyze(
        self,
        scenario: Scenario,
        source_hash: str | None,
        fingerprint: str,
        do_resume: bool,
        report: RunReport,
    ) -> tuple[AnalyzeResult, bool]:
        p, v, r = scenario.project, scenario.vul_id, scenario.run_id
        can_skip = (
            do_resume
            and source_hash is not None
            and self.store.has_analyze(p, v, r)
            and self.store.cache_key_matches(
                p, v, r, analysis_cache_key(p, v, source_hash, fingerprint)
            )
        )
        if can_skip:
            report.resumed = True
            result = self.store.load_analyze(p, v, r)
            report.timings.append(StageTiming(stage="analyze", seconds=0.0))
            return result, True

        result = self._timed(report, "analyze", lambda: self.lab.analyze(scenario))
        self.store.save_analyze(p, v, r, result)
        if source_hash is not None:
            self.store.save_cache_key(
                p, v, r, analysis_cache_key(p, v, source_hash, fingerprint)
            )
        return result, False

    def _resume_attempt_state(
        self,
        scenario: Scenario,
        do_resume: bool,
        report: RunReport,
    ) -> tuple[
        int,
        tuple[Candidate, ValidateResult] | None,
        Candidate | None,
        ValidateResult | None,
        bool,
    ]:
        """Return (start_attempt, pending, seed_cand, seed_val, terminal)."""
        if not do_resume:
            return 1, None, None, None, False

        p, v, r = scenario.project, scenario.vul_id, scenario.run_id
        completed = self.store.completed_attempts(p, v, r)
        next_k = (completed[-1] + 1) if completed else 1

        # Orphan candidate at next_k (any attempt): re-validate only — no new LLM call.
        if self.store.has_candidate(p, v, r, next_k) and not self.store.has_validate(
            p, v, r, next_k
        ):
            report.resumed = True
            candidate = self.store.load_candidate(p, v, r, next_k)

            def _revalidate() -> ValidateResult:
                result = self.lab.validate(scenario, candidate)
                self.store.save_validate(p, v, r, next_k, result)
                return result

            validate = self._timed(report, "validate", _revalidate)
            return next_k, (candidate, validate), None, None, False

        if not completed:
            return 1, None, None, None, False

        n = completed[-1]
        report.resumed = True
        candidate = self.store.load_candidate(p, v, r, n)
        validate = self.store.load_validate(p, v, r, n)
        if should_stop_after_validate(validate.outcome, n, self.settings.max_attempts):
            return n, None, candidate, validate, True
        return n + 1, None, candidate, validate, False

    def _generate_attempt(
        self,
        scenario: Scenario,
        analyze: AnalyzeResult,
        attempt: int,
        report: RunReport,
    ) -> tuple[Candidate, ValidateResult]:
        def _gen() -> Candidate:
            report.llm_calls += 1  # count attempted call (even if it raises)
            cand = self.repair.generate(scenario, analyze)
            if cand.attempt != attempt:
                cand = cand.model_copy(update={"attempt": attempt})
            self.store.save_candidate(
                scenario.project, scenario.vul_id, scenario.run_id, cand
            )
            return cand

        candidate = self._timed(report, "generate", _gen)
        return candidate, self._validate(scenario, candidate, report)

    def _refine_attempt(
        self,
        scenario: Scenario,
        analyze: AnalyzeResult,
        prev_candidate: Candidate,
        prev_validate: ValidateResult,
        attempt: int,
        report: RunReport,
    ) -> tuple[Candidate, ValidateResult] | None:
        def _guide() -> GuideSignals:
            return self.lab.analyze_for_guide(scenario, prev_candidate)

        try:
            guide = self._timed(report, "guide", _guide)
        except Exception as exc:  # noqa: BLE001 — do not refine blind
            report.errors.append(f"guide: {type(exc).__name__}: {exc}")
            return None

        def _ref() -> Candidate:
            report.llm_calls += 1  # count attempted call (even if it raises)
            cand = self.repair.refine(
                scenario, analyze, prev_candidate, prev_validate, guide
            )
            if cand.attempt != attempt:
                cand = cand.model_copy(update={"attempt": attempt})
            self.store.save_candidate(
                scenario.project, scenario.vul_id, scenario.run_id, cand
            )
            return cand

        candidate = self._timed(report, "refine", _ref)
        return candidate, self._validate(scenario, candidate, report)

    def _validate(
        self, scenario: Scenario, candidate: Candidate, report: RunReport
    ) -> ValidateResult:
        def _val() -> ValidateResult:
            result = self.lab.validate(scenario, candidate)
            self.store.save_validate(
                scenario.project,
                scenario.vul_id,
                scenario.run_id,
                candidate.attempt,
                result,
            )
            return result

        return self._timed(report, "validate", _val)

    @staticmethod
    def _apply_final(report: RunReport, validate: ValidateResult) -> None:
        report.final_outcome = validate.outcome
        report.plausible = validate.outcome == ValidateOutcome.ACCEPT
