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
from looprepair.control.artifacts import ArtifactStore, LlmPhase, analysis_cache_key
from looprepair.control.config import Settings
from looprepair.control.errors import ArtifactError
from looprepair.control.measurements import reconcile_llm_calls
from looprepair.control.policy import should_refine, should_stop_after_validate
from looprepair.control.predict_checkpoint import StorePredictCheckpoint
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
        prior_wall: float | None = 0.0
        last_candidate: Candidate | None = None
        last_validate: ValidateResult | None = None

        try:
            if do_resume:
                prior_wall = self._seed_measurements(scenario, report)
            else:
                self.store.clear_llm_attempts(scenario.project, scenario.vul_id, scenario.run_id)
                self.store.clear_location_predicts(
                    scenario.project, scenario.vul_id, scenario.run_id
                )
        except ArtifactError as exc:
            # Keep prior report.json / corrupt bytes on disk so the next resume
            # still fails loud instead of healing by overwrite.
            report.errors.append(f"orchestrator: {type(exc).__name__}: {exc}")
            report.final_outcome = ValidateOutcome.ERROR
            report.plausible = False
            report.wall_clock_seconds = round(time.perf_counter() - wall_start, 6)
            return report

        try:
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
                    candidate, validate = self._generate_attempt(scenario, analyze, attempt, report)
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

    def _seed_measurements(self, scenario: Scenario, report: RunReport) -> float | None:
        """Seed cumulative metrics from attested report + LLM attempt ledger.

        Missing report is fine. Corrupt report/ledger → ArtifactError (fail loud).
        Unmeasured legacy zeros are not copied. Report ahead of ledger fails loud.
        Checkpointed work without an elapsed measurement has an unknown wall-clock total.
        """
        p, v, r = scenario.project, scenario.vul_id, scenario.run_id
        path = self.store.run_dir(p, v, r) / "report.json"
        attested: int | None = None
        prior_wall = None
        ledger_count = self.store.count_llm_attempts(p, v, r)
        if path.is_file():
            prev = self.store.load_report(p, v, r)
            if (
                prev.config_fingerprint is not None
                and prev.config_fingerprint != report.config_fingerprint
            ):
                raise ArtifactError(
                    "resume configuration differs from the saved report; use a new run_id"
                )
            if "llm_calls" in prev.model_fields_set:
                attested = prev.llm_calls
            if "wall_clock_seconds" in prev.model_fields_set:
                prior_wall = prev.wall_clock_seconds
            report.timings = list(prev.timings)
            report.errors = list(prev.errors)
        elif not (
            ledger_count or self.store.has_analyze(p, v, r) or self.store.has_candidate(p, v, r, 1)
        ):
            prior_wall = 0.0  # No checkpointed work preceded this process.
        reconciled = reconcile_llm_calls(attested=attested, ledger_count=ledger_count)
        if reconciled is not None:
            report.llm_calls = reconciled
            if ledger_count == 0 and reconciled > 0:
                # Promote legacy report-only counts into the ledger.
                self.store.backfill_llm_attempts(p, v, r, reconciled)
        return prior_wall

    def _finish(
        self,
        report: RunReport,
        wall_start: float,
        scenario: Scenario,
        prior_wall: float | None,
    ) -> RunReport:
        if prior_wall is not None:
            process_seconds = time.perf_counter() - wall_start
            report.wall_clock_seconds = round(prior_wall + process_seconds, 6)
        self.store.save_report(scenario.project, scenario.vul_id, scenario.run_id, report)
        return report

    def _record_llm_call(
        self,
        scenario: Scenario,
        attempt: int,
        phase: LlmPhase,
        report: RunReport,
    ) -> None:
        """Append ledger evidence before the provider call; set llm_calls from ledger."""
        p, v, r = scenario.project, scenario.vul_id, scenario.run_id
        self.store.begin_llm_attempt(p, v, r, attempt, phase)
        report.llm_calls = self.store.count_llm_attempts(p, v, r)

    def _finish_llm_call(self, scenario: Scenario, attempt: int, *, ok: bool) -> None:
        self.store.finish_llm_attempt(
            scenario.project,
            scenario.vul_id,
            scenario.run_id,
            attempt,
            "completed" if ok else "failed",
        )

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
            self.store.save_cache_key(p, v, r, analysis_cache_key(p, v, source_hash, fingerprint))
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

    def _bind_predict_checkpoint(self, scenario: Scenario) -> None:
        binder = getattr(self.repair, "bind_predict_checkpoint", None)
        if callable(binder):
            binder(StorePredictCheckpoint(self.store, scenario))

    def _generate_attempt(
        self,
        scenario: Scenario,
        analyze: AnalyzeResult,
        attempt: int,
        report: RunReport,
    ) -> tuple[Candidate, ValidateResult]:
        def _gen() -> Candidate:
            self._bind_predict_checkpoint(scenario)
            self._record_llm_call(scenario, attempt, "generate", report)
            try:
                cand = self.repair.generate(scenario, analyze, attempt=attempt)
            except Exception:
                self._finish_llm_call(scenario, attempt, ok=False)
                raise
            self._finish_llm_call(scenario, attempt, ok=True)
            if cand.attempt != attempt:
                cand = cand.model_copy(update={"attempt": attempt})
            self.store.save_candidate(scenario.project, scenario.vul_id, scenario.run_id, cand)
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
            self._bind_predict_checkpoint(scenario)
            self._record_llm_call(scenario, attempt, "refine", report)
            try:
                cand = self.repair.refine(
                    scenario,
                    analyze,
                    prev_candidate,
                    prev_validate,
                    guide,
                    attempt=attempt,
                )
            except Exception:
                self._finish_llm_call(scenario, attempt, ok=False)
                raise
            self._finish_llm_call(scenario, attempt, ok=True)
            if cand.attempt != attempt:
                cand = cand.model_copy(update={"attempt": attempt})
            self.store.save_candidate(scenario.project, scenario.vul_id, scenario.run_id, cand)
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
        # Live `errors` drive CLI/batch failure. A completed non-ERROR outcome
        # supersedes exception strings seeded from an earlier failed resume.
        if validate.outcome != ValidateOutcome.ERROR:
            report.errors = []
