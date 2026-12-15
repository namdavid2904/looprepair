"""Import existing run evidence and produce deterministic offline fixtures."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StringConstraints, field_validator, model_validator
from pydantic_core import PydanticCustomError

from looprepair.contracts.ids import assert_artifact_id
from looprepair.contracts.models import RunReport, ValidateOutcome
from looprepair.platform.experiments import (
    Conditions,
    Digest,
    Experiment,
    Features,
    GitSHA,
    Identifier,
    Plan,
    Record,
    Seconds,
    WorkItem,
)

ArtifactRef = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*$")
]
Count = Annotated[int, Field(strict=True, ge=0)]
Money = Annotated[int, Field(strict=True, ge=0, description="Millionths of a US dollar")]


class Status(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    BLOCKED = "blocked"
    SKIPPED = "skipped"
    PLANNED = "planned"


class CandidateEvidence(Record):
    candidate_id: Identifier
    attempt: int = Field(strict=True, ge=1)
    patch: ArtifactRef
    patch_sha256: Digest
    validation: ArtifactRef


class Recovery(Record):
    outcome: Literal["resumed", "restarted", "failed", "unsupported"]
    checkpoint: ArtifactRef | None = None
    interruption_stage: Identifier | None = None
    repeated_work: Count | None = None

    @model_validator(mode="after")
    def require_checkpoint(self) -> Recovery:
        if self.outcome == "resumed" and not (self.checkpoint and self.interruption_stage):
            raise ValueError("resume success requires a checkpoint and interruption stage")
        if self.outcome == "unsupported" and self.repeated_work is not None:
            raise ValueError("repeated work is unavailable for unsupported recovery")
        return self


class Usage(Record):
    actual_model: Identifier | None = None
    input_tokens: Count | None = None
    output_tokens: Count | None = None
    retries: Count | None = None
    estimated_cost_microdollars: Money | None = None


class Observation(Record):
    schema_version: Literal[1] = 1
    slot: ArtifactRef
    source_run_id: str
    origin: Literal["mock", "recorded"]
    git_commit: GitSHA
    runner: Literal["team", "upstream-untouched", "upstream-adapted"]
    adapter_revision: GitSHA | None = None
    conditions: Conditions
    effective_features: Features
    report: RunReport | None = None
    disposition: Literal["blocked", "skipped"] | None = None
    failure_category: Identifier | None = None
    started_at: AwareDatetime | None = None
    ended_at: AwareDatetime | None = None
    setup_seconds: Seconds | None = None
    timing_scope: Literal["case-excluding-setup"] | None = None
    baseline_crash_confirmed: bool | None = None
    all_original_povs_passed: bool | None = None
    additional_validation: Literal["passed", "failed", "not-run"] | None = None
    artifacts: tuple[ArtifactRef, ...] = ()
    candidates: tuple[CandidateEvidence, ...] = ()
    # True attests that every accepted candidate appears in candidates.
    candidate_list_complete: bool = False
    usage: Usage | None = None
    recovery: Recovery | None = None

    @field_validator("source_run_id")
    @classmethod
    def scoped_run_id(cls, value: str) -> str:
        return assert_artifact_id(value, field_name="source_run_id")

    @field_validator("report", mode="before")
    @classmethod
    def keep_evaluation_fields(cls, value: object) -> object:
        # Free-form upstream diagnostics and metadata remain in the source artifact.
        if isinstance(value, RunReport):
            value = value.with_measurement_provenance().model_dump(exclude_unset=True)
        if isinstance(value, dict):
            if "schema_version" not in value:
                raise PydanticCustomError(
                    "report_schema_missing", "report schema_version is missing"
                )
            if value["schema_version"] != "2":
                raise PydanticCustomError(
                    "report_schema_unsupported", "unsupported report schema_version; expected 2"
                )
            fields = {
                "schema_version",
                "project",
                "vul_id",
                "run_id",
                "experiment_id",
                "model_name",
                "config_fingerprint",
                "analysis_cache_hit",
                "attempts",
                "plausible",
                "resumed",
                "skip",
                "llm_calls",
                "wall_clock_seconds",
                "measured_fields",
                "final_outcome",
                "errors",
            }
            value = RunReport.normalize_wire_measurements(
                {key: item for key, item in value.items() if key in fields}
            )
            for field, redaction in (("skip", "source_report_skipped"), ("errors", ["redacted"])):
                if value.get(field):
                    value[field] = redaction
        return value

    @model_validator(mode="after")
    def validate_result(self) -> Observation:
        if (self.started_at is None) != (self.ended_at is None):
            raise ValueError("supply both timestamps or neither")
        if self.started_at and self.ended_at and self.ended_at < self.started_at:
            raise ValueError("end precedes start")
        if (self.runner == "upstream-adapted") != (self.adapter_revision is not None):
            raise ValueError("only adapted upstream evidence requires an adapter revision")
        if self.disposition and not self.failure_category:
            raise ValueError("blocked or skipped evidence requires a category")
        if self.report is None and not self.disposition:
            raise ValueError("supply a run report or a disposition")
        if self.report and (
            self.report.plausible != (self.report.final_outcome == ValidateOutcome.ACCEPT)
        ):
            raise ValueError("incompatible run report plausibility")
        if self.report and self.source_run_id != self.report.run_id:
            raise ValueError("source_run_id must match report.run_id")
        if (
            self.report
            and self.report.final_outcome == ValidateOutcome.STILL_CRASHES
            and self.all_original_povs_passed is True
        ):
            raise ValueError("crashing validation cannot attest that all PoVs passed")
        if (
            self.recovery
            and self.recovery.outcome == "resumed"
            and (self.report is None or not self.report.resumed or self.status != Status.COMPLETED)
        ):
            raise ValueError("successful recovery requires a completed, resumed run report")
        if self.report and self.report.plausible:
            if self.disposition or self.report.skip or self.report.attempts < 1:
                raise ValueError("an accepted result requires a completed validation attempt")
            if (
                self.baseline_crash_confirmed is not True
                or self.all_original_povs_passed is not True
            ):
                raise ValueError("accepted evidence requires failing baseline and all PoVs passed")
            if not self.artifacts:
                raise ValueError("acceptance requires a validation artifact reference")
        if (self.candidates or self.candidate_list_complete) and self.plausible is not True:
            raise ValueError("review candidates require a plausible case")
        if self.candidate_list_complete and not self.candidates:
            raise ValueError("a complete plausible case must have at least one review candidate")
        if len({item.candidate_id for item in self.candidates}) != len(self.candidates):
            raise ValueError("duplicate candidate identifier")
        if self.report and any(item.attempt > self.report.attempts for item in self.candidates):
            raise ValueError("candidate attempt exceeds run report")
        return self

    @property
    def status(self) -> Status:
        if self.disposition == "blocked":
            return Status.BLOCKED
        if self.disposition == "skipped" or (self.report and self.report.skip):
            return Status.SKIPPED
        if self.report is None:
            return Status.FAILED
        outcome = self.report.final_outcome
        if outcome == ValidateOutcome.TIMEOUT:
            return Status.TIMED_OUT
        if (
            self.report.attempts
            and self.baseline_crash_confirmed is True
            and outcome
            in {ValidateOutcome.ACCEPT, ValidateOutcome.COMPILE_FAIL, ValidateOutcome.STILL_CRASHES}
        ):
            return Status.COMPLETED
        return Status.FAILED

    @property
    def plausible(self) -> bool | None:
        return self.report.plausible if self.report and self.status == Status.COMPLETED else None

    @property
    def elapsed(self) -> float | None:
        if (
            self.report
            and self.timing_scope
            and "wall_clock_seconds" in self.report.model_fields_set
        ):
            return self.report.wall_clock_seconds
        return None

    @property
    def llm_calls(self) -> int | None:
        if self.report and "llm_calls" in self.report.model_fields_set:
            return self.report.llm_calls
        return None


def check_observation(plan: Plan, item: WorkItem, data: Observation, origin: str) -> None:
    if data.origin != origin or data.slot != item.key:
        raise ValueError("evidence origin or planned slot mismatch")
    if data.git_commit != plan.git_commit or data.conditions != plan.conditions:
        raise ValueError("implementation or experimental conditions mismatch")
    if data.effective_features != item.features:
        raise ValueError("effective ablation features mismatch")
    if (data.runner == "team") != (item.runner == "team"):
        raise ValueError("runner mismatch")
    if (
        data.usage
        and data.usage.actual_model
        and data.usage.actual_model != plan.conditions.model.model
    ):
        raise ValueError("actual model differs from pinned model")
    if data.recovery and item.trial != "recovery":
        raise ValueError("recovery evidence belongs to a recovery slot")
    if item.trial == "recovery" and not (data.disposition or data.recovery):
        raise ValueError("recovery trial needs recovery evidence")
    if (
        data.report
        and (data.report.resumed or data.report.analysis_cache_hit is True)
        and item.experiment == Experiment.RUNNERS
        and item.trial == "steady"
    ):
        raise ValueError(
            "steady runner comparison requires a fresh run without an analysis cache hit"
        )
    if data.report and data.report.attempts > (
        plan.conditions.max_iterations * plan.conditions.candidates_per_iteration
    ):
        raise ValueError("run report exceeds the planned candidate budget")
    if data.report:
        if (data.report.project, data.report.vul_id) != (item.case.project, item.case.case_id):
            raise ValueError("run report case mismatch")
        if data.report.run_id != data.source_run_id:
            raise ValueError("source_run_id must match report.run_id")
        if data.report.experiment_id not in (None, plan.run_id):
            raise ValueError("report experiment_id differs from the campaign")
        if data.report.model_name not in (None, plan.conditions.model.model):
            raise ValueError("report model_name differs from the planned model")


def mock_observation(plan: Plan, item: WorkItem) -> Observation:
    """Exercise report paths with deterministic synthetic data, independent of paper outcomes."""
    features = item.features
    fixture_stages = []
    if features.location_prediction:
        fixture_stages.append("location")
    if features.trace_ranking:
        fixture_stages.append("ranking")
    seed = sha256(f"fixture:{item.case.key}".encode()).digest()
    score = seed[0] + 1 + len(fixture_stages)
    outcome = (
        ValidateOutcome.ERROR
        if score % 9 == 0
        else ValidateOutcome.COMPILE_FAIL
        if score % 3 == 0
        else ValidateOutcome.ACCEPT
    )
    elapsed = 1 + seed[1] / 100 + (item.runner == "upstream")
    fingerprint = sha256(
        json.dumps(
            [plan.git_commit, plan.conditions.model_dump(mode="json"), features.model_dump()],
            sort_keys=True,
        ).encode()
    ).hexdigest()
    run_id = sha256(json.dumps([plan.run_id, item.key, fingerprint]).encode()).hexdigest()
    report = RunReport(
        schema_version="2",
        project=item.case.project,
        vul_id=item.case.case_id,
        run_id=run_id,
        experiment_id=plan.run_id,
        model_name=plan.conditions.model.model,
        config_fingerprint=fingerprint,
        analysis_cache_hit=False,
        attempts=1,
        plausible=outcome == ValidateOutcome.ACCEPT,
        final_outcome=outcome,
        wall_clock_seconds=elapsed,
        llm_calls=0,
        resumed=False,
    )
    recovery = None
    if item.trial == "recovery":
        recovery = (
            Recovery(
                outcome="resumed",
                checkpoint="fixture/checkpoint.json",
                interruption_stage="fixture_stage",
                repeated_work=0,
            )
            if item.runner == "team" and outcome != ValidateOutcome.ERROR
            else Recovery(outcome="failed", interruption_stage="fixture_stage")
            if item.runner == "team"
            else Recovery(outcome="unsupported")
        )
        report = report.model_copy(update={"resumed": recovery.outcome == "resumed"})
    stamp = datetime(2000, 1, 1, tzinfo=UTC)
    return Observation(
        slot=item.key,
        source_run_id=run_id,
        origin="mock",
        git_commit=plan.git_commit,
        runner="team" if item.runner == "team" else "upstream-untouched",
        conditions=plan.conditions,
        effective_features=features,
        report=report,
        started_at=stamp,
        ended_at=stamp,
        setup_seconds=0,
        timing_scope="case-excluding-setup",
        baseline_crash_confirmed=True,
        all_original_povs_passed=report.plausible,
        additional_validation="not-run",
        artifacts=tuple(["fixture/report.json", *(f"fixture/{s}.json" for s in fixture_stages)]),
        candidate_list_complete=report.plausible,
        candidates=(
            CandidateEvidence(
                candidate_id="fixture-candidate-1",
                attempt=1,
                patch="fixture/patch.diff",
                patch_sha256=sha256(f"fixture:{item.key}".encode()).hexdigest(),
                validation="fixture/report.json",
            ),
        )
        if report.plausible
        else (),
        usage=Usage(input_tokens=0, output_tokens=0, retries=0, estimated_cost_microdollars=0),
        recovery=recovery,
    )


def reference_agreement(item: WorkItem, observation: Observation | None, plan: Plan) -> str:
    if observation is None or observation.plausible is None:
        return "unavailable"
    reference = item.case.reference.get(f"looprepair_{plan.conditions.max_iterations}")
    if reference is None:
        return "reference-missing"
    published = reference.value != "none"
    return "agreement" if observation.plausible == published else "disagreement"
