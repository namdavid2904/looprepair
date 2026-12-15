"""Frozen shared schemas for control, lab, repair, and platform."""

from __future__ import annotations

import math
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

from looprepair.contracts.ids import assert_artifact_id

_MEASUREMENT_FIELDS = ("llm_calls", "wall_clock_seconds")


class ValidateOutcome(StrEnum):
    """Discrete validation outcomes returned by the lab adapter."""

    ACCEPT = "accept"
    COMPILE_FAIL = "compile_fail"
    STILL_CRASHES = "still_crashes"
    TIMEOUT = "timeout"
    ERROR = "error"


class Scenario(BaseModel):
    """One vulnerability scenario under repair."""

    project: str
    vul_id: str
    run_id: str
    bug_json: Path
    work_dir: Path

    @field_validator("project", "vul_id", "run_id")
    @classmethod
    def _artifact_ids(cls, value: str, info: ValidationInfo) -> str:
        return assert_artifact_id(value, field_name=info.field_name or "id")


class Candidate(BaseModel):
    """A generated or refined patch candidate for one attempt."""

    patched_function: str
    start_line: int | None = None
    end_line: int | None = None
    attempt: int = Field(ge=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AnalyzeResult(BaseModel):
    """Localization / taint analysis output (or skip reason)."""

    ok: bool
    skip_reason: str | None = None
    localization_path: Path | None = None
    taint_path: Path | None = None
    bug_type: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ValidateResult(BaseModel):
    """Outcome of applying a candidate and running the PoV / crash test."""

    outcome: ValidateOutcome
    message: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class GuideSignals(BaseModel):
    """Compact CWE / sink / taint signals used for ranking."""

    cwe: str | None = None
    sink: str | None = None
    taint_summary: str | None = None
    tsc: float | None = Field(default=None, ge=0.0, le=1.0)
    unique_taint_statements: int | None = Field(default=None, ge=0)
    total_statements: int | None = Field(default=None, ge=0)
    taint_log_lines: int | None = Field(default=None, ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_taint_scores(self) -> GuideSignals:
        unique = self.unique_taint_statements
        total = self.total_statements

        if (unique is None) != (total is None):
            raise ValueError(
                "unique_taint_statements and total_statements must be provided together"
            )

        if unique is not None and total is not None:
            if unique > total:
                raise ValueError("unique_taint_statements cannot exceed total_statements")
            if total == 0:
                raise ValueError("total_statements must be greater than zero")

            ratio = unique / total
            if self.tsc is not None and not math.isclose(
                self.tsc, ratio, rel_tol=1e-9, abs_tol=1e-9
            ):
                raise ValueError("tsc must match unique_taint_statements / total_statements")

        return self


class StageTiming(BaseModel):
    """Wall time for one named stage in the control-plane FSM."""

    stage: str
    seconds: float = Field(ge=0.0)


class RunReport(BaseModel):
    """Per-vulnerability run report under runs/<project>/<vul_id>/<run_id>/report.json."""

    schema_version: str = "2"
    project: str
    vul_id: str
    run_id: str
    experiment_id: str | None = None
    model_name: str | None = None
    config_fingerprint: str | None = None
    analysis_cache_hit: bool | None = None
    attempts: int = Field(ge=0)
    plausible: bool = False
    resumed: bool = False
    skip: str | None = None
    llm_calls: int = Field(default=0, ge=0)
    wall_clock_seconds: float = Field(default=0.0, ge=0.0)
    measured_fields: tuple[Literal["llm_calls", "wall_clock_seconds"], ...] | None = None
    timings: list[StageTiming] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    final_outcome: ValidateOutcome | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    def with_measurement_provenance(self) -> RunReport:
        """Attest to values explicitly set by the producer or restored from a report."""
        return self.model_copy(
            update={
                "schema_version": self.schema_version,
                "measured_fields": tuple(
                    name for name in _MEASUREMENT_FIELDS if name in self.model_fields_set
                ),
            }
        )

    def artifact_json(self) -> str:
        """Serialize a report while preserving the distinction between zero and unset."""
        # Global exclude_unset would drop timings and errors that callers append in place.
        return self.with_measurement_provenance().model_dump_json(
            exclude=set(_MEASUREMENT_FIELDS) - self.model_fields_set,
        )

    @staticmethod
    def normalize_wire_measurements(value: dict[str, Any]) -> dict[str, Any]:
        """Remove unattested defaults from serialized reports."""
        measured = value.get("measured_fields")
        normalized = value.copy()
        for name in _MEASUREMENT_FIELDS:
            if measured is None and value.get(name) == 0:
                # Legacy JSON included default zeros with no indication they were measured.
                normalized.pop(name, None)
            elif isinstance(measured, (list, tuple)) and name not in measured:
                normalized.pop(name, None)
        return normalized

    @model_validator(mode="before")
    @classmethod
    def preserve_wire_measurement_presence(cls, value: Any, info: ValidationInfo) -> Any:
        if info.mode == "json" and isinstance(value, dict):
            return cls.normalize_wire_measurements(value)
        return value

    @field_validator("project", "vul_id", "run_id")
    @classmethod
    def _artifact_ids(cls, value: str, info: ValidationInfo) -> str:
        return assert_artifact_id(value, field_name=info.field_name or "id")
