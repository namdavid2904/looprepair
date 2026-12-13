"""Frozen shared schemas for control, lab, repair, and platform."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationInfo, field_validator

from looprepair.contracts.ids import assert_artifact_id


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
    """Compact ranking signals from lab (no raw taint logs)."""

    cwe: str | None = None
    sink: str | None = None
    taint_summary: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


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
    timings: list[StageTiming] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    final_outcome: ValidateOutcome | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("project", "vul_id", "run_id")
    @classmethod
    def _artifact_ids(cls, value: str, info: ValidationInfo) -> str:
        return assert_artifact_id(value, field_name=info.field_name or "id")
