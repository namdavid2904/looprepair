"""Atomic checkpoint store keyed by project / vul_id / run_id."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Literal, TypeVar

from pydantic import BaseModel, Field

from looprepair.contracts.ids import assert_artifact_id
from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    RunReport,
    ValidateResult,
)
from looprepair.control.errors import ArtifactError

T = TypeVar("T", bound=BaseModel)

LlmPhase = Literal["generate", "refine"]
LlmAttemptStatus = Literal["started", "completed", "failed"]


class LlmAttemptRecord(BaseModel):
    """Durable evidence that an LLM generate/refine was attempted for this run_id."""

    attempt: int = Field(ge=1)
    phase: LlmPhase
    status: LlmAttemptStatus


class LocationPredictRecord(BaseModel):
    """Per-attempt patch-hunk location prediction checkpoint (LLM #1)."""

    attempt: int = Field(ge=1)
    sequence: str = Field(min_length=1)
    context_id: str = Field(min_length=1)
    requested_features: dict[str, bool]
    vulnerable_hunks: list[dict] = Field(default_factory=list)
    usage: dict = Field(default_factory=dict)


def analysis_cache_key(project: str, vul_id: str, source_hash: str, config_fingerprint: str) -> str:
    project = assert_artifact_id(project, field_name="project")
    vul_id = assert_artifact_id(vul_id, field_name="vul_id")
    raw = f"{project}|{vul_id}|{source_hash}|{config_fingerprint}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_source_hash(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for path in sorted(paths, key=lambda p: str(p)):
        h.update(str(path).encode("utf-8"))
        h.update(b"\0")
        h.update(path.read_bytes())
    return h.hexdigest()


def _store_id(kind: str, value: str) -> str:
    try:
        return assert_artifact_id(value, field_name=kind)
    except ValueError as exc:
        raise ArtifactError(str(exc)) from exc


def _check_report_scope(report: RunReport, scope: tuple[str, str, str], path: Path) -> None:
    if (report.project, report.vul_id, report.run_id) != scope:
        raise ArtifactError(f"report identity does not match its artifact scope: {path}")


class ArtifactStore:
    def __init__(self, runs_dir: Path) -> None:
        self.runs_dir = runs_dir

    def run_dir(self, project: str, vul_id: str, run_id: str) -> Path:
        project = _store_id("project", project)
        vul_id = _store_id("vul_id", vul_id)
        run_id = _store_id("run_id", run_id)
        return self.runs_dir / project / vul_id / run_id

    def _atomic_write_text(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)

    def _read_model(self, path: Path, model_type: type[T]) -> T:
        if not path.is_file():
            raise ArtifactError(f"missing checkpoint: {path}")
        try:
            return model_type.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 — wrap as ArtifactError
            raise ArtifactError(f"corrupt checkpoint: {path}") from exc

    def save_analyze(self, project: str, vul_id: str, run_id: str, result: AnalyzeResult) -> Path:
        path = self.run_dir(project, vul_id, run_id) / "analyze.json"
        # An interrupted replacement must never leave the old key pointing at new analysis.
        path.with_name("cache_key.txt").unlink(missing_ok=True)
        self._atomic_write_text(path, result.model_dump_json())
        return path

    def has_analyze(self, project: str, vul_id: str, run_id: str) -> bool:
        return (self.run_dir(project, vul_id, run_id) / "analyze.json").is_file()

    def load_analyze(self, project: str, vul_id: str, run_id: str) -> AnalyzeResult:
        return self._read_model(
            self.run_dir(project, vul_id, run_id) / "analyze.json", AnalyzeResult
        )

    def save_candidate(self, project: str, vul_id: str, run_id: str, candidate: Candidate) -> Path:
        path = self.run_dir(project, vul_id, run_id) / f"candidate_attempt_{candidate.attempt}.json"
        self._atomic_write_text(path, candidate.model_dump_json())
        return path

    def load_candidate(self, project: str, vul_id: str, run_id: str, attempt: int) -> Candidate:
        path = self.run_dir(project, vul_id, run_id) / f"candidate_attempt_{attempt}.json"
        return self._read_model(path, Candidate)

    def save_validate(
        self,
        project: str,
        vul_id: str,
        run_id: str,
        attempt: int,
        result: ValidateResult,
    ) -> Path:
        path = self.run_dir(project, vul_id, run_id) / f"validate_attempt_{attempt}.json"
        self._atomic_write_text(path, result.model_dump_json())
        return path

    def load_validate(self, project: str, vul_id: str, run_id: str, attempt: int) -> ValidateResult:
        path = self.run_dir(project, vul_id, run_id) / f"validate_attempt_{attempt}.json"
        return self._read_model(path, ValidateResult)

    def save_report(self, project: str, vul_id: str, run_id: str, report: RunReport) -> Path:
        path = self.run_dir(project, vul_id, run_id) / "report.json"
        _check_report_scope(report, (project, vul_id, run_id), path)
        self._atomic_write_text(path, report.artifact_json())
        return path

    def load_report(self, project: str, vul_id: str, run_id: str) -> RunReport:
        path = self.run_dir(project, vul_id, run_id) / "report.json"
        report = self._read_model(path, RunReport)
        _check_report_scope(report, (project, vul_id, run_id), path)
        return report

    def _llm_attempt_path(self, project: str, vul_id: str, run_id: str, attempt: int) -> Path:
        return self.run_dir(project, vul_id, run_id) / f"llm_attempt_{attempt}.json"

    def begin_llm_attempt(
        self,
        project: str,
        vul_id: str,
        run_id: str,
        attempt: int,
        phase: LlmPhase,
    ) -> bool:
        """Persist a started LLM attempt before the provider call.

        Returns True when a new ledger row was written; False if one already exists
        for this attempt (idempotent resume / retry).
        """
        path = self._llm_attempt_path(project, vul_id, run_id, attempt)
        if path.is_file():
            # Validate existing row so corruption fails loud instead of being skipped.
            self._read_model(path, LlmAttemptRecord)
            return False
        record = LlmAttemptRecord(attempt=attempt, phase=phase, status="started")
        self._atomic_write_text(path, record.model_dump_json())
        return True

    def finish_llm_attempt(
        self,
        project: str,
        vul_id: str,
        run_id: str,
        attempt: int,
        status: LlmAttemptStatus,
    ) -> None:
        if status == "started":
            raise ArtifactError("finish_llm_attempt status must be completed or failed")
        path = self._llm_attempt_path(project, vul_id, run_id, attempt)
        record = self._read_model(path, LlmAttemptRecord)
        updated = record.model_copy(update={"status": status})
        self._atomic_write_text(path, updated.model_dump_json())

    def list_llm_attempts(self, project: str, vul_id: str, run_id: str) -> list[LlmAttemptRecord]:
        root = self.run_dir(project, vul_id, run_id)
        if not root.is_dir():
            return []
        records: list[LlmAttemptRecord] = []
        for path in root.glob("llm_attempt_*.json"):
            suffix = path.name.removeprefix("llm_attempt_").removesuffix(".json")
            try:
                int(suffix)
            except ValueError:
                continue
            records.append(self._read_model(path, LlmAttemptRecord))
        return sorted(records, key=lambda r: r.attempt)

    def count_llm_attempts(self, project: str, vul_id: str, run_id: str) -> int:
        return len(self.list_llm_attempts(project, vul_id, run_id))

    def clear_llm_attempts(self, project: str, vul_id: str, run_id: str) -> None:
        """Remove ledger rows for a deliberate fresh run (resume=False)."""
        root = self.run_dir(project, vul_id, run_id)
        if not root.is_dir():
            return
        for path in root.glob("llm_attempt_*.json"):
            suffix = path.name.removeprefix("llm_attempt_").removesuffix(".json")
            try:
                int(suffix)
            except ValueError:
                continue
            path.unlink()

    def _location_predict_path(
        self, project: str, vul_id: str, run_id: str, attempt: int
    ) -> Path:
        return self.run_dir(project, vul_id, run_id) / f"location_predict_attempt_{attempt}.json"

    def save_location_predict(
        self, project: str, vul_id: str, run_id: str, record: LocationPredictRecord
    ) -> Path:
        path = self._location_predict_path(project, vul_id, run_id, record.attempt)
        self._atomic_write_text(path, record.model_dump_json())
        return path

    def load_location_predict(
        self, project: str, vul_id: str, run_id: str, attempt: int
    ) -> LocationPredictRecord:
        return self._read_model(
            self._location_predict_path(project, vul_id, run_id, attempt),
            LocationPredictRecord,
        )

    def has_location_predict(self, project: str, vul_id: str, run_id: str, attempt: int) -> bool:
        return self._location_predict_path(project, vul_id, run_id, attempt).is_file()

    def clear_location_predicts(self, project: str, vul_id: str, run_id: str) -> None:
        """Remove predict checkpoints for a deliberate fresh run (resume=False)."""
        root = self.run_dir(project, vul_id, run_id)
        if not root.is_dir():
            return
        for path in root.glob("location_predict_attempt_*.json"):
            suffix = path.name.removeprefix("location_predict_attempt_").removesuffix(".json")
            try:
                int(suffix)
            except ValueError:
                continue
            path.unlink()

    def backfill_llm_attempts(
        self, project: str, vul_id: str, run_id: str, count: int
    ) -> None:
        """Materialize legacy report-only counts into ledger rows 1..count.

        Used when resume finds an attested llm_calls with an empty ledger so later
        calls can treat the ledger as the single source of truth.
        """
        if count < 0:
            raise ArtifactError(f"invalid llm backfill count: {count}")
        for attempt in range(1, count + 1):
            phase: LlmPhase = "generate" if attempt == 1 else "refine"
            if self.begin_llm_attempt(project, vul_id, run_id, attempt, phase):
                self.finish_llm_attempt(project, vul_id, run_id, attempt, "completed")


    def save_cache_key(self, project: str, vul_id: str, run_id: str, key: str) -> Path:
        path = self.run_dir(project, vul_id, run_id) / "cache_key.txt"
        self._atomic_write_text(path, key)
        return path

    def load_cache_key(self, project: str, vul_id: str, run_id: str) -> str:
        path = self.run_dir(project, vul_id, run_id) / "cache_key.txt"
        if not path.is_file():
            raise ArtifactError(f"missing checkpoint: {path}")
        return path.read_text(encoding="utf-8").strip()

    def cache_key_matches(self, project: str, vul_id: str, run_id: str, key: str) -> bool:
        try:
            return self.load_cache_key(project, vul_id, run_id) == key
        except ArtifactError:
            return False

    def has_candidate(self, project: str, vul_id: str, run_id: str, attempt: int) -> bool:
        path = self.run_dir(project, vul_id, run_id) / f"candidate_attempt_{attempt}.json"
        return path.is_file()

    def has_validate(self, project: str, vul_id: str, run_id: str, attempt: int) -> bool:
        path = self.run_dir(project, vul_id, run_id) / f"validate_attempt_{attempt}.json"
        return path.is_file()

    def completed_attempts(self, project: str, vul_id: str, run_id: str) -> list[int]:
        """Sorted attempt numbers with both candidate and validate checkpoints.

        Loads both files so corrupt JSON raises ArtifactError instead of being skipped.
        """
        root = self.run_dir(project, vul_id, run_id)
        if not root.is_dir():
            return []
        attempts: list[int] = []
        for path in root.glob("candidate_attempt_*.json"):
            suffix = path.name.removeprefix("candidate_attempt_").removesuffix(".json")
            try:
                attempt = int(suffix)
            except ValueError:
                continue
            if not self.has_validate(project, vul_id, run_id, attempt):
                continue
            self.load_candidate(project, vul_id, run_id, attempt)
            self.load_validate(project, vul_id, run_id, attempt)
            attempts.append(attempt)
        return sorted(attempts)
