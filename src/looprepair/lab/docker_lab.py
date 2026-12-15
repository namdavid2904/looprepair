"""`LabAdapter` backed by the LoopRepair Docker container.

Host side only: every command runs in the container through a `Runner` (PR #4's `DockerRunner`
fits, as does any fake with the same `run` signature, so tests need no Docker). Heavy lifting
is done by the scripts in `looprepair.lab.container`, copied into the container on first use.

    from looprepair.validation import DockerRunner, ValidationEngine   # PR #4
    runner = DockerRunner()
    lab = DockerLab(runner, validator=ValidationEngine(runner, runs_root="runs"))

Paths in `AnalyzeResult` are CONTAINER paths (durable lab handles); they are not copied out.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any, Protocol

from looprepair.contracts.models import (
    AnalyzeResult,
    Candidate,
    GuideSignals,
    Scenario,
    ValidateResult,
)
from looprepair.lab.ranking import signals_from_evidence

MARKER = "LABCTL_RESULT "
CONTAINER_DIR = Path(__file__).parent / "container"
TOOL_FILES = ("taint_evidence.py", "localization.py", "lab_ctl.py")


class LabError(RuntimeError):
    """The lab could not do what was asked (Docker down, tool crashed, no validator ...)."""


class Runner(Protocol):
    """Structural match for `looprepair.validation.runner.Runner` (PR #4)."""

    def run(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        stdin: str | None = None,
    ) -> Any: ...


class Validator(Protocol):
    """Structural match for the validation engine."""

    def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult: ...

    def mark_rebuilt(self, scenario: Scenario) -> None: ...


class DockerLab:
    def __init__(
        self,
        runner: Runner,
        validator: Validator | None = None,
        *,
        tools_dir: str = "/opt/looprepair_lab",
        python: str = "/root/miniconda3/envs/looprepair/bin/python",
        rebuild_timeout_seconds: int = 900,
        analysis_timeout_seconds: int = 3600,
        guide_timeout_seconds: int = 3600,
        analysis_minutes: int | None = None,
        restore_build: bool = True,
    ) -> None:
        if validator is None or not callable(getattr(validator, "mark_rebuilt", None)):
            raise TypeError("DockerLab requires a validator implementing mark_rebuilt(scenario)")

        self.runner = runner
        self.validator = validator
        self.tools_dir = tools_dir
        self.python = python
        self.rebuild_timeout = rebuild_timeout_seconds
        self.analysis_timeout = analysis_timeout_seconds
        self.guide_timeout = guide_timeout_seconds
        self.analysis_minutes = analysis_minutes
        self.restore_build = restore_build  # clean rebuild after each guide analysis
        self._tools_ready = False

    # ------------------------------------------------------------------ tools
    def install_tools(self) -> None:
        """Copy the container-side scripts into the container (idempotent)."""
        for name in TOOL_FILES:
            text = (CONTAINER_DIR / name).read_text(encoding="utf-8")
            target = f"{self.tools_dir}/{name}"
            res = self.runner.run(
                f"mkdir -p {shlex.quote(self.tools_dir)} && cat > {shlex.quote(target)}",
                stdin=text,
                timeout_seconds=60,
            )
            if res.returncode != 0:
                raise LabError(f"could not install {name}: {str(res.stderr).strip()}")
        self._tools_ready = True

    def _ctl(self, args: str, *, stdin: str | None = None, timeout: int) -> dict[str, Any] | None:
        """Run lab_ctl.py; None means the command timed out."""
        if not self._tools_ready:
            self.install_tools()
        script = shlex.quote(f"{self.tools_dir}/lab_ctl.py")
        res = self.runner.run(
            f"{shlex.quote(self.python)} {script} {args}", stdin=stdin, timeout_seconds=timeout
        )
        if getattr(res, "timed_out", False):
            return None
        for line in reversed(str(res.stdout).splitlines()):
            if line.startswith(MARKER):
                return json.loads(line[len(MARKER) :])
        tail = (str(res.stderr) or str(res.stdout)).strip()[-500:]
        raise LabError(f"lab_ctl returned no result (rc={res.returncode}): {tail}")

    def _minutes(self) -> str:
        return f" --minutes {self.analysis_minutes}" if self.analysis_minutes else ""

    # ------------------------------------------------------------- LabAdapter
    def rebuild(self, scenario: Scenario) -> None:
        result = self._ctl(
            f"rebuild {shlex.quote(str(scenario.bug_json))}", timeout=self.rebuild_timeout
        )
        if result is None:
            raise LabError("rebuild timed out")
        if not result.get("ok"):
            raise LabError(f"rebuild failed: {result.get('error', 'unknown error')}")

        # The container rebuilt the unpatched source successfully.
        # Tell ValidationEngine that its baseline is safe to evaluate.
        self.validator.mark_rebuilt(scenario)

    def analyze(self, scenario: Scenario) -> AnalyzeResult:
        result = self._ctl(
            f"analyze {shlex.quote(str(scenario.bug_json))}{self._minutes()}",
            timeout=self.analysis_timeout,
        )
        if result is None:
            return AnalyzeResult(ok=False, skip_reason="analysis timed out")
        if not result.get("ok"):
            return AnalyzeResult(ok=False, skip_reason=result.get("skip_reason", "analysis failed"))
        evidence = result["evidence"]
        metadata: dict[str, Any] = {
            "analysis_dir": result["analysis_dir"],
            "analysis_path": result["analysis_path"],
            "guide_baseline": signals_from_evidence(evidence).model_dump(mode="json"),
        }
        locations = result.get("vulnerable_locations")
        if isinstance(locations, list):
            metadata["vulnerable_locations"] = locations
        return AnalyzeResult(
            ok=True,
            localization_path=Path(result["localization_path"]),
            taint_path=Path(result["taint_path"]) if result.get("taint_path") else None,
            bug_type=result.get("bug_type") or None,
            metadata=metadata,
        )

    def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
        if self.validator is None:
            raise LabError("DockerLab.validate needs a validator (PR #4 ValidationEngine)")
        return self.validator.validate(scenario, candidate)

    def _recover_interrupted_guide(self, scenario: Scenario) -> None:
        """Ask the container to restore source and analysis state after interruption."""
        result = self._ctl(
            f"recover {shlex.quote(str(scenario.bug_json))}",
            timeout=60,
        )
        if result is None:
            raise LabError("guide recovery command timed out")
        if not result.get("ok"):
            raise LabError(f"guide recovery failed: {result.get('error', 'unknown error')}")

    def analyze_for_guide(self, scenario: Scenario, candidate: Candidate) -> GuideSignals:
        file = candidate.metadata.get("file")
        diff = candidate.metadata.get("diff")
        if not file or (not diff and (candidate.start_line is None or candidate.end_line is None)):
            raise LabError(
                "analyze_for_guide needs metadata['file'] plus metadata['diff'] or line range"
            )

        request: dict[str, Any] = {
            "file": file,
            "start_line": candidate.start_line,
            "end_line": candidate.end_line,
            "patched_function": candidate.patched_function,
            "attempt": candidate.attempt,
        }
        if diff:
            request["diff"] = diff

        payload = json.dumps(request)

        try:
            result = self._ctl(
                f"guide {shlex.quote(str(scenario.bug_json))}{self._minutes()}",
                stdin=payload,
                timeout=self.guide_timeout,
            )
        except Exception:
            # A missing result can mean the container process was interrupted.
            self._recover_interrupted_guide(scenario)
            if self.restore_build:
                self._rebuild_baseline(scenario)
            raise

        if result is None:
            try:
                self._recover_interrupted_guide(scenario)
            except LabError as recovery_error:
                raise LabError(
                    f"guide analysis timed out; recovery failed: {recovery_error}"
                ) from recovery_error

            if self.restore_build:
                self._rebuild_baseline(scenario)
            raise LabError("guide analysis timed out")

        if not result.get("ok"):
            if self.restore_build:
                self._rebuild_baseline(scenario)
            stage = result.get("stage", "unknown")
            error = result.get("error", "guide analysis failed")
            raise LabError(f"guide analysis failed at {stage}: {error}")

        if self.restore_build:
            self._rebuild_baseline(scenario)

        return signals_from_evidence(result["evidence"])

    def _rebuild_baseline(self, scenario: Scenario) -> None:
        """Source is already restored by lab_ctl; rebuild so binaries match it again."""
        prepare = getattr(self.validator, "prepare", None)
        if prepare is None:
            raise LabError("restore_build needs a validator with prepare() (PR #4 engine)")
        res = prepare(scenario)
        if getattr(res, "timed_out", False) or res.returncode != 0:
            raise LabError(f"baseline rebuild after guide failed: {str(res.stderr)[-500:]}")
