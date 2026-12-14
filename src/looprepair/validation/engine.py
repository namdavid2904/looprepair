"""Validation engine: apply one candidate, rebuild, run the PoV, restore.

Implements the `validate` step of the LabAdapter protocol
(looprepair.lab.base) with the frozen contracts:

    engine = ValidationEngine(DockerRunner(), runs_root="runs")
    result = engine.validate(scenario, candidate)   # -> contracts.ValidateResult

The candidate is applied in one of two ways:
  * function mode (what the repair engine produces): `patched_function`
    replaces lines start_line..end_line (1-based, inclusive) of
    metadata["file"];
  * diff mode: metadata["diff"] holds unified-diff hunks for metadata["file"]
    (used to replay the paper's released patches).

Steps follow upstream Scenario.evaluate() (scenario.py). Differences that do
not change which patches count as plausible: the source file is backed up and
restored instead of reverse-patched, build and PoV have timeouts that are
enforced inside the container, and every outcome is saved as an artifact.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import posixpath
import re
import shlex
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from looprepair.contracts.models import Candidate, Scenario, ValidateOutcome, ValidateResult
from looprepair.validation.artifacts import ValidationArtifacts
from looprepair.validation.bug import BugSpec
from looprepair.validation.oracle import (
    CrashTestOutcome,
    judge_crash_test,
    outcome_from_test,
)
from looprepair.validation.runner import CommandResult, DockerRunner, Runner

VALIDATION_POLICY = "compile-and-all-original-povs"
SCRATCH = "/tmp/looprepair_validate"
_ID_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


class CandidateError(ValueError):
    """The candidate cannot be applied as given (bad lines, missing file, ...)."""


class ValidationEngine:
    def __init__(
        self,
        runner: Runner | None = None,
        *,
        runs_root: str = "runs",
        build_timeout_seconds: int = 900,
        test_timeout_seconds: int = 30,  # upstream exec.sh TEST_TIME_LIMIT default
        strict_sanitizer: bool = False,
    ) -> None:
        self.runner = runner or DockerRunner()
        self.store = ValidationArtifacts(runs_root)
        self.build_timeout = build_timeout_seconds
        self.test_timeout = test_timeout_seconds
        self.strict = strict_sanitizer
        self._bugs: dict[str, BugSpec] = {}

    # ------------------------------------------------------------------ bug info
    def bug(self, scenario: Scenario) -> BugSpec:
        key = str(scenario.bug_json)
        if key not in self._bugs:
            text = self._read(key)
            self._bugs[key] = BugSpec.from_json_text(text, key)
        return self._bugs[key]

    def prepare(self, scenario: Scenario) -> CommandResult:
        """Clean full rebuild, as upstream does once before validating a bug."""
        bug = self.bug(scenario)
        return self.runner.run(
            f"{bug.clean_command}; {bug.build_command}",
            cwd=bug.build_directory,
            env=bug.build_env(),
            timeout_seconds=self.build_timeout,
        )

    def baseline(self, scenario: Scenario, *, refresh: bool = False) -> dict[str, Any]:
        """Run the PoV on the unpatched build once per bug; it must FAIL.

        Call this after the lab rebuild and before the first candidate. The
        result is cached in baseline.json so resumed runs reuse it.
        """
        path = self.store.baseline_path(scenario.project, scenario.vul_id, scenario.run_id)
        cached = None if refresh else self.store.read_json(path)
        if cached is not None:
            return cached
        test = self._crash_test(self.bug(scenario), name="baseline")
        record = {
            "crash_confirmed": not test.passed,
            "test": test.to_dict(),
            "checked_at": datetime.now(UTC).isoformat(),
        }
        self.store.write_json(path, record)
        return record

    # ------------------------------------------------------------------ validate
    def validate(self, scenario: Scenario, candidate: Candidate) -> ValidateResult:
        meta: dict[str, Any] = {
            "attempt": candidate.attempt,
            "validation_policy": VALIDATION_POLICY,
            "applied": False,
            "compiled": False,
            "restored": True,
            "compile_seconds": 0.0,
            "test_seconds": 0.0,
            "tests": [],
            "all_original_povs_passed": False,
        }
        state: dict[str, Any] = {"logs": {}}
        # Decide the candidate's folder first, so every outcome (even a failure
        # before the patch is touched) leaves a validation.json behind.
        cid = _candidate_id(candidate)
        meta["candidate_id"] = cid
        cand_dir = self.store.candidate_dir(
            scenario.project, scenario.vul_id, scenario.run_id, candidate.attempt, cid
        )
        meta["validation"] = self.store.ref(cand_dir / "validation.json")
        try:
            outcome, message = self._run(scenario, candidate, meta, state, cand_dir)
        except CandidateError as exc:
            # upstream counts a patch that cannot be applied as a compile failure
            outcome, message = ValidateOutcome.COMPILE_FAIL, f"not applied: {exc}"
        except Exception as exc:  # lab problem: report it, never hide it
            outcome, message = ValidateOutcome.ERROR, f"{type(exc).__name__}: {exc}"
        finally:
            if meta["applied"]:
                target, backup = state["target"], state["backup"]
                restore = self.runner.run(
                    f"cp {shlex.quote(backup)} {shlex.quote(target)} && rm -f {shlex.quote(backup)}"
                )
                meta["restored"] = restore.returncode == 0
        if not meta["restored"]:
            message += " | RESTORE FAILED: source tree is dirty, restore /data from /data_bak"

        for key, text in state["logs"].items():
            meta[key] = self.store.write_text(cand_dir / f"{key[:-4]}.log", text)
        record = dict(
            meta, project=scenario.project, vul_id=scenario.vul_id, run_id=scenario.run_id
        )
        record.update(outcome=outcome.value, message=message)
        self.store.write_json(cand_dir / "validation.json", record)
        return ValidateResult(outcome=outcome, message=message, metadata=meta)

    def _run(
        self,
        scenario: Scenario,
        candidate: Candidate,
        meta: dict[str, Any],
        state: dict,
        cand_dir: Path,
    ) -> tuple[ValidateOutcome, str]:
        bug = self.bug(scenario)
        meta["baseline_crash_confirmed"] = bool(self.baseline(scenario)["crash_confirmed"])
        target = self._resolve(bug, candidate.metadata.get("file"))
        meta["file"] = target
        original = self._read(target)
        patched = self._patched_text(original, candidate, target)

        rel = posixpath.relpath(target, bug.source_directory)
        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        meta["patch_sha256"] = hashlib.sha256(diff.encode()).hexdigest()
        meta["patch"] = self.store.write_text(cand_dir / "patch.diff", diff)
        if not diff:
            raise CandidateError("candidate does not change the file")

        # 1. apply: back up the original, write the patched file
        backup = f"{target}.looprepair.bak"
        self._ok(self.runner.run(f"cp {shlex.quote(target)} {shlex.quote(backup)}"), "backup")
        state.update(target=target, backup=backup)
        meta["applied"] = True  # from here on `finally` restores the original
        self._ok(self.runner.run(f"cat > {shlex.quote(target)}", stdin=patched), "write")

        # 2. incremental rebuild
        build = self.runner.run(
            bug.build_command,
            cwd=bug.build_directory,
            env=bug.build_env(),
            timeout_seconds=self.build_timeout,
        )
        meta["compile_seconds"] = round(build.duration, 3)
        state["logs"]["build_log"] = _log(bug.build_command, build)
        if build.timed_out:
            return ValidateOutcome.TIMEOUT, f"build timed out ({self.build_timeout}s)"
        if build.returncode != 0:
            error_text = _tail(build.stderr or build.stdout)
            return ValidateOutcome.COMPILE_FAIL, f"build failed: {error_text}"
        meta["compiled"] = True

        # 3. crash test: all original PoVs (upstream runs --no-fuzzing, so one PoV)
        test, pov = self._crash_test_with_output(bug)
        meta["test_seconds"] = round(test.duration, 3)
        meta["tests"] = [test.to_dict()]
        meta["all_original_povs_passed"] = test.passed
        state["logs"]["pov_log"] = _log(bug.crash_command, pov)
        message = "PoV no longer crashes" if test.passed else f"PoV failed: {test.failure.value}"
        if not meta["baseline_crash_confirmed"]:
            message += " | WARNING: unpatched PoV does not crash, result not trustworthy"
        return outcome_from_test(test), message

    # ------------------------------------------------------------------ helpers
    def _patched_text(self, original: str, candidate: Candidate, target: str) -> str:
        diff = candidate.metadata.get("diff")
        if diff:
            return self._apply_diff(original, diff, target)
        start, end = candidate.start_line, candidate.end_line
        lines = original.splitlines(keepends=True)
        if start is None or end is None or not 1 <= start <= end <= len(lines):
            raise CandidateError(f"bad line range {start}..{end} for a {len(lines)}-line file")
        body = candidate.patched_function
        if body and not body.endswith("\n"):
            body += "\n"
        return "".join(lines[: start - 1]) + body + "".join(lines[end:])

    def _apply_diff(self, original: str, diff: str, target: str) -> str:
        name = hashlib.sha256((target + diff).encode()).hexdigest()[:16]
        work, patch_file = f"{SCRATCH}/{name}.src", f"{SCRATCH}/{name}.diff"
        body = diff if diff.endswith("\n") else diff + "\n"
        if not body.lstrip().startswith("---"):
            body = f"--- {target}\n+++ {target}\n{body}"
        self._ok(self.runner.run(f"mkdir -p {SCRATCH}"), "scratch")
        self._ok(self.runner.run(f"cat > {work}", stdin=original), "scratch")
        self._ok(self.runner.run(f"cat > {patch_file}", stdin=body), "scratch")
        res = self.runner.run(f"patch --batch --forward -u {work} {patch_file}")
        if res.returncode != 0:
            raise CandidateError("diff does not apply: " + _tail(res.stdout + res.stderr))
        return self._read(work)

    def _resolve(self, bug: BugSpec, file: str | None) -> str:
        if not file:
            raise CandidateError("candidate.metadata['file'] is required")
        if posixpath.isabs(file):
            return file
        if "/" in file:
            return posixpath.join(bug.source_directory, file)
        found = self.runner.run(
            f"find {shlex.quote(bug.source_directory)} -type f -name {shlex.quote(file)}"
        )
        matches = [line for line in found.stdout.splitlines() if line.strip()]
        if len(matches) != 1:
            raise CandidateError(
                f"expected one {file} under {bug.source_directory}, found {len(matches)}"
            )
        return matches[0]

    def _crash_test_with_output(self, bug: BugSpec) -> tuple[CrashTestOutcome, CommandResult]:
        pov = self.runner.run(
            bug.crash_command,
            cwd=bug.bug_dir,
            env=bug.test_env(),
            timeout_seconds=self.test_timeout,
        )
        test = judge_crash_test(
            pov,
            expected_exit_code=bug.expected_exit_code,
            bad_output=bug.bad_output,
            strict=self.strict,
        )
        return test, pov

    def _crash_test(self, bug: BugSpec, name: str) -> CrashTestOutcome:
        test, _ = self._crash_test_with_output(bug)
        test.name = name
        return test

    def _read(self, path: str) -> str:
        res = self.runner.run(f"cat {shlex.quote(path)}")
        if res.returncode != 0:
            raise FileNotFoundError(f"{path}: {res.stderr.strip()}")
        return res.stdout

    @staticmethod
    def _ok(res: CommandResult, what: str) -> None:
        if res.returncode != 0:
            raise OSError(f"{what} failed in the lab: {res.stderr.strip()}")


def _candidate_id(candidate: Candidate) -> str:
    """Repair's candidate_id if given (cleaned to one path segment), else a content hash.

    The folder is attempt_<N>/<candidate_id>, so the same id in two attempts
    never collides.
    """
    given = candidate.metadata.get("candidate_id")
    if given:
        cid = _ID_SAFE.sub("-", str(given)).strip("-_.")[:128]
        if cid:
            return cid
    content = json.dumps(
        {
            "patched_function": candidate.patched_function,
            "start_line": candidate.start_line,
            "end_line": candidate.end_line,
            "file": candidate.metadata.get("file"),
            "diff": candidate.metadata.get("diff"),
        },
        sort_keys=True,
    )
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def _log(command: str, res: CommandResult) -> str:
    return (
        f"$ {command}\n[exit {res.returncode}, timed_out={res.timed_out}]\n"
        f"--- stdout ---\n{res.stdout}\n--- stderr ---\n{res.stderr}\n"
    )


def _tail(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]
