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
    baseline_status,
    judge_crash_test,
    lab_failure,
    outcome_from_test,
)
from looprepair.validation.runner import CommandResult, DockerRunner, Runner

VALIDATION_POLICY = "compile-and-all-original-povs"
SCRATCH = "/tmp/looprepair_validate"
_ID_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


class CandidateError(ValueError):
    """The candidate cannot be applied as given (bad lines, missing file, ...)."""


class BaselineNotReady(RuntimeError):
    """baseline() was asked to run the PoV on a build that may still be patched."""


class InvalidBaseline(RuntimeError):
    """The unpatched PoV did not crash (or could not be run): no evidence is valid."""


class Contaminated(RuntimeError):
    """A previous restore failed, so the source tree may still hold a patch."""


class ValidationEngine:
    def __init__(
        self,
        runner: Runner | None = None,
        *,
        runs_root: str = "runs",
        build_timeout_seconds: int = 900,
        test_timeout_seconds: int = 30,  # upstream exec.sh TEST_TIME_LIMIT default
        strict_sanitizer: bool = False,
        config_fingerprint: str | None = None,
    ) -> None:
        self.runner = runner or DockerRunner()
        self.store = ValidationArtifacts(runs_root)
        self.build_timeout = build_timeout_seconds
        self.test_timeout = test_timeout_seconds
        self.strict = strict_sanitizer
        self.config_fingerprint = config_fingerprint  # e.g. RunReport.config_fingerprint
        self._bugs: dict[str, BugSpec] = {}
        # bug.json paths whose binary is known to be a clean, unpatched build
        self._clean_build: set[str] = set()
        # bug.json paths whose source tree failed to restore: no more candidates
        self._contaminated: set[str] = set()

    # ------------------------------------------------------------------ bug info
    def bug(self, scenario: Scenario) -> BugSpec:
        key = str(scenario.bug_json)
        if key not in self._bugs:
            text = self._read(key)
            self._bugs[key] = BugSpec.from_json_text(text, key)
        return self._bugs[key]

    def needs_full_rebuild(self, scenario: Scenario) -> bool:
        """Upstream Scenario.validate() rebuilds first when either flag is set."""
        bug = self.bug(scenario)
        return bool(bug.sanitizer_flags or bug.rebuild_for_validation)

    def prepare(self, scenario: Scenario, *, prebuild: bool = False) -> CommandResult:
        """Clean full rebuild, as upstream does once before validating a bug.

        Matches upstream rebuild(clean=True, prebuild=False): a failing clean is
        ignored, and the prebuild (configure) step only runs when asked, because
        upstream runs it during setup/analysis, not before validation.
        """
        bug = self.bug(scenario)
        steps = f"{bug.prebuild_command} && " if prebuild else ""
        result = self.runner.run(
            f"{bug.clean_command}; {steps}{bug.build_command}",
            cwd=bug.build_directory,
            env=bug.build_env(),
            timeout_seconds=self.build_timeout,
        )
        if result.returncode == 0 and not result.timed_out:
            self.mark_rebuilt(scenario)
        return result

    def mark_rebuilt(self, scenario: Scenario) -> None:
        """Tell the engine the lab just rebuilt this bug from unpatched source.

        Call it after LabAdapter.rebuild() when you do not use prepare().
        """
        self._clean_build.add(str(scenario.bug_json))

    def fingerprint(self, scenario: Scenario) -> str:
        """Everything that decides a baseline result; a cached baseline is reused only
        when it matches, so different configs or ablation runs never share one."""
        bug = self.bug(scenario)
        settings = {
            "bug_json_sha256": hashlib.sha256(
                self._read(str(scenario.bug_json)).encode()
            ).hexdigest(),
            "crash_command": bug.crash_command,
            "build_env": bug.build_env(),
            "test_env": bug.test_env(),
            "build_timeout": self.build_timeout,
            "test_timeout": self.test_timeout,
            "strict_sanitizer": self.strict,
            "policy": VALIDATION_POLICY,
            "config_fingerprint": self.config_fingerprint,
        }
        return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()

    def baseline(self, scenario: Scenario, *, refresh: bool = False) -> dict[str, Any]:
        """Run the PoV on the unpatched build once per run; it must crash.

        status is crash | no_crash | timeout | error, and only "crash" confirms
        the vulnerability. Timeouts and lab errors are never cached, so the next
        call tries again.

        Needs a clean build first (prepare() or mark_rebuilt()): validate()
        restores the source but does not rebuild, so after a candidate the
        binary may still be patched. The result is cached per run in
        runs/<p>/<v>/<run_id>/validation/baseline.json together with the config
        fingerprint, and reused only when the fingerprint matches.
        """
        path = self.store.baseline_path(scenario.project, scenario.vul_id, scenario.run_id)
        fingerprint = self.fingerprint(scenario)
        cached = None if refresh else self.store.read_json(path)
        if (
            cached is not None
            and cached.get("fingerprint") == fingerprint
            and cached.get("status") in ("crash", "no_crash")
        ):
            return cached
        if str(scenario.bug_json) not in self._clean_build:
            raise BaselineNotReady(
                "no clean build for this bug: call prepare(), or mark_rebuilt() after "
                "lab.rebuild(), before the first baseline/validate of a run"
            )
        test, pov = self._crash_test_with_output(self.bug(scenario))
        test.name = "baseline"
        status = baseline_status(pov, test)
        record = {
            "status": status,
            "crash_confirmed": status == "crash",
            "fingerprint": fingerprint,
            "test": test.to_dict(),
            "lab_failure": lab_failure(pov),
            "checked_at": datetime.now(UTC).isoformat(),
        }
        self.store.write_json(path, record)
        return record

    # -------------------------------------------------------------- contamination
    def is_contaminated(self, scenario: Scenario) -> bool:
        return str(scenario.bug_json) in self._contaminated or self._marker(scenario).exists()

    def clear_contamination(self, scenario: Scenario) -> None:
        """Call after restoring /data from /data_bak. A clean rebuild is still needed."""
        self._contaminated.discard(str(scenario.bug_json))
        self._marker(scenario).unlink(missing_ok=True)
        self._clean_build.discard(str(scenario.bug_json))

    def _marker(self, scenario: Scenario) -> Path:
        run = self.store.validation_dir(scenario.project, scenario.vul_id, scenario.run_id)
        return run / "contaminated.json"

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
        except (InvalidBaseline, Contaminated, BaselineNotReady) as exc:
            outcome, message = ValidateOutcome.ERROR, str(exc)
        except Exception as exc:  # lab problem: report it, never hide it
            outcome, message = ValidateOutcome.ERROR, f"{type(exc).__name__}: {exc}"
        finally:
            if meta["applied"]:
                target, backup = state["target"], state["backup"]
                try:
                    q_backup, q_target = shlex.quote(backup), shlex.quote(target)
                    restore = self.runner.run(
                        f"cp {q_backup} {q_target} && cmp -s {q_backup} {q_target}"
                        f" && rm -f {q_backup}"
                    )
                    meta["restored"] = restore.returncode == 0
                except Exception as exc:  # container died mid-run: still write the record
                    meta["restored"] = False
                    state["restore_error"] = f"{type(exc).__name__}: {exc}"
        if not meta["restored"]:
            # The result cannot be trusted and later candidates would build on a
            # patched tree: invalidate this one and block the bug until cleaned up.
            meta["outcome_before_restore_failure"] = outcome.value
            outcome = ValidateOutcome.ERROR
            message += (
                " | RESTORE FAILED: source tree is dirty. Restore /data from /data_bak, "
                "then call clear_contamination() and rebuild before more candidates"
            )
            if state.get("restore_error"):
                message += f" ({state['restore_error']})"
            self._contaminated.add(str(scenario.bug_json))
            self.store.write_json(
                self._marker(scenario),
                {"file": state.get("target"), "candidate_id": cid, "attempt": candidate.attempt},
            )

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
        if self.is_contaminated(scenario):
            raise Contaminated(
                "source tree is contaminated by an earlier failed restore; restore /data, "
                "call clear_contamination() and rebuild first"
            )
        bug = self.bug(scenario)
        base = self.baseline(scenario)
        meta["baseline_status"] = base["status"]
        meta["validation_fingerprint"] = base["fingerprint"]
        meta["baseline_crash_confirmed"] = base["status"] == "crash"
        if base["status"] != "crash":
            raise InvalidBaseline(
                f"invalid baseline ({base['status']}): the unpatched PoV must crash before "
                "a candidate can be judged"
            )
        target = self._resolve(bug, candidate.metadata.get("file"))
        meta["file"] = target
        original = self._read(target)
        patched = self._patched_text(original, candidate, target)

        rel = posixpath.relpath(target, bug.source_directory)
        diff = "".join(
            difflib.unified_diff(
                _lines(original),
                _lines(patched),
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
        self._clean_build.discard(str(scenario.bug_json))  # the next build is a patched one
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
        problem = lab_failure(pov)
        if problem:
            meta["all_original_povs_passed"] = False
            return ValidateOutcome.ERROR, f"PoV did not run: {problem}"
        message = "PoV no longer crashes" if test.passed else f"PoV failed: {test.failure.value}"
        return outcome_from_test(test), message

    # ------------------------------------------------------------------ helpers
    def _patched_text(self, original: str, candidate: Candidate, target: str) -> str:
        diff = candidate.metadata.get("diff")
        if diff:
            return self._apply_diff(original, diff, target)
        start, end = candidate.start_line, candidate.end_line
        lines = _lines(original)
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
        """Container path of the file to patch; must stay inside the source directory."""
        if not file:
            raise CandidateError("candidate.metadata['file'] is required")
        source = posixpath.normpath(bug.source_directory)
        if posixpath.isabs(file):
            target = posixpath.normpath(file)
        elif "/" in file:
            target = posixpath.normpath(posixpath.join(source, file))
        else:
            found = self.runner.run(f"find {shlex.quote(source)} -type f -name {shlex.quote(file)}")
            matches = [line for line in found.stdout.split("\n") if line.strip()]
            if len(matches) != 1:
                raise CandidateError(f"expected one {file} under {source}, found {len(matches)}")
            target = posixpath.normpath(matches[0])
        if not target.startswith(source + "/"):
            raise CandidateError(f"{file} is outside the source directory {source}")
        return target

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


def _lines(text: str) -> list[str]:
    """Split on \\n only. str.splitlines() also splits on \\f and \\u2028, which
    would shift line numbers in C files that use form feeds (^L)."""
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _log(command: str, res: CommandResult) -> str:
    return (
        f"$ {command}\n[exit {res.returncode}, timed_out={res.timed_out}]\n"
        f"--- stdout ---\n{res.stdout}\n--- stderr ---\n{res.stderr}\n"
    )


def _tail(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]
