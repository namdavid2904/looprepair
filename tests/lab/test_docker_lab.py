"""DockerLab against a scripted fake runner: no Docker, no KLEE."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from looprepair.contracts.models import (
    Candidate,
    Scenario,
    ValidateOutcome,
    ValidateResult,
)
from looprepair.lab.base import LabAdapter
from looprepair.lab.docker_lab import MARKER, DockerLab, LabError
from looprepair.lab.ranking import signals_from_evidence

EVIDENCE = {
    "bug_type": "assertion error",
    "log_lines": 47828,
    "statements": 32,
    "total_statements": 379,
    "taint_log": "/data/x/analysis/klee-out-taint-0/taint.log",
    "sink": {"file": "/data/x/gif2tiff.c", "line": 355, "function": "readextension",
             "message": "ASSERTION FAIL: count >= 0", "text": "assert(count >= 0);"},
}  # fmt: skip


@dataclass
class Result:
    returncode: int | None = 0
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


class FakeRunner:
    def __init__(self, ctl_reply: dict | None = None, **overrides) -> None:
        self.calls: list[dict] = []
        self.ctl_reply = ctl_reply
        self.overrides = overrides

    def run(self, command, *, cwd=None, env=None, timeout_seconds=None, stdin=None):
        self.calls.append({"command": command, "stdin": stdin, "timeout": timeout_seconds})
        if "lab_ctl.py" in command and "cat >" not in command:
            if "timed_out" in self.overrides:
                return Result(returncode=None, timed_out=True)
            noise = "loguru noise\n"
            reply = json.dumps(self.ctl_reply)
            return Result(stdout=f"{noise}{MARKER}{reply}\n", **self.overrides)
        return Result(returncode=self.overrides.get("install_rc", 0), stderr="denied")


SCENARIO = Scenario(
    project="libtiff", vul_id="CVE-2016-3186", run_id="r1",
    bug_json=Path("/data/vulnloc/libtiff/CVE-2016-3186/bug.json"), work_dir=Path("/tmp/w"),
)  # fmt: skip
CANDIDATE = Candidate(
    patched_function="int f(void)\n{\n}\n", start_line=346, end_line=360, attempt=2,
    metadata={"file": "src/tools/gif2tiff.c"},
)  # fmt: skip


class FakeValidator:
    def mark_rebuilt(self, scenario):
        pass

    def prepare(self, scenario):
        return Result(returncode=0)

    def validate(self, scenario, candidate):
        return ValidateResult(outcome=ValidateOutcome.ERROR)


def lab(reply: dict | None = None, **kw) -> tuple[DockerLab, FakeRunner]:
    runner = FakeRunner(reply, **kw)
    return DockerLab(runner, FakeValidator()), runner


def test_dockerlab_satisfies_the_labadapter_protocol():
    adapter: LabAdapter = DockerLab(FakeRunner(), FakeValidator())
    assert adapter is not None


def test_tools_are_installed_once_through_stdin():
    docker_lab, runner = lab({"ok": True})
    docker_lab.rebuild(SCENARIO)
    docker_lab.rebuild(SCENARIO)
    installs = [c for c in runner.calls if "cat >" in c["command"]]
    assert len(installs) == 3  # taint_evidence + localization + lab_ctl, only once
    assert all(c["stdin"] and "def " in c["stdin"] for c in installs)


def test_rebuild_failure_and_timeout_raise():
    with pytest.raises(LabError, match="rebuild failed: boom"):
        lab({"ok": False, "error": "boom"})[0].rebuild(SCENARIO)
    with pytest.raises(LabError, match="timed out"):
        lab(timed_out=True)[0].rebuild(SCENARIO)


def test_analyze_maps_to_contract_and_carries_baseline_signals():
    reply = {
        "ok": True, "analysis_dir": "/data/x/analysis",
        "analysis_path": "/data/x/analysis/analysis.json",
        "localization_path": "/data/x/analysis/localization.json",
        "taint_path": EVIDENCE["taint_log"], "bug_type": "assertion error", "evidence": EVIDENCE,
        "vulnerable_locations": [
            {"file": "/data/x/src/tools/gif2tiff.c", "line": 355},
        ],
    }  # fmt: skip
    docker_lab, runner = lab(reply)
    result = docker_lab.analyze(SCENARIO)
    assert result.ok and result.bug_type == "assertion error"
    assert result.localization_path == Path("/data/x/analysis/localization.json")
    baseline = result.metadata["guide_baseline"]
    assert baseline["metadata"]["evidence"]["statements"] == 32
    assert result.metadata["vulnerable_locations"] == [
        {"file": "/data/x/src/tools/gif2tiff.c", "line": 355},
    ]
    assert "analyze /data/vulnloc/libtiff/CVE-2016-3186/bug.json" in runner.calls[-1]["command"]


def test_analyze_failure_and_timeout_become_skip_reasons():
    failed = lab({"ok": False, "skip_reason": "AnalyzerCrashed: klee died"})[0].analyze(SCENARIO)
    assert not failed.ok and "klee died" in (failed.skip_reason or "")
    timed_out = lab(timed_out=True)[0].analyze(SCENARIO)
    assert not timed_out.ok and timed_out.skip_reason == "analysis timed out"


def test_analyze_for_guide_sends_the_candidate_and_returns_signals():
    docker_lab, runner = lab({"ok": True, "stage": "done", "evidence": EVIDENCE})
    signals = docker_lab.analyze_for_guide(SCENARIO, CANDIDATE)
    assert signals == signals_from_evidence(EVIDENCE)
    sent = json.loads(runner.calls[-1]["stdin"])
    assert sent == {
        "file": "src/tools/gif2tiff.c", "start_line": 346, "end_line": 360,
        "patched_function": CANDIDATE.patched_function, "attempt": 2,
    }  # fmt: skip


def test_analyze_for_guide_failures_raise_lab_error():
    with pytest.raises(LabError, match="guide analysis failed at compile"):
        lab({"ok": False, "stage": "compile", "error": "make failed"})[0].analyze_for_guide(
            SCENARIO, CANDIDATE
        )

    with pytest.raises(LabError, match="guide analysis failed at analyze"):
        lab({"ok": False, "stage": "analyze", "error": "analysis failed"})[0].analyze_for_guide(
            SCENARIO, CANDIDATE
        )

    with pytest.raises(LabError, match="guide analysis timed out"):
        lab(None)[0].analyze_for_guide(SCENARIO, CANDIDATE)


def test_analyze_for_guide_requires_a_locatable_candidate():
    with pytest.raises(LabError, match="metadata"):
        lab({})[0].analyze_for_guide(SCENARIO, CANDIDATE.model_copy(update={"metadata": {}}))


def test_validate_delegates_or_fails_loudly():
    expected = ValidateResult(outcome=ValidateOutcome.ACCEPT)

    class Validator:
        def mark_rebuilt(self, scenario):
            pass

        def validate(self, scenario, candidate):
            return expected

    assert DockerLab(FakeRunner(), Validator()).validate(SCENARIO, CANDIDATE) is expected

    with pytest.raises(TypeError, match="mark_rebuilt"):
        DockerLab(FakeRunner())


def test_missing_result_line_is_a_lab_error_with_context():
    class Silent(FakeRunner):
        def run(self, command, **kw):
            if "lab_ctl.py" in command and "cat >" not in command:
                return Result(returncode=1, stderr="Traceback: no module named scenario")
            return super().run(command, **kw)

    with pytest.raises(LabError, match="no module named scenario"):
        DockerLab(Silent(), FakeValidator()).rebuild(SCENARIO)


def test_e2e_fallback_runner_builds_docker_exec_argv(monkeypatch):
    from looprepair.lab import e2e_check

    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["input"] = argv, kw["input"]
        return type("P", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

    monkeypatch.setattr(e2e_check.subprocess, "run", fake_run)
    runner = e2e_check._Runner("LoopRepair")
    res = runner.run("echo hi", cwd="/data", stdin="x", timeout_seconds=5)
    assert seen["argv"][:5] == ["docker", "exec", "-i", "-w", "/data"]
    assert seen["argv"][5:7] == ["LoopRepair", "bash"]
    assert "timeout --signal=KILL 5s" in seen["argv"][-1]
    assert seen["input"] == "x" and res.returncode == 0 and not res.timed_out


def test_analyze_for_guide_accepts_diff_mode_candidates():
    docker_lab, runner = lab({"ok": True, "stage": "done", "evidence": EVIDENCE})
    meta = {"file": "gif2tiff.c", "diff": "@@ -1 +1 @@\n-a\n+b\n"}
    cand = Candidate(patched_function="", attempt=1, metadata=meta)
    docker_lab.analyze_for_guide(SCENARIO, cand)
    assert json.loads(runner.calls[-1]["stdin"])["diff"].startswith("@@")


def test_restore_build_defaults_on_and_rebuilds_after_guide():
    calls: list[str] = []

    class Validator:
        def mark_rebuilt(self, scenario):
            pass

        def __init__(self, rc: int) -> None:
            self.rc = rc

        def prepare(self, scenario):
            calls.append("prepare")
            return Result(returncode=self.rc, stderr="make: error")

    reply = {"ok": True, "stage": "done", "evidence": EVIDENCE}
    ok = DockerLab(FakeRunner(reply), Validator(0))
    assert ok.restore_build is True
    ok.analyze_for_guide(SCENARIO, CANDIDATE)
    assert calls == ["prepare"]

    calls.clear()
    skipped = DockerLab(FakeRunner(reply), Validator(0), restore_build=False)
    skipped.analyze_for_guide(SCENARIO, CANDIDATE)
    assert calls == []

    bad = DockerLab(FakeRunner(reply), Validator(2))
    with pytest.raises(LabError, match="baseline rebuild after guide failed"):
        bad.analyze_for_guide(SCENARIO, CANDIDATE)
