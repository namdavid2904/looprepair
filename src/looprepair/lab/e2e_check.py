"""Real-container check for DockerLab on libtiff/CVE-2016-3186 (needs the LoopRepair container).

    python -m looprepair.lab.e2e_check [--container LoopRepair] [--only guard]

Runs analyze, then three failing patches through analyze_for_guide, ranks them with the paper
config and compares against the numbers measured on 2026-12-13 with rank_probe.py. About 4 min
per candidate. The lab restores source and analysis directory itself; this script re-checks.
"""

from __future__ import annotations

import argparse
import hashlib
import shlex
import subprocess
import sys
from pathlib import Path

from looprepair.contracts.models import Candidate, Scenario
from looprepair.lab.docker_lab import DockerLab
from looprepair.lab.ranking import RankingConfig, RankItem, rank

BUG = "/data/vulnloc/libtiff/CVE-2016-3186"
SRC = f"{BUG}/src/tools/gif2tiff.c"
ASSERT = " assert(count >= 0);\n"  # line 355 in the image's source (single leading space)
GUARD = "        if (count > 255) {\n            return 0;\n        }\n"  # tainted, does not fix
VARIANTS = {  # name -> (replacement for line 355, expected statements, total, sink line)
    "noop": ("        /* e2e: no-op */\n" + ASSERT, 32, 379, 356),
    "changed": (" assert(count >= 1);\n", 32, 379, 355),
    "guard": (GUARD + ASSERT, 33, 381, 358),
}


class _Runner:
    """Minimal `docker exec` runner, used only when PR #4's DockerRunner is not importable."""

    def __init__(self, container: str) -> None:
        self.container = container

    def run(self, command, *, cwd=None, env=None, timeout_seconds=None, stdin=None):
        inner = command
        if timeout_seconds:
            inner = f"timeout --signal=KILL {int(timeout_seconds)}s bash -c {shlex.quote(command)}"
        argv = ["docker", "exec"] + (["-i"] if stdin is not None else [])
        argv += ["-w", cwd] if cwd else []
        argv += [self.container, "bash", "-c", inner]
        try:
            proc = subprocess.run(
                argv, input=stdin, capture_output=True, text=True, errors="ignore",
                timeout=(timeout_seconds + 30) if timeout_seconds else None, check=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            return _Result(None, "", "", True)
        timed_out = bool(timeout_seconds) and proc.returncode in (124, 137)
        return _Result(proc.returncode, proc.stdout, proc.stderr, timed_out)


class _Result:
    def __init__(self, returncode, stdout, stderr, timed_out) -> None:
        self.returncode, self.stdout, self.stderr, self.timed_out = (
            returncode, stdout, stderr, timed_out,
        )  # fmt: skip


def make_runner(container: str):
    try:
        from looprepair.validation import DockerRunner  # PR #4

        return DockerRunner(container)
    except ImportError:
        return _Runner(container)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--container", default="LoopRepair")
    parser.add_argument("--only", default="", help="comma list of: " + ",".join(VARIANTS))
    args = parser.parse_args(argv)
    names = [n for n in VARIANTS if not args.only or n in args.only.split(",")]
    runner = make_runner(args.container)

    from looprepair.validation import ValidationEngine

    validator = ValidationEngine(runner, runs_root="runs")
    lab = DockerLab(runner, validator=validator)
    scenario = Scenario(
        project="libtiff", vul_id="CVE-2016-3186", run_id="e2e",
        bug_json=Path(f"{BUG}/bug.json"), work_dir=Path("/tmp/looprepair-e2e"),
    )  # fmt: skip
    failures: list[str] = []

    def check(ok: bool, label: str) -> None:
        print(("PASS " if ok else "FAIL ") + label, flush=True)
        if not ok:
            failures.append(label)

    def source_hash() -> str:
        res = runner.run(f"sha256sum {shlex.quote(SRC)}")
        return hashlib.sha256(str(res.stdout).encode()).hexdigest()

    before = source_hash()
    analyzed = lab.analyze(scenario)
    check(analyzed.ok, f"analyze ok ({analyzed.skip_reason or analyzed.bug_type})")
    if not analyzed.ok:
        return 1
    base = analyzed.metadata["guide_baseline"]
    ev = base["metadata"]["evidence"]
    check((ev["statements"], ev["total_statements"], ev["sink"]["line"]) == (32, 379, 355),
          f"baseline evidence {ev['statements']}/{ev['total_statements']} sink line "
          f"{ev['sink']['line']}")  # fmt: skip

    from looprepair.contracts.models import GuideSignals

    baseline = GuideSignals.model_validate(base)
    items: list[RankItem] = []
    for order, name in enumerate(names):
        body, statements, total, line = VARIANTS[name]
        candidate = Candidate(
            patched_function=body, start_line=355, end_line=355, attempt=order + 1,
            metadata={"file": SRC},
        )  # fmt: skip
        print(f"... guide analysis for {name} (about 4 min)", flush=True)
        signals = lab.analyze_for_guide(scenario, candidate)
        meta = signals.metadata
        ok = meta.get("ok") is True
        got = meta.get("evidence", {})
        check(
            ok and (got["statements"], got["total_statements"], got["sink"]["line"])
            == (statements, total, line),
            f"{name}: {got.get('statements')}/{got.get('total_statements')} sink line "
            f"{(got.get('sink') or {}).get('line')} (expected {statements}/{total}/{line})"
            if ok else f"{name}: analysis failed: {meta}",
        )  # fmt: skip
        items.append(RankItem(name, signals, order))

    for label, config in (("paper", RankingConfig.paper()), ("upstream", RankingConfig.upstream())):
        result = rank(items, baseline, config)
        print(f"{label}: selected={[i.candidate_id for i in result.selected]} "
              f"rejected={[(i.candidate_id, why[:60]) for i, why in result.rejected]}")  # fmt: skip
    if set(names) == set(VARIANTS):
        paper = rank(items, baseline, RankingConfig.paper())
        check([i.candidate_id for i in paper.selected] == ["guard"], "paper selects guard")
        check([i.candidate_id for i, _ in paper.rejected] == ["changed"], "paper rejects changed")
    check(source_hash() == before, "gif2tiff.c restored")
    after = runner.run(f"test -f {shlex.quote(BUG + '/analysis/analysis.json')}")
    check(after.returncode == 0, "analysis directory restored")
    print("E2E OK" if not failures else f"E2E FAILED: {failures}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
