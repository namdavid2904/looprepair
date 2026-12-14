"""Check the validator against the paper's own released patches.

    python -m looprepair.validation.replay_paper_patch \\
        --upstream ../upstream-looprepair libtiff CVE-2016-3186

For one bug (or --all 27 bugs with a released patch) this:
  1. rebuilds the unpatched program and runs its PoV -> should CRASH
  2. validates the paper's plausible patch           -> should be ACCEPT
Results go to runs_paper_replay/ (kept apart from runs/ so paper patches are
never counted as our repairs). If step 2 is not ACCEPT, our validator or lab
disagrees with the paper: explain that before trusting any other number.

Needs the LoopRepair container from Batuhan's lab setup.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from pathlib import Path

from looprepair.contracts.models import Candidate, Scenario, ValidateOutcome
from looprepair.validation.engine import ValidationEngine
from looprepair.validation.runner import DockerRunner
from looprepair.validation.summarize import DEFAULT_BASELINE

PATCH_NAME = re.compile(r"^(?P<stem>.+)_(?P<line>\d+)_(?P<id>\d+)\.txt$")
EXTENSIONS = (".c", ".cc", ".cpp")


def paper_patch(upstream: Path, project: str, vul_id: str) -> tuple[str, str, str] | None:
    folder = upstream / "generated_patches" / "diff" / project / vul_id
    if not folder.is_dir():
        return None
    for path in sorted(folder.iterdir()):
        match = PATCH_NAME.match(path.name)
        if match:
            return match["stem"], match["id"], path.read_text(encoding="utf-8")
    return None


def replay(engine: ValidationEngine, upstream: Path, project: str, vul_id: str, run_id: str) -> str:
    found = paper_patch(upstream, project, vul_id)
    if not found:
        return f"SKIP {project}/{vul_id}: no released paper patch"
    stem, patch_id, diff = found
    scenario = Scenario(
        project=project,
        vul_id=vul_id,
        run_id=run_id,
        bug_json=Path(f"/data/vulnloc/{project}/{vul_id}/bug.json"),
        work_dir=Path(f"/data/vulnloc/{project}/{vul_id}"),
    )
    prep = engine.prepare(scenario)
    if prep.returncode != 0:
        return f"BAD  {project}/{vul_id}: clean rebuild failed (exit {prep.returncode})"
    base = engine.baseline(scenario, refresh=True)

    result = None
    for ext in EXTENSIONS:  # released patch files are named after the source file
        candidate = Candidate(
            patched_function="",
            attempt=1,
            metadata={"file": stem + ext, "diff": diff, "candidate_id": f"paper-{patch_id}"},
        )
        result = engine.validate(scenario, candidate)
        if "expected one" not in (result.message or ""):
            break
    ok = base["crash_confirmed"] and result.outcome == ValidateOutcome.ACCEPT
    crash = "crashes (good)" if base["crash_confirmed"] else "DOES NOT CRASH"
    return (
        f"{'OK  ' if ok else 'BAD '} {project}/{vul_id}: unpatched PoV {crash}; "
        f"paper patch -> {result.outcome.value} ({result.message})"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Replay the paper's released patches")
    ap.add_argument("project", nargs="?")
    ap.add_argument("vul_id", nargs="?")
    ap.add_argument("--all", action="store_true", help="all 27 bugs with a released patch")
    ap.add_argument("--upstream", type=Path, required=True, help="clone of Fino2020/LoopRepair")
    ap.add_argument("--container", default="LoopRepair")
    ap.add_argument("--runs", default="runs_paper_replay")
    ap.add_argument("--run-id", default="paper-replay")
    args = ap.parse_args(argv)

    if args.all:
        with open(DEFAULT_BASELINE, newline="", encoding="utf-8") as fh:
            rows = csv.DictReader(fh)
            bugs = [(r["project"], r["vul_id"]) for r in rows if r["paper_plausible"] == "yes"]
    elif args.project and args.vul_id:
        bugs = [(args.project, args.vul_id)]
    else:
        ap.error("give <project> <vul_id> or --all")

    engine = ValidationEngine(DockerRunner(args.container), runs_root=args.runs)
    bad = 0
    for project, vul_id in bugs:
        line = replay(engine, args.upstream, project, vul_id, args.run_id)
        bad += line.startswith("BAD")
        print(line, flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
