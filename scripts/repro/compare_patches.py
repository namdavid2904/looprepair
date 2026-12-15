"""Print each accepted LLM patch as a diff against the original function (RQ2 review aid).

Usage (from the repo root, container running):
    python3 scripts/repro/compare_patches.py [runs_dir]
Defaults to experiments/final-report-runs/runs-exp1. Developer fixes are printed
from the container where VulnLoc+ ships them (dev-patch/).
"""
import difflib
import json
import subprocess
import sys
from pathlib import Path

RUNS = Path(sys.argv[1] if len(sys.argv) > 1 else "experiments/final-report-runs/runs-exp1")
INPUTS = Path("experiments/final-report-runs/inputs")
if not INPUTS.is_dir():
    INPUTS = Path("inputs")

for report_path in sorted(RUNS.glob("libtiff/*/*/report.json")):
    run_dir = report_path.parent
    cve = run_dir.parent.name
    candidates = sorted(run_dir.glob("candidate_attempt_*.json"))
    if not candidates:
        print(f"\n== {cve}: no candidate (see report.json)")
        continue
    last = candidates[-1]
    src = json.loads((INPUTS / f"openai-libtiff-{cve}.json").read_text())["source"]
    cand = json.loads(last.read_text())["patched_function"]
    print(f"\n== {cve}: {last.name} vs original ==")
    print("".join(difflib.unified_diff(src.splitlines(True), cand.splitlines(True),
                                       "original", "llm", n=2)))
    dev = subprocess.run(
        ["docker", "exec", "LoopRepair", "bash", "-c",
         f"cat /data/vulnloc/libtiff/{cve}/dev-patch/* 2>/dev/null"
         " || echo '(no dev-patch shipped)'"],
        capture_output=True, text=True).stdout
    print(f"-- {cve}: developer fix --\n{dev}")
