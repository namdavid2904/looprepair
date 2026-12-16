#!/usr/bin/env bash
# RQ3 ablation: the four LoopRepair arms (paper Table 3) on the smoke cases.
#
#   full              --location-prediction --trace-ranking
#   without-location  --no-location-prediction --trace-ranking
#   without-ranking   --location-prediction --no-trace-ranking
#   without-both      --no-location-prediction --no-trace-ranking
#
# Needs: the LoopRepair container running (src/looprepair/lab/setup_lab.sh),
# OPENAI_API_KEY exported, and the package installed (pip install -e '.[dev]').
# Usage, from the repo root:
#   bash scripts/repro/run_ablation.sh [CVE ...]     # default: 3186 and 7595
set -uo pipefail

if [ "$#" -gt 0 ]; then CASES=("$@"); else CASES=(CVE-2016-3186 CVE-2017-7595); fi
INPUTS="${INPUTS:-experiments/final-report-runs/inputs}"
OUT="${OUT:-runs-rq3}"
ATTEMPTS="${ATTEMPTS:-2}"
mkdir -p "$OUT" logs-rq3

arm_flags() {  # macOS ships bash 3.2, which has no associative arrays
  case "$1" in
    full)             echo "--location-prediction --trace-ranking" ;;
    without-location) echo "--no-location-prediction --trace-ranking" ;;
    without-ranking)  echo "--location-prediction --no-trace-ranking" ;;
    without-both)     echo "--no-location-prediction --no-trace-ranking" ;;
  esac
}

for CVE in "${CASES[@]}"; do
  for ARM in full without-location without-ranking without-both; do
    RUN="rq3-${ARM}-${CVE}"
    echo "=== $RUN"
    # shellcheck disable=SC2086
    looprepair repair --lab docker --repair openai --ledger "$OUT/budget.sqlite" \
      --project libtiff --vul-id "$CVE" \
      --bug-json "/data/vulnloc/libtiff/$CVE/bug.json" \
      --repair-input "$INPUTS/openai-libtiff-$CVE.json" \
      --work-dir "work/$RUN" --runs-dir "$OUT" --run-id "$RUN" \
      --experiment-id rq3 --max-attempts "$ATTEMPTS" --no-resume \
      $(arm_flags "$ARM") 2>&1 | tee "logs-rq3/$RUN.txt"
  done
done

python3 - "$OUT" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1]) / "libtiff"
print(f"\n{'case':<16}{'arm':<18}{'outcome':<15}{'attempts':<10}predicted sequence")
for report in sorted(root.glob("*/rq3-*/report.json")):
    r = json.loads(report.read_text())
    arm = report.parent.name.removeprefix("rq3-").rsplit("-CVE", 1)[0]
    cand = sorted(report.parent.glob("candidate_attempt_*.json"))
    lines = json.loads(cand[0].read_text())["metadata"].get("predicted_sequence", "-") if cand else "-"
    print(f"{r['vul_id']:<16}{arm:<18}{str(r.get('final_outcome')):<15}{r['attempts']:<10}{lines}")
PY
