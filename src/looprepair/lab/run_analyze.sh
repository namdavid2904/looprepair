#!/usr/bin/env bash
# Runs the upstream analysis step (KLEE taint + localization) on one bug. No LLM, no API key.
# Usage: bash src/looprepair/lab/run_analyze.sh [project] [bug-id]
# Default: libtiff CVE-2016-3186 (our smoke bug). Log goes to runs/.
set -uo pipefail

PROJECT="${1:-libtiff}"
BUG="${2:-CVE-2016-3186}"
NAME="LoopRepair"
mkdir -p runs
LOG="runs/analyze_${PROJECT}_${BUG}_$(date +%Y%m%d_%H%M%S).log"

docker start "$NAME" >/dev/null
docker exec -w /looprepair/looprepair "$NAME" bash -c "
  export PATH=/root/miniconda3/envs/looprepair/bin:\$PATH
  unset PYTHONPATH
  mkdir -p /logs/$PROJECT/$BUG
  time python cli.py analyze --time-limit-minutes 60 /data/vulnloc/$PROJECT/$BUG/bug.json
" 2>&1 | tee "$LOG"

echo
echo "== summary =="
grep -E "CRepair finished|Total Analysis|Concrete Analysis|Concolic Analysis|Localization:|^real" "$LOG" || echo "no success line found, check $LOG"
echo "log: $LOG"
