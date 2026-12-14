#!/usr/bin/env bash
# Run upstream analysis (KLEE taint and localization) on one bug.
# No LLM repair or API key is used.
# Usage: run_analyze.sh [project] [bug-id]
#
# Configurable environment:
#   CONTAINER_NAME Container name
#   CONDA_PREFIX   Miniconda installation directory
#   CONDA_ENV      Python environment name
#   VULNLOC_ROOT   Dataset root inside the container
#   LOG_ROOT       Host-side log directory

set -Eeuo pipefail

PROJECT=${1:-libtiff}
BUG=${2:-CVE-2016-3186}

CONTAINER_NAME=${CONTAINER_NAME:-LoopRepair}
CONDA_PREFIX=${CONDA_PREFIX:-/root/miniconda3}
CONDA_ENV=${CONDA_ENV:-looprepair}
VULNLOC_ROOT=${VULNLOC_ROOT:-/data/vulnloc}
LOG_ROOT=${LOG_ROOT:-/tmp/looprepair-lab-runs}

mkdir -p "$LOG_ROOT"
LOG="$LOG_ROOT/analyze_${PROJECT}_${BUG}_$(date +%Y%m%d_%H%M%S).log"

docker start "$CONTAINER_NAME" >/dev/null

docker exec \
  -e CONDA_PREFIX="$CONDA_PREFIX" \
  -e CONDA_ENV="$CONDA_ENV" \
  -e VULNLOC_ROOT="$VULNLOC_ROOT" \
  -w /looprepair/looprepair \
  "$CONTAINER_NAME" bash -c '
    export PATH="$CONDA_PREFIX/envs/$CONDA_ENV/bin:$PATH"
    unset PYTHONPATH
    mkdir -p "/logs/$1/$2"
    time python cli.py analyze --time-limit-minutes 60 \
      "$VULNLOC_ROOT/$1/$2/bug.json"
  ' bash "$PROJECT" "$BUG" 2>&1 | tee "$LOG"

echo
echo "== Summary =="
grep -E "CRepair finished|Total Analysis|Concrete Analysis|Concolic Analysis|Localization:|^real" "$LOG" \
  || echo "No success line found; check $LOG"

echo "Log: $LOG"
