#!/usr/bin/env bash
# Smoke check for the LoopRepair Docker image on Linux and WSL2.
# Usage: bash src/looprepair/lab/smoke_check.sh
#
# Configurable environment:
#   IMAGE       Docker image (default: fino2020/looprepair:v1.0)
#   LOG_ROOT    Log directory (default: /tmp/looprepair-lab-runs)

set -uo pipefail

IMAGE=${IMAGE:-fino2020/looprepair:v1.0}
LOG_ROOT=${LOG_ROOT:-/tmp/looprepair-lab-runs}

mkdir -p "$LOG_ROOT"
LOG="$LOG_ROOT/smoke_$(date +%Y%m%d_%H%M%S).log"

run_step() {
  local name="$1"
  shift

  echo "==== $name ====" | tee -a "$LOG"
  local start
  start=$(date +%s)

  "$@" 2>&1 | tee -a "$LOG"
  local code=${PIPESTATUS[0]}

  echo "[exit code: $code | time: $(( $(date +%s) - start )) s]" | tee -a "$LOG"
  echo "" | tee -a "$LOG"

  return 0
}

run_step "Host OS" bash -c 'if command -v lsb_release >/dev/null 2>&1; then lsb_release -ds; else cat /etc/os-release; fi; uname -r'
run_step "Memory and CPUs" bash -c 'free -h; echo "CPUs: $(nproc)"'
run_step "Root filesystem disk space" df -h /
run_step "Docker version" docker version
run_step "Pull image" docker pull "$IMAGE"
run_step "Image details" docker image inspect "$IMAGE" --format "ID: {{.Id}}  Size (bytes): {{.Size}}  Arch: {{.Architecture}}"
run_step "Container starts and shows basic info" docker run --rm --entrypoint sh "$IMAGE" -c "uname -a; echo; ls /; echo; ls ~"

echo "Log saved to: $LOG"
