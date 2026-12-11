#!/usr/bin/env bash
# Lab smoke check for the LoopRepair Docker image (Linux / WSL2 version).
# Usage (from the repo root):  bash src/looprepair/lab/smoke_check.sh
# Output: a timestamped log file in the runs/ folder.

IMAGE="fino2020/looprepair:v1.0"
mkdir -p runs
LOG="runs/lab_smoke_$(date +%Y%m%d_%H%M%S).txt"

run_step() {
  local name="$1"; shift
  echo "==== $name ====" | tee -a "$LOG"
  local start=$(date +%s)
  "$@" 2>&1 | tee -a "$LOG"
  local code=${PIPESTATUS[0]}
  echo "[exit code: $code | time: $(( $(date +%s) - start )) s]" | tee -a "$LOG"
  echo "" | tee -a "$LOG"
}

run_step "Host OS" bash -c 'lsb_release -ds; uname -r'
run_step "Memory and CPUs" bash -c 'free -h; echo "CPUs: $(nproc)"'
run_step "Disk" df -h / /mnt/d
run_step "Docker version" docker version
run_step "Pull image" docker pull "$IMAGE"
run_step "Image details" docker image inspect "$IMAGE" --format "ID: {{.Id}}  Size (bytes): {{.Size}}  Arch: {{.Architecture}}"
run_step "Container starts and shows basic info" docker run --rm --entrypoint sh "$IMAGE" -c "uname -a; echo; ls /; echo; ls ~"

echo "Log saved to: $LOG"
