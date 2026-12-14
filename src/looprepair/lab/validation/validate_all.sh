#!/usr/bin/env bash
# Run per-bug validation for the supplied libtiff bug IDs.
# Usage: validate_all.sh BUG1 BUG2 ...
#
# Configurable environment:
#   VULNLOC_ROOT  Dataset root (default: /data/vulnloc)
#   PATCH_ROOT    Patch dataset root (default: /data_bak/data/vulnloc)
#   VALIDATOR     Per-bug validator path (default: same directory)
#   RESULT_ROOT   CSV and log output directory
#   TIMEOUT       Per-bug timeout in seconds (default: 900)

set -Eeuo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
VALIDATOR=${VALIDATOR:-"$SCRIPT_DIR/validate_bug.sh"}
VULNLOC_ROOT=${VULNLOC_ROOT:-/data/vulnloc}
PATCH_ROOT=${PATCH_ROOT:-/data_bak/data/vulnloc}
RESULT_ROOT=${RESULT_ROOT:-/tmp/looprepair-validation-results}
TIMEOUT=${TIMEOUT:-900}

if [[ $# -eq 0 ]]; then
  echo "Usage: $0 BUG1 BUG2 ..." >&2
  exit 2
fi

if [[ ! -x "$VALIDATOR" ]]; then
  echo "ERROR: validator is not executable: $VALIDATOR" >&2
  exit 2
fi

mkdir -p "$RESULT_ROOT"
OUT="$RESULT_ROOT/validation_$(date +%Y%m%d_%H%M%S).csv"

echo "bug,patch_file,statuses,warning" > "$OUT"

for BUG in "$@"; do
  echo "== Validating $BUG =="

  PATCH_DIR="$PATCH_ROOT/libtiff/$BUG/dev-patch"
  PATCH=""

  if [[ -d "$PATCH_DIR" ]]; then
    while IFS= read -r -d '' candidate; do
      PATCH=$candidate
      break
    done < <(find "$PATCH_DIR" -maxdepth 1 -type f -print0 | sort -z)
  fi

  LOG="$RESULT_ROOT/val_${BUG//\//_}.out"

  set +e
  timeout "$TIMEOUT" "$VALIDATOR" "libtiff/$BUG" "$PATCH" \
    > "$LOG" 2>&1
  RC=$?
  set -e

  STATUSES=$(grep -oE 'STATUS\([^)]*\)=[a-z_]+' "$LOG" | tr '\n' ' ' || true)
  WARNING=""

  if grep -q "WARNING:" "$LOG"; then
    WARNING="WARNING_baseline_not_failing"
  fi

  if [[ "$RC" -eq 124 ]]; then
    STATUSES="${STATUSES} timeout"
  elif [[ "$RC" -ne 0 && -z "$STATUSES" ]]; then
    STATUSES="execution_error"
  fi

  printf '%s,%s,"%s",%s\n' \
    "$BUG" "${PATCH##*/}" "$STATUSES" "$WARNING" >> "$OUT"

  echo "Log: $LOG"
done

echo
echo "Results: $OUT"
cat "$OUT"
