#!/usr/bin/env bash
# Validate one VulnLoc+ bug before and after applying an optional patch.
# Usage: validate_bug.sh PROJECT/BUG [patch_file] [strip=1]
#
# Configurable environment:
#   VULNLOC_ROOT  Dataset root (default: /data/vulnloc)
#   PYTHON_BIN    Python executable (default: LoopRepair conda environment)
#   WORK_ROOT     Temporary validation directory (default: /tmp/looprepair-validation)
#   SAN_OVERRIDE  Override sanitizer flags from bug.json
#   OPT           Compiler optimization level (default: -O1)
#   TIMEOUT       PoV timeout in seconds (default: 60)

set -Eeuo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
  echo "Usage: $0 PROJECT/BUG [patch_file] [strip=1]" >&2
  exit 2
fi

BUG=$1
PATCH=${2:-}
STRIP=${3:-1}

VULNLOC_ROOT=${VULNLOC_ROOT:-/data/vulnloc}
PYTHON_BIN=${PYTHON_BIN:-/root/miniconda3/envs/looprepair/bin/python}
WORK_ROOT=${WORK_ROOT:-/tmp/looprepair-validation}
TIMEOUT=${TIMEOUT:-60}
OPT=${OPT:--O1}

if [[ "$BUG" == *".."* || "$BUG" == /* ]]; then
  echo "ERROR: BUG must be a relative PROJECT/BUG path." >&2
  exit 2
fi

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "ERROR: Python executable not found: $PYTHON_BIN" >&2
  exit 2
fi

SRC="$VULNLOC_ROOT/$BUG/src"
BJ="$VULNLOC_ROOT/$BUG/bug.json"
NAME=${BUG//\//_}
W="$WORK_ROOT/$NAME"

[[ -d "$SRC" ]] || { echo "ERROR: source directory not found: $SRC" >&2; exit 2; }
[[ -f "$BJ" ]] || { echo "ERROR: bug metadata not found: $BJ" >&2; exit 2; }

if [[ -n "$PATCH" && ! -s "$PATCH" ]]; then
  echo "ERROR: patch file not found or empty: $PATCH" >&2
  exit 2
fi

mapfile -t META < <("$PYTHON_BIN" - "$BJ" <<'PY'
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)

build = data.get("build", {})
crash = data.get("crash", {})

print(os.path.basename(build["binary"]))
print(crash["input"])
print(crash["command"])
print(crash.get("expected-exit-code", 0))
print(crash.get("bad_output", ""))
print(build.get("sanitizerflags", ""))
PY
)

if [[ ${#META[@]} -ne 6 ]]; then
  echo "ERROR: could not read required fields from $BJ" >&2
  exit 2
fi

BIN=${META[0]}
POV=${META[1]}
CMD=${META[2]}
EXP=${META[3]}
BAD=${META[4]}
SAN=${META[5]}

if [[ -n "${SAN_OVERRIDE:-}" ]]; then
  SAN=$SAN_OVERRIDE
elif [[ -z "$SAN" ]]; then
  SAN="-fsanitize=address"
  echo "NOTE: bug.json has no sanitizer flags; using default ASAN."
fi

CC_BIN=$(command -v clang-10 || command -v clang || true)
CXX_BIN=$(command -v clang++-10 || command -v clang++ || true)

[[ -n "$CC_BIN" && -n "$CXX_BIN" ]] || {
  echo "ERROR: clang and clang++ are required." >&2
  exit 2
}

unset CREPAIR_CC CREPAIR_CXX
ARGS=${CMD//\$POC/$POV}

echo "bug=$BUG"
echo "binary=$BIN"
echo "sanitizer=$SAN"
echo "optimization=$OPT"
echo "source_root=$VULNLOC_ROOT"
echo "python=$PYTHON_BIN"

rm -rf "$W"
mkdir -p "$W"
cp -a "$SRC" "$W/src"
cd "$W/src"

make distclean >/dev/null 2>&1 || true

CC="$CC_BIN" CXX="$CXX_BIN" \
CFLAGS="-g $OPT $SAN -fno-omit-frame-pointer -Dfabs_crepair=fabs" \
CXXFLAGS="-g $OPT $SAN -fno-omit-frame-pointer" \
LDFLAGS="$SAN" \
./configure --enable-static --disable-shared > "$W/configure.log" 2>&1 || {
  echo "STATUS(baseline)=configure_fail ($W/configure.log)"
  exit 1
}

build() {
  (
    if [[ -d port ]]; then
      make -C port -j2
    fi
    make -C libtiff -j2
    make -C tools -j2 "$BIN"
  ) > "$W/build_$1.log" 2>&1
}

run_pov() {
  rm -f out.tiff
  set +e
  ASAN_OPTIONS=detect_leaks=0 timeout "$TIMEOUT" ./tools/"$BIN" $ARGS \
    > "$W/pov_$1.log" 2>&1
  local rc=$?
  set -e
  printf '%s\n' "$rc"
}

classify() {
  local label=$1
  local rc=$2
  local log="$W/pov_$label.log"

  if [[ "$rc" -eq 124 ]]; then
    RESULT=timeout
  elif { [[ -n "$BAD" ]] && grep -qF -- "$BAD" "$log"; } \
    || grep -qE "AddressSanitizer|Assertion|runtime error" "$log" \
    || { [[ "$rc" -gt 128 && "$rc" -le 192 ]]; }; then
    RESULT=pov_fail
  else
    RESULT=plausible
  fi

  printf 'STATUS(%s)=%s (rc=%s, expected_rc=%s)\n' \
    "$label" "$RESULT" "$rc" "$EXP"
}

T0=$(date +%s)
build base || {
  echo "STATUS(baseline)=compile_fail ($W/build_base.log)"
  exit 1
}
echo "build_sec=$(( $(date +%s) - T0 ))"

RC=$(run_pov base)
BASE_STATUS=$(classify base "$RC")
echo "$BASE_STATUS"
grep -m1 SUMMARY "$W/pov_base.log" || true

if [[ "$BASE_STATUS" != *"=pov_fail "* ]]; then
  echo "WARNING: baseline did not trigger the expected failure; this is not a valid baseline test"
fi

if [[ -z "$PATCH" ]]; then
  echo "STATUS(fix)=no_patch"
  exit 0
fi

echo "== Patch: $PATCH (-p$STRIP)"
patch -p"$STRIP" --dry-run < "$PATCH" > "$W/apply.log" 2>&1 || {
  echo "STATUS(fix)=apply_fail ($W/apply.log)"
  cat "$W/apply.log"
  exit 1
}

patch -p"$STRIP" < "$PATCH" >> "$W/apply.log" 2>&1

T0=$(date +%s)
build fix || {
  echo "STATUS(fix)=compile_fail ($W/build_fix.log)"
  exit 1
}
echo "rebuild_sec=$(( $(date +%s) - T0 ))"

RC=$(run_pov fix)
classify fix "$RC"
grep -m1 SUMMARY "$W/pov_fix.log" || true
