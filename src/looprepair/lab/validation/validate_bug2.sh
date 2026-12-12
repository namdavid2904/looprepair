#!/usr/bin/env bash
# Usage: validate_bug2.sh libtiff/BUG [patch_file] [strip=1]
# Environment: SAN_OVERRIDE="-fsanitize=..."  OPT=-O0
set -u
B=$1; PATCH=${2:-}; STRIP=${3:-1}
NAME=${B//\//_}; SRC=/data/vulnloc/$B/src; BJ=/data/vulnloc/$B/bug.json
W=/tmp/val2_$NAME; PYB=/root/miniconda3/envs/looprepair/bin/python
getj() { $PYB -c "import json;d=json.load(open('$BJ'));print($1)"; }
BIN=$(getj "d['build']['binary'].split('/')[-1]")
POV=$(getj "d['crash']['input']"); CMD=$(getj "d['crash']['command']")
EXP=$(getj "d['crash'].get('expected-exit-code',0)")
BAD=$(getj "d['crash'].get('bad_output','')")
SAN=$(getj "d['build'].get('sanitizerflags','')"); NOTE=""
[ -n "${SAN_OVERRIDE:-}" ] && SAN=$SAN_OVERRIDE
[ -z "$SAN" ] && { SAN="-fsanitize=address"; NOTE=" (bug.json bos, varsayilan ASAN)"; }
OPT=${OPT:--O1}
ARGS=${CMD//\$POC/$POV}
CC_BIN=$(command -v clang-10 || command -v clang); CXX_BIN=$(command -v clang++-10 || command -v clang++)
unset CREPAIR_CC CREPAIR_CXX
echo "bug=$B bin=$BIN san=$SAN$NOTE opt=$OPT args=$ARGS"

rm -rf "$W"; mkdir -p "$W"; cp -a "$SRC" "$W/src"; cd "$W/src" || exit 1
if [ -n "${RESTORE:-}" ]; then git checkout -- $RESTORE; echo "restored: $RESTORE"; fi
make distclean > /dev/null 2>&1
CC="$CC_BIN" CXX="$CXX_BIN" CFLAGS="-g $OPT $SAN -fno-omit-frame-pointer -Dfabs_crepair=fabs" \
CXXFLAGS="-g $OPT $SAN -fno-omit-frame-pointer" LDFLAGS="$SAN" \
./configure --enable-static --disable-shared > "$W/configure.log" 2>&1 \
  || { echo "STATUS=configure_fail ($W/configure.log)"; exit 1; }

build() { ( { [ -d port ] && make -C port -j2; } ; make -C libtiff -j2 && make -C tools -j2 "$BIN" ) > "$W/build_$1.log" 2>&1; }
run_pov() { rm -f out.tiff; ASAN_OPTIONS=detect_leaks=0 timeout 60 ./tools/$BIN $ARGS > "$W/pov_$1.log" 2>&1; echo $?; }
RESULT=""
classify() {
  local log="$W/pov_$1.log"
  if [ "$2" -eq 124 ]; then RESULT=timeout
  elif { [ -n "$BAD" ] && grep -qF -- "$BAD" "$log"; } \
       || grep -q -E "AddressSanitizer|Assertion|runtime error" "$log" || { [ "$2" -gt 128 ] && [ "$2" -le 192 ]; }; then RESULT=pov_fail
  else RESULT=plausible; fi
  echo "STATUS($1)=$RESULT (rc=$2, expected_rc=$EXP)"
}

T0=$(date +%s); build base || { echo "STATUS(base)=compile_fail ($W/build_base.log)"; exit 1; }
echo "build_sec=$(( $(date +%s) - T0 ))"
RC=$(run_pov base); classify base "$RC"; grep -m1 SUMMARY "$W/pov_base.log"
[ "$RESULT" = pov_fail ] || echo "WARNING: baseline did not trigger the expected failure; this is not a valid baseline test"

if [ -z "$PATCH" ] || [ ! -s "$PATCH" ]; then echo "STATUS(fix)=no_patch"; exit 0; fi
patch -p"$STRIP" --dry-run < "$PATCH" > "$W/apply.log" 2>&1 \
  || { echo "STATUS(fix)=apply_fail ($W/apply.log)"; exit 1; }
patch -p"$STRIP" < "$PATCH" >> "$W/apply.log" 2>&1
T0=$(date +%s); build fix || { echo "STATUS(fix)=compile_fail ($W/build_fix.log)"; exit 1; }
echo "rebuild_sec=$(( $(date +%s) - T0 ))"
RC=$(run_pov fix); classify fix "$RC"; grep -m1 SUMMARY "$W/pov_fix.log"
