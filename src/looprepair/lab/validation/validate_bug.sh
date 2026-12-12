#!/usr/bin/env bash
# Usage: /root/validate_bug.sh libtiff/CVE-2017-7595 /yol/fix.patch [strip=1]
set -u
B=$1; PATCH=$2; STRIP=${3:-1}
NAME=${B//\//_}
SRC=/data/vulnloc/$B/src
BJ=/data/vulnloc/$B/bug.json
W=/tmp/val_$NAME
PYB=/root/miniconda3/envs/looprepair/bin/python
BIN=$($PYB -c "import json,os;print(os.path.basename(json.load(open('$BJ'))['build']['binary']))")
POV=$($PYB -c "import json;print(json.load(open('$BJ'))['crash']['input'])")
CMD=$($PYB -c "import json;print(json.load(open('$BJ'))['crash']['command'])")
EXP=$($PYB -c "import json;print(json.load(open('$BJ'))['crash'].get('expected-exit-code',0))")
ARGS=${CMD//\$POC/$POV}
CC_BIN=$(command -v clang-10 || command -v clang)
CXX_BIN=$(command -v clang++-10 || command -v clang++)
unset CREPAIR_CC CREPAIR_CXX
echo "bug=$B bin=$BIN args=$ARGS"

rm -rf "$W"; mkdir -p "$W"
cp -a "$SRC" "$W/src"; cd "$W/src" || exit 1
make distclean > /dev/null 2>&1

CC="$CC_BIN" CXX="$CXX_BIN" \
CFLAGS="-g -O1 -fsanitize=address -fno-omit-frame-pointer -Dfabs_crepair=fabs" \
CXXFLAGS="-g -O1 -fsanitize=address -fno-omit-frame-pointer" \
LDFLAGS="-fsanitize=address" \
./configure --enable-static --disable-shared > "$W/configure.log" 2>&1 \
  || { echo "STATUS=configure_fail ($W/configure.log)"; exit 1; }

build() {
  ( { [ -d port ] && make -C port -j2; } ; make -C libtiff -j2 && make -C tools -j2 "$BIN" ) > "$W/build_$1.log" 2>&1
}
run_pov() {
  rm -f out.tiff
  timeout 60 ./tools/$BIN $ARGS > "$W/pov_$1.log" 2>&1
  echo $?
}
classify() {
  if [ "$2" -eq 124 ]; then echo "STATUS($1)=timeout"
  elif grep -q -E "AddressSanitizer|Assertion|runtime error" "$W/pov_$1.log" || [ "$2" -ge 128 ]; then
       echo "STATUS($1)=pov_fail (rc=$2)"
  else echo "STATUS($1)=plausible (rc=$2, expected_rc=$EXP)"; fi
}

T0=$(date +%s); build base || { echo "STATUS(baseline)=compile_fail ($W/build_base.log)"; exit 1; }
echo "build_sec=$(( $(date +%s) - T0 ))"
RC=$(run_pov base); classify base "$RC"; tail -3 "$W/pov_base.log"
grep -q "STATUS(base)=pov_fail" <<< "$(classify base "$RC")" || echo "WARNING: baseline did not trigger the expected failure; this is not a valid baseline test"

echo "== Patch: $PATCH (-p$STRIP)"
patch -p"$STRIP" --dry-run < "$PATCH" > "$W/apply.log" 2>&1 \
  || { echo "STATUS(patched)=apply_fail ($W/apply.log)"; cat "$W/apply.log"; exit 1; }
patch -p"$STRIP" < "$PATCH" >> "$W/apply.log" 2>&1
T0=$(date +%s); build fix || { echo "STATUS(patched)=compile_fail ($W/build_fix.log)"; exit 1; }
echo "rebuild_sec=$(( $(date +%s) - T0 ))"
RC=$(run_pov fix); classify fix "$RC"; tail -3 "$W/pov_fix.log"
