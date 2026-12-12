#!/usr/bin/env bash
OUT=/root/validate_all.csv
echo "bug,patch_file,statuses" > $OUT
for D in /data_bak/data/vulnloc/libtiff/*/dev-patch; do
  BUG=$(basename "$(dirname "$D")")
  P=$(ls "$D"/* 2>/dev/null | head -1)
  timeout 900 /root/validate_bug.sh libtiff/$BUG "$P" > /root/val_$BUG.out 2>&1
  S=$(grep -o 'STATUS([a-z]*)=[a-z_]*' /root/val_$BUG.out | tr '\n' ' ')
  echo "$BUG,$(basename "$P"),${S:-no_status}" >> $OUT
done
cat $OUT
