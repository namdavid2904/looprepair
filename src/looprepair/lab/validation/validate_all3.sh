#!/usr/bin/env bash
# Usage: OUT=/root/sonuc.csv /root/validate_all3.sh BUG1 BUG2 ...
OUT=${OUT:-/root/validate_all3.csv}
echo "bug,statuses" > "$OUT"
for B in "$@"; do
  P=$(ls /data_bak/data/vulnloc/libtiff/$B/dev-patch/* 2>/dev/null | head -1)
  timeout 900 /root/validate_bug2.sh libtiff/$B "${P:-}" > /root/val3_$B.out 2>&1
  W=""; grep -q WARNING /root/val3_$B.out && W=" WARNING_baseline_not_failing"
  echo "$B,$(grep -o 'STATUS([a-z]*)=[a-z_]*' /root/val3_$B.out | tr '\n' ' ')$W" >> "$OUT"
done
cat "$OUT"
