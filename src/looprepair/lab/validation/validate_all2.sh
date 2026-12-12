#!/usr/bin/env bash
OUT=/root/validate_all2.csv
echo "bug,statuses" > $OUT
for B in "$@"; do
  P=$(ls /data_bak/data/vulnloc/libtiff/$B/dev-patch/* 2>/dev/null | head -1)
  timeout 900 /root/validate_bug2.sh libtiff/$B "${P:-}" > /root/val2_$B.out 2>&1
  echo "$B,$(grep -o 'STATUS([a-z]*)=[a-z_]*' /root/val2_$B.out | tr '\n' ' ')" >> $OUT
done
cat $OUT
