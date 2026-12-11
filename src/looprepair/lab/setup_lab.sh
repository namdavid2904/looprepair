#!/usr/bin/env bash
# One-time lab setup for the LoopRepair Docker image (run inside WSL2 Ubuntu / Linux).
# Usage: bash src/looprepair/lab/setup_lab.sh /path/to/clone/of/Fino2020/LoopRepair
# Safe to run again: every step is skipped if it is already done.
set -euo pipefail

UPSTREAM="${1:?Give the path to your clone of https://github.com/Fino2020/LoopRepair}"
UPSTREAM="$(cd "$UPSTREAM" && pwd)"
IMAGE="fino2020/looprepair:v1.0"
NAME="LoopRepair"
MINICONDA="Miniconda3-py39_4.12.0-Linux-x86_64.sh"   # newer Miniconda needs glibc >= 2.28; the image has 2.27

mkdir -p "$UPSTREAM/results" "$UPSTREAM/logs"

echo "== 1. container =="
if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  docker start "$NAME" >/dev/null
  echo "container $NAME exists, started"
else
  docker run -d --name "$NAME" \
    -v "$UPSTREAM/results:/results" \
    -v "$UPSTREAM/logs:/logs" \
    -v "$UPSTREAM/src:/looprepair" \
    "$IMAGE" sleep infinity
fi

echo "== 2. backup of /data (13 GB, only if no backup yet) =="
docker exec "$NAME" bash -c '[ -d /data_bak ] && echo "backup exists" || (cp -r /data /data_bak && echo BACKUP_OK)'

echo "== 3. Miniconda =="
docker exec "$NAME" bash -c "[ -x /root/miniconda3/bin/conda ] && echo 'conda exists' || (cd /tmp && wget -q https://repo.anaconda.com/miniconda/$MINICONDA && bash $MINICONDA -b -p /root/miniconda3)"

echo "== 4. Python 3.9 environment =="
docker exec "$NAME" bash -c '[ -d /root/miniconda3/envs/looprepair ] && echo "env exists" || env -u PYTHONPATH /root/miniconda3/bin/conda create -y -n looprepair python=3.9.12'

echo "== 5. requirements =="
docker cp "$UPSTREAM/requirements.txt" "$NAME:/tmp/requirements.txt"
docker exec "$NAME" bash -c 'env -u PYTHONPATH /root/miniconda3/envs/looprepair/bin/pip install -q -r /tmp/requirements.txt'

echo "== 6. check =="
docker exec "$NAME" bash -c 'env -u PYTHONPATH /root/miniconda3/envs/looprepair/bin/python -c "import openai, tree_sitter, loguru, json_repair; print(\"IMPORTS_OK\")"'
