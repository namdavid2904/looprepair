#!/usr/bin/env bash
# One-time setup for the LoopRepair Docker lab.
# Usage: setup_lab.sh /path/to/Fino2020/LoopRepair
#
# Configurable environment:
#   IMAGE          Docker image
#   CONTAINER_NAME Container name
#   CONDA_PREFIX   Miniconda installation directory
#   CONDA_ENV      Python environment name

set -Eeuo pipefail

UPSTREAM="${1:?Usage: $0 /path/to/Fino2020/LoopRepair}"
UPSTREAM="$(cd "$UPSTREAM" && pwd)"

IMAGE=${IMAGE:-fino2020/looprepair:v1.0}
CONTAINER_NAME=${CONTAINER_NAME:-LoopRepair}
CONDA_PREFIX=${CONDA_PREFIX:-/root/miniconda3}
CONDA_ENV=${CONDA_ENV:-looprepair}
DATA_ROOT=${DATA_ROOT:-/data}
DATA_BACKUP_ROOT=${DATA_BACKUP_ROOT:-/data_bak}
MINICONDA=${MINICONDA:-Miniconda3-py39_4.12.0-Linux-x86_64.sh}

mkdir -p "$UPSTREAM/results" "$UPSTREAM/logs"

echo "== 1. Container =="
if docker ps -a --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"; then
  docker start "$CONTAINER_NAME" >/dev/null
  echo "Container $CONTAINER_NAME exists and is started."
else
  docker run -d --name "$CONTAINER_NAME" \
    -v "$UPSTREAM/results:/results" \
    -v "$UPSTREAM/logs:/logs" \
    -v "$UPSTREAM/src:/looprepair" \
    "$IMAGE" sleep infinity
fi

echo "== 2. Dataset backup =="
docker exec -e DATA_ROOT="$DATA_ROOT" -e DATA_BACKUP_ROOT="$DATA_BACKUP_ROOT" \
  "$CONTAINER_NAME" bash -c \
  '[ -d "$DATA_BACKUP_ROOT" ] && echo "Backup exists" || (cp -r "$DATA_ROOT" "$DATA_BACKUP_ROOT" && echo BACKUP_OK)'

echo "== 3. Miniconda =="
docker exec -e CONDA_PREFIX="$CONDA_PREFIX" -e MINICONDA="$MINICONDA" \
  "$CONTAINER_NAME" bash -c '
    if [ -x "$CONDA_PREFIX/bin/conda" ]; then
      echo "Conda exists: $CONDA_PREFIX"
    else
      cd /tmp
      wget -q "https://repo.anaconda.com/miniconda/$MINICONDA"
      bash "$MINICONDA" -b -p "$CONDA_PREFIX"
    fi
  '

echo "== 4. Python environment =="
docker exec -e CONDA_PREFIX="$CONDA_PREFIX" -e CONDA_ENV="$CONDA_ENV" \
  "$CONTAINER_NAME" bash -c '
    if [ -d "$CONDA_PREFIX/envs/$CONDA_ENV" ]; then
      echo "Environment exists: $CONDA_ENV"
    else
      env -u PYTHONPATH "$CONDA_PREFIX/bin/conda" create -y \
        -n "$CONDA_ENV" python=3.9.12
    fi
  '

echo "== 5. Requirements =="
docker cp "$UPSTREAM/requirements.txt" "$CONTAINER_NAME:/tmp/requirements.txt"
docker exec -e CONDA_PREFIX="$CONDA_PREFIX" -e CONDA_ENV="$CONDA_ENV" \
  "$CONTAINER_NAME" bash -c '
    env -u PYTHONPATH "$CONDA_PREFIX/envs/$CONDA_ENV/bin/pip" \
      install -q -r /tmp/requirements.txt
  '

echo "== 6. Import check =="
docker exec -e CONDA_PREFIX="$CONDA_PREFIX" -e CONDA_ENV="$CONDA_ENV" \
  "$CONTAINER_NAME" bash -c '
    env -u PYTHONPATH "$CONDA_PREFIX/envs/$CONDA_ENV/bin/python" -c \
      "import openai, tree_sitter, loguru, json_repair; print(\"IMPORTS_OK\")"
  '
