# Lab (P1): Docker lab for LoopRepair

## Run it yourself
Needs: Docker in Linux/WSL2, about 60 GB free disk, 8 GB RAM, 4 cores.
Do NOT copy the upstream code into this repo. Clone it next to this repo:

    git clone https://github.com/Fino2020/LoopRepair.git ../upstream-looprepair
    bash src/looprepair/lab/smoke_check.sh                          # pulls the image (~50.8 GB, ~32 min), checks Docker
    bash src/looprepair/lab/setup_lab.sh ../upstream-looprepair     # container + Python 3.9 env
    bash src/looprepair/lab/run_analyze.sh                          # analysis on libtiff CVE-2016-3186 (~4 min)

Windows without Docker: use `smoke_check.ps1` only to see what is missing.
Do not run upstream `run.py`: it takes no arguments and runs all 53 bugs.
Never put an API key in this repo. The key goes only into your local upstream clone (`src/looprepair/LLMRepair.py`, lines 12-13).

## Results so far (one machine: Windows 10, WSL2 Ubuntu 26.04, 4 cores, 7.7 GB RAM)
| Item | Result |
|---|---|
| Image | fino2020/looprepair:v1.0, sha256:487d54cd..., 50.8 GB, pull 32 min |
| Image OS / Python | Ubuntu 18.04; python = 2.7.17, also 3.6 and 3.8; no conda |
| Python used | Miniconda 4.12.0, Python 3.9.12 (README asks for 3.9.11) |
| Analysis, libtiff CVE-2016-3186 | success, 4 min 15 s wall (CRepair 3.92 min: concrete 2.03, concolic 1.73, localization 0.09) |
| LLM repair step | NOT run yet (no API key) |

## Findings about the upstream artifact
1. `run.py` runs all 53 bugs; one bug needs `exec.sh <project> <bug>`.
2. `exec.sh` calls plain `python` (2.7 in the image); put the conda env first in PATH.
3. Current Miniconda does not install (glibc 2.27 in the image).
4. `exec.sh` runs with `--no-fuzzing`; the paper uses fuzzing for extra PoVs.
5. Ranking in `scenario.py` (read from code, not yet run): the score `impact_lines` is the number of lines in KLEE's `taint.log`, not a coverage ratio; the top 2 candidates are kept (paper: top 1); no taint-sink check found; the CWE filter removes items from a list while looping over it (possible issue, not verified).
