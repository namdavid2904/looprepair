# Experimental Docker Lab and Validation (P1)

## Scope

This PR provides an experimental Docker bootstrap and shell-based validation
workflow for the upstream LoopRepair artifact.

It does **not** implement or integrate a LoopRepair `LabAdapter`.
A proper LabAdapter implementation and integration are out of scope and may
be addressed in a follow-up PR.

The scripts are intended for reproducible local experimentation. Results
reported below are from one machine and should not be treated as general
performance guarantees.

## Requirements

- Docker on Linux or WSL2
- Approximately 60 GB of free disk space
- 8 GB RAM and 4 CPU cores recommended

## Docker setup and analysis

Clone the upstream repository next to this repository:

    git clone https://github.com/Fino2020/LoopRepair.git ../upstream-looprepair

Run the environment checks and setup from this repository:

    bash src/looprepair/lab/smoke_check.sh
    bash src/looprepair/lab/setup_lab.sh ../upstream-looprepair

Run the single-bug upstream analysis:

    bash src/looprepair/lab/run_analyze.sh libtiff CVE-2016-3186

The analysis performs the upstream KLEE taint and localization workflow.
It does not run the LLM repair step and does not require an API key.

The smoke-check and analysis logs are written outside the repository by
default. Their locations can be changed with `LOG_ROOT`.

## Validation scripts

The validation scripts use the dataset and Python environment inside the
configured Docker container. Copy the validation directory into the container:

    docker cp src/looprepair/lab/validation LoopRepair:/tmp/validation

Run one bug:

    docker exec LoopRepair bash /tmp/validation/validate_bug.sh libtiff/CVE-2016-3186

Run a batch of bugs:

    docker exec LoopRepair bash /tmp/validation/validate_all.sh CVE-2016-10092 CVE-2016-10094

The per-bug validator accepts:

    validate_bug.sh PROJECT/BUG [patch_file] [strip=1]

The batch runner accepts one or more libtiff bug IDs and looks for patches under
`PATCH_ROOT/libtiff/BUG/dev-patch`. With the default setup, the dataset backup
is created at `/data_bak`, so the default patch root is
`/data_bak/data/vulnloc`.

Important configuration variables:

| Variable | Default | Purpose |
|---|---|---|
| `VULNLOC_ROOT` | `/data/vulnloc` | VulnLoc dataset root |
| `PYTHON_BIN` | `/root/miniconda3/envs/looprepair/bin/python` | Python executable |
| `WORK_ROOT` | `/tmp/looprepair-validation` | Per-bug temporary files |
| `PATCH_ROOT` | `/data_bak/data/vulnloc` | Patch dataset root for batch runs |
| `RESULT_ROOT` | `/tmp/looprepair-validation-results` | Batch CSV and logs |
| `TIMEOUT` | `60` / `900` | PoV / batch timeout in seconds |
| `SAN_OVERRIDE` | unset | Optional sanitizer override |
| `OPT` | `-O1` | Compiler optimization level |

Pass non-default values to `docker exec` with `-e`. For example:

    docker exec -e VULNLOC_ROOT=/data/vulnloc LoopRepair \
      bash /tmp/validation/validate_bug.sh libtiff/CVE-2016-3186

Validation outputs are written to temporary directories by default and are
not committed as raw experiment artifacts.

## Results so far

Environment: Windows 10, WSL2 Ubuntu 26.04, 4 cores, 7.7 GB RAM.

| Item | Result |
|---|---|
| Image | `fino2020/looprepair:v1.0`, 50.8 GB, pull approximately 32 min |
| Image OS / Python | Ubuntu 18.04; Python 2.7.17, also 3.6 and 3.8; no conda |
| Python used | Miniconda 4.12.0, Python 3.9.12 |
| Analysis, libtiff CVE-2016-3186 | Success, 4 min 15 s wall time |
| LLM repair step | Not run; no API key configured |

## Findings about the upstream artifact

1. `run.py` runs all 53 bugs; `exec.sh` supports running one project/bug.
2. `exec.sh` calls plain `python`; the conda environment must be first in `PATH`.
3. The image does not include the required conda environment; setup installs Miniconda.
4. `exec.sh` runs with `--no-fuzzing`; the paper uses fuzzing for additional PoVs.
5. Ranking observations in `scenario.py` are static code findings and have not
   all been experimentally verified: `impact_lines` counts lines in KLEE's
   `taint.log`, the implementation keeps the top two candidates, no taint-sink
   check was found, and the CWE filter may mutate a list while iterating.

## Limitations

- This is an experimental shell-based bootstrap and validation workflow, not
  a production-ready adapter.
- The validation workflow depends on the upstream Docker image and the
  expected dataset layout inside the container.
- LLM repair is not exercised by the documented analysis command.
- Upstream behavior and static code findings may require further verification.
