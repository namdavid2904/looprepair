# Reproducing the final report

Every table in the final report comes from runs made on December 15, 2026. Their artifacts are committed under `experiments/final-report-runs/`. This page shows how to regenerate each one.

| Report table | Section | Artifacts | How to reproduce |
|---|---|---|---|
| KLEE analysis timing (CVE-2016-3186) | 3.2 | `analysis-logs/` | Step 3 |
| Developer-fix control run | 3.2, 4.3 | `runs-docker/` | Step 5 |
| RQ1 smoke results | 3.2 | `runs-exp1/`, `logs/` | Step 6 |
| RQ2 patch review | 3.2 | `runs-exp1/*/candidate_attempt_*.json` | Step 7 |
| RQ3 preliminary ablation | RQ3 | `experiments/final-report-runs/rq3/` | Step 9 (rerun) |
| RQ4 runs and recovery trial | 4.3 | `runs-exp1/`, `runs-rq4/` | Steps 6 and 8 |
| CVE-2016-5314 memory kill | 3.2 | `analysis-logs/` | Step 4 |

## Requirements

- An x86-64 Linux host is easiest. Apple Silicon works under Docker Desktop with Rosetta, but runs about 1.7× slower.
- Docker with at least 16 GB of memory, and about 120 GB of disk for the image, the backed-up dataset, and builds.
- Python 3.11 for the `looprepair` package.
- An `OPENAI_API_KEY` for the `gpt-4o-mini-2024-07-18` runs. All runs together cost well under $1. The model snapshot is scheduled to be retired on January 14, 2027.
- About 2 hours in total, most of it downloading the image and running KLEE.

These steps reproduce the committed without-both style smoke. Location prediction and trace ranking stay off unless you pass `--location-prediction` or `--trace-ranking` for ablation arms.

## 1. Install the package

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
make lint test           # offline. No Docker or network needed.
```

## 2. Set up the lab container

```bash
git clone https://github.com/Fino2020/LoopRepair.git ../upstream-looprepair
export DOCKER_DEFAULT_PLATFORM=linux/amd64     # Apple Silicon only
bash src/looprepair/lab/setup_lab.sh ../upstream-looprepair   # pulls ~51 GB on first run
```

The script should end with `IMPORTS_OK`. On macOS, if the folder you cloned into is under `~/Desktop` or `~/Documents`, Docker Desktop needs permission for it (System Settings → Privacy & Security → Files and Folders).

## 3. Check KLEE analysis (timing table)

```bash
time bash src/looprepair/lab/run_analyze.sh libtiff CVE-2016-3186
```

Expect `CRepair finished successfully`, with the crash in `readextension` at `tools/gif2tiff.c:355`. Our run took 7.4 minutes on an Apple M5 under Rosetta and 4.3 minutes on x86 under WSL2.

## 4. Check the CVE-2016-5314 analysis

```bash
bash src/looprepair/lab/run_analyze.sh libtiff CVE-2016-5314 2>&1 | tail -40
```

With a 16 GB Docker limit, upstream's `Repair.py` is `Killed` during "collecting tainted concrete values", after about 4.4 minutes.

## 5. Developer-fix control run

```bash
python3 scripts/repro/make_inputs.py          # writes inputs/ from the container's sources
looprepair repair --lab docker --repair mock \
  --project libtiff --vul-id CVE-2016-3186 \
  --bug-json /data/vulnloc/libtiff/CVE-2016-3186/bug.json \
  --repair-input inputs/libtiff-CVE-2016-3186.json \
  --work-dir work/3186 --runs-dir runs-docker --run-id smoke-3186-1 --no-resume
```

Expected: `final_outcome=accept plausible=True llm_calls=1`.

## 6. RQ1 smoke runs (Experiment 1)

```bash
export OPENAI_API_KEY=...
for CVE in CVE-2016-3186 CVE-2017-7595 CVE-2016-5314; do
  time looprepair repair --lab docker --repair openai --ledger runs-exp1/budget.sqlite \
    --project libtiff --vul-id $CVE \
    --bug-json /data/vulnloc/libtiff/$CVE/bug.json \
    --repair-input inputs/openai-libtiff-$CVE.json \
    --work-dir work/exp1-$CVE --runs-dir runs-exp1 \
    --run-id exp1-$CVE --no-resume --max-attempts 2 2>&1 | tee logs-exp1-$CVE.txt
done
```

Our results:

| Case | Outcome |
|---|---|
| CVE-2016-3186 | accept at attempt 1 |
| CVE-2017-7595 | accept at attempt 2 |
| CVE-2016-5314 | `error` (analysis killed for memory) |

LLM sampling is not deterministic, so attempts and patches can differ between reruns.

## 7. RQ2 patch review

```bash
python3 scripts/repro/compare_patches.py runs-exp1
```

This prints each accepted patch as a diff against the original function, followed by the developer fix where VulnLoc+ ships one (`dev-patch/`). The report's verdicts come from comparing these by hand.

## 8. RQ4 recovery trial

```bash
CMD="looprepair repair --lab docker --repair openai --ledger runs-exp1/budget.sqlite \
  --project libtiff --vul-id CVE-2016-3186 \
  --bug-json /data/vulnloc/libtiff/CVE-2016-3186/bug.json \
  --repair-input inputs/openai-libtiff-CVE-2016-3186.json \
  --work-dir work/rq4 --runs-dir runs-rq4 --run-id rq4-recovery"
$CMD --no-resume      # press Ctrl+C after about 2 minutes, during rebuild
$CMD --resume         # immediately: fails while the orphaned in-container build runs
docker exec LoopRepair bash -c 'ps -eo pid,etime,cmd | grep -E "configure|make|cc1" | grep -v grep'   # wait until empty
$CMD --resume         # completes: accept
```

## 9. RQ3 ablation (preliminary two-case execution)

The committed evidence is under `experiments/final-report-runs/rq3/`. It contains eight runs: two VulnLoc+ `libtiff` cases (`CVE-2016-3186` and `CVE-2017-7595`) across four ablation arms. This is a preliminary two-case subset, not the planned 15-case evaluation.

Use the Docker and package setup from Steps 1–2. Start the container and regenerate the input files:

```bash
docker start LoopRepair
python3 scripts/repro/make_inputs.py
export OPENAI_API_KEY=...
```

The four arms are:

| Arm | Location prediction | Trace ranking |
|---|---|---|
| Full | enabled | enabled |
| Without Location | disabled | enabled |
| Without Ranking | enabled | disabled |
| Without Both | disabled | disabled |

All eight committed runs used `gpt-4o-mini-2024-07-18` and recorded `accept`, `plausible=true`, one attempt, and one LLM call. Location prediction ran in the enabled arms. No run reached the refine stage, so trace ranking was not exercised. The patches were not independently reviewed for semantic correctness.

LLM output is nondeterministic. The original base revision and local localization parsing fix are recorded in `experiments/final-report-runs/rq3/rq3_provenance.txt`.

Run the eight case-arm combinations sequentially. The output directory is separate from the committed evidence:

```bash
set -euo pipefail

MODEL=gpt-4o-mini-2024-07-18
OUT=experiments/out/rq3-rerun
RUNS="$OUT/runs"
LEDGER="$OUT/budget.sqlite"
mkdir -p "$RUNS" work

for CVE in CVE-2016-3186 CVE-2017-7595; do
  for ARM in full without-location without-ranking without-both; do
    case "$ARM" in
      full)
        FEATURES=(--location-prediction --trace-ranking)
        ;;
      without-location)
        FEATURES=(--no-location-prediction --trace-ranking)
        ;;
      without-ranking)
        FEATURES=(--location-prediction --no-trace-ranking)
        ;;
      without-both)
        FEATURES=(--no-location-prediction --no-trace-ranking)
        ;;
    esac

    ID="rq3-$ARM-$CVE"
    time looprepair repair --lab docker --repair openai \
      --model-name "$MODEL" --experiment-id rq3 \
      --ledger "$LEDGER" \
      --project libtiff --vul-id "$CVE" \
      --bug-json "/data/vulnloc/libtiff/$CVE/bug.json" \
      --repair-input "inputs/openai-libtiff-$CVE.json" \
      --work-dir "work/$ID" --runs-dir "$RUNS" \
      --run-id "$ID" --no-resume --max-attempts 2 \
      "${FEATURES[@]}"
  done
done
```
Do not run two cases simultaneously: validation edits benchmark sources inside the shared container. Keep the Docker container running throughout the experiment. Never commit the API key or the local rerun ledger.


## Notes

- Validation edits benchmark sources inside the container. `setup_lab.sh` keeps a pristine copy in `/data_bak`. Do not run two cases on the same container at once.
- Keep the host awake during runs (for example with `caffeinate -dims` on macOS).
- `work/` holds scratch builds and is not committed.
