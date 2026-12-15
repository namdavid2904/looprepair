# LoopRepair

CS 520 team repository for replicating and extending the ICSE 2026 LoopRepair paper on VulnLoc+.

We rebuilt the pipeline as a typed Python package instead of one long script. The control plane owns the stage machine and CLI. The lab talks to the authors’ Docker image. Validation applies patches and replays PoVs. Repair calls the model to generate and refine candidates. An offline experiment suite turns run folders into campaign tables. Packages share only the frozen contracts under `src/looprepair/contracts/`. Continuous integration runs several hundred tests without Docker or a live API key, so the plumbing can be checked on a laptop.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test
make lint
looprepair smoke-status
```

`smoke-status` drives offline fake adapters. For a real container, pass `--lab docker` and follow the [lab guide](docs/LAB_ADAPTER.md#from-the-cli). Ablation flags `--location-prediction` and `--trace-ranking` default to off so smoke matches the paper’s without-both style setup. A batch summary reports `ok`, `error`, and `unprocessed` counts. A report storage failure exits with code 1. A work-directory or batch-root creation failure exits with code 2.

## Reproducing the final report

Committed artifacts from the December 15, 2026 runs live under `experiments/final-report-runs/`. The commands that regenerate each report table are in [docs/reproduce.md](docs/reproduce.md).

## Documentation map

| Topic | Document |
|---|---|
| Control plane, CLI, resume, fingerprints | [docs/CONTROL.md](docs/CONTROL.md) |
| Docker lab and guide signals | [docs/LAB_ADAPTER.md](docs/LAB_ADAPTER.md) |
| Repair, OpenAI, location prediction | [docs/REPAIR_ENGINE.md](docs/REPAIR_ENGINE.md) |
| Offline experiment suite | [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md) |
| Ownership | [docs/TEAM.md](docs/TEAM.md) |
| Repository layout | [docs/STRUCTURE.md](docs/STRUCTURE.md) |

```text
CLI → orchestrator
        → lab: rebuild, analyze, validate, guide
        → repair: generate, optional location predict, refine
        → runs/.../report.json
```

## Who owns what

| Person | Area | Responsibility |
|---|---|---|
| **Nam** | `control/`, `cli/`, leads `contracts/`, location prediction in `repair/` | Stage machine, CLI, checkpoints, resume, `report.json`, feature fingerprints, location-aware predict→generate |
| **Batuhan** | `lab/` | Docker lab, rebuild and analyze, guide signals, lab ranking wrappers |
| **Aarya** | `validation/` | Patch application, ASan and PoV checks, contamination guards |
| **Gaurang** | `repair/` base path, `prompts/`, `platform/` | OpenAI provider and budget, prompts, refine ranking helpers, experiment suite |
| **Everyone** | `tests/<same-name>/` | Tests next to the package you own |

## Outside this repository

The VulnLoc+ tree, CrashRepair, and KLEE ship inside the Docker image `fino2020/looprepair:v1.0`. Upstream source for reference is https://github.com/Fino2020/LoopRepair.
