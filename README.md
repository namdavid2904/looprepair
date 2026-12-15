# LoopRepair

CS 520 team repo for replicating and extending the ICSE 2026 LoopRepair paper on VulnLoc+.

We did not ship one giant script. The runner is a typed Python package: a control-plane orchestrator and CLI, a Docker lab adapter, a validation engine, a repair engine (including location prediction and refine-time ranking), and an offline experiment suite. Packages talk only through frozen contracts. CI runs a few hundred tests offline so you do not need Docker or an API key just to check the plumbing.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test
make lint
looprepair smoke-status
```

`smoke-status` uses offline fakes. For a real lab: `--lab docker` against the LoopRepair container ([lab guide](docs/LAB_ADAPTER.md#from-the-cli)). Optional ablation flags: `--location-prediction` and `--trace-ranking` (default off). Batch summaries count `ok` / `error` / `unprocessed`; report-write failure exits 1; work-dir or batch-root failure exits 2.

## Reproducing the final report

December 15, 2026 run artifacts live under `experiments/final-report-runs/`. [docs/reproduce.md](docs/reproduce.md) has the commands that regenerate each table.

## How the pieces fit

| Piece | Doc |
|---|---|
| Control plane, CLI, resume, fingerprints | [docs/CONTROL.md](docs/CONTROL.md) |
| Docker lab + ranking signals | [docs/LAB_ADAPTER.md](docs/LAB_ADAPTER.md) |
| Repair / OpenAI / location prediction | [docs/REPAIR_ENGINE.md](docs/REPAIR_ENGINE.md) |
| Offline experiment suite | [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md) |
| Who owns what | [docs/TEAM.md](docs/TEAM.md) |
| Layout | [docs/STRUCTURE.md](docs/STRUCTURE.md) |

```text
CLI → orchestrator
        → lab: rebuild / analyze / validate / guide
        → repair: generate / (predict+) refine
        → runs/…/report.json
```

## Who owns what

| Person | Area | Responsibility |
|---|---|---|
| **Nam** | `control/`, `cli/`, leads `contracts/` | Stage machine, CLI, checkpoints, resume, `report.json`, feature fingerprints |
| **Batuhan** | `lab/` | Docker lab, analyze, `vulnerable_locations`, guide signals |
| **Aarya** | `validation/` | Patch apply, ASan / PoV validation, contamination guards |
| **Gaurang** | `repair/`, `prompts/`, `platform/` | Generate/refine, location prediction, ranking, OpenAI budget, experiment suite |
| **Everyone** | `tests/<same-name>/` | Tests next to the package you own |

## Outside this repo

- Docker image `fino2020/looprepair:v1.0` (VulnLoc+, CrashRepair, KLEE)
- Read-only upstream: https://github.com/Fino2020/LoopRepair
