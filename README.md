# LoopRepair

This repository reproduces and extends **Well Begun is Half Done: Location-Aware and Trace-Guided Iterative Automated Vulnerability Repair** (LoopRepair, ICSE 2026), available at [arXiv:2512.20203](https://arxiv.org/abs/2512.20203). The paper evaluates iterative LLM repair on VulnLoc+, with location prediction before patch generation and taint-trace ranking when a candidate fails. Upstream source and the published Docker image are at [Fino2020/LoopRepair](https://github.com/Fino2020/LoopRepair) and `fino2020/looprepair:v1.0`.

We did not keep one long controller script. The pipeline is a typed Python package. Packages share only frozen types under `src/looprepair/contracts/`. The control plane owns the stage machine, CLI, checkpoints, resume, and `report.json`. The lab talks to the authors’ container for rebuild, analyze, and guide. Validation applies the candidate, rebuilds with ASan, and replays original PoVs. Repair calls the model to generate and refine. When `--location-prediction` is on, repair runs a two-call path (predict hunk sequence, then patch) with durable predict checkpoints. When `--trace-ranking` is on, refine ranks against `guide_baseline` before another paid call. Both flags default off so smoke matches the paper’s without-both style setup. An offline experiment suite imports run folders into campaign tables for RQ1–RQ4. Continuous integration runs several hundred tests without Docker or a live API key.

## Architecture

```text
cli → control (orchestrator)
        → lab (Docker / fake) → validation
        → repair (generate / location predict / refine)
        → runs/<project>/<vul_id>/<run_id>/report.json
        → platform (offline campaign import)
```

Package boundaries, ownership, and external edges (Docker image, OpenAI, run tree, campaigns) are in [docs/diagrams/architecture.md](docs/diagrams/architecture.md). Stage order, location-prediction and ranking paths, and resume rules are in [docs/diagrams/workflow.md](docs/diagrams/workflow.md).

| Package | Role |
|---|---|
| `contracts/` | Shared schemas. Change only with team agreement. |
| `cli/` | Typer commands and adapter registry (`fake` / `mock` / `openai`, `fake` / `docker`). |
| `control/` | Settings, fingerprint, orchestrator, `ArtifactStore`, predict-checkpoint binder. |
| `lab/` | DockerLab, container scripts, guide signals, ranking wrappers. |
| `repair/` | Base generate/refine, OpenAI provider, ranking helpers, location prediction. |
| `validation/` | Patch apply, baseline crash check, PoV replay, contamination guards. |
| `platform/` | Cohorts, evidence import, SQLite campaigns, review packets, RQ tables. |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make test
make lint
looprepair smoke-status
```

`smoke-status` drives offline fake adapters. For a real container, pass `--lab docker` and follow the [lab guide](docs/LAB_ADAPTER.md#from-the-cli). A batch summary reports `ok`, `error`, and `unprocessed` counts. A report storage failure exits with code 1. A work-directory or batch-root creation failure exits with code 2.

## Reproducing the final report

Committed artifacts from the December 15, 2026 runs live under `experiments/final-report-runs/`. Commands that regenerate each report table are in [docs/reproduce.md](docs/reproduce.md).

The preliminary RQ3 ablation report and its eight run-level evidence bundles are documented in [docs/RQ3_ABLATION_REPORT.md](docs/RQ3_ABLATION_REPORT.md) and archived under `experiments/final-report-runs/rq3/`.

## Documentation

| Topic | Document |
|---|---|
| RQ3 ablation report | [docs/RQ3_ABLATION_REPORT.md](docs/RQ3_ABLATION_REPORT.md) |
| Architecture diagram | [docs/diagrams/architecture.md](docs/diagrams/architecture.md) |
| Workflow diagrams | [docs/diagrams/workflow.md](docs/diagrams/workflow.md) |
| Control plane, CLI, resume, fingerprints | [docs/CONTROL.md](docs/CONTROL.md) |
| Docker lab and guide signals | [docs/LAB_ADAPTER.md](docs/LAB_ADAPTER.md) |
| Repair, OpenAI, location prediction | [docs/REPAIR_ENGINE.md](docs/REPAIR_ENGINE.md) |
| Offline experiment suite | [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md) |
| Ownership | [docs/TEAM.md](docs/TEAM.md) |
| Repository layout | [docs/STRUCTURE.md](docs/STRUCTURE.md) |

## Who owns what

| Person | Area | Responsibility |
|---|---|---|
| **Nam** | `control/`, `cli/`, leads `contracts/`, location prediction in `repair/` | Stage machine, CLI, checkpoints, resume, `report.json`, feature fingerprints, predict→generate |
| **Batuhan** | `lab/` | Docker lab, rebuild and analyze, guide signals, lab ranking wrappers |
| **Aarya** | `validation/` | Patch application, ASan and PoV checks, contamination guards |
| **Gaurang** | `repair/` base path, `prompts/`, `platform/` | OpenAI provider and budget, prompts, refine ranking helpers, experiment suite |
| **Everyone** | `tests/<same-name>/` | Tests next to the package you own |

## Outside this repository

The VulnLoc+ tree, CrashRepair, and KLEE ship inside `fino2020/looprepair:v1.0`. Upstream source for reference is https://github.com/Fino2020/LoopRepair. This checkout does not vendor those C trees.
