# Lab adapter

Batuhan owns `looprepair.lab`. `DockerLab` implements the frozen `LabAdapter` protocol against the `fino2020/looprepair:v1.0` container. Guide signals from analyze feed ranking. Offline tests cover construction and input handling without Docker, KLEE, or network.

The CLI selects DockerLab with a validation engine. See [From the CLI](#from-the-cli). Historical timing tables below come from earlier container measurements. End-to-end CLI smoke with Docker is documented in `docs/reproduce.md`.

## Adapter methods

| Method | What it does |
|---|---|
| `rebuild` | Runs container `lab_ctl.py rebuild` (upstream `Scenario.rebuild(prebuild=True)`). |
| `analyze` | Runs container `lab_ctl.py analyze`. Paths on `AnalyzeResult` are container paths. `metadata["guide_baseline"]` holds unpatched `GuideSignals`. `metadata["vulnerable_locations"]` lists `{file, line, constraint?}` parsed from CrashRepair `localization.json`. Malformed localization fails analyze. |
| `validate` | Delegates to the injected validator (`ValidationEngine`). Raises `LabError` if none is configured. |
| `analyze_for_guide` | Runs container `lab_ctl.py guide`: apply the candidate, rebuild, analyze while patched, read taint evidence, revert source, and restore baseline analysis. The candidate file is resolved like validation (absolute path, path relative to the source tree, or a unique basename). `metadata["diff"]` works as well as a line range. With default `restore_build=True`, DockerLab then runs the validator’s clean `prepare()` so binaries match the restored source. Failure or timeout raises `LabError` so the orchestrator does not refine blind. |

```python
runner = DockerRunner()
lab = DockerLab(runner, validator=ValidationEngine(runner, runs_root="runs"))
signals = lab.analyze_for_guide(scenario, candidate)  # candidate.metadata["file"] required
```

Container scripts under `lab/container/` are copied into the container on first use (default `/opt/looprepair_lab`) and run with the image Python. Each command ends with one stdout line of the form `LABCTL_RESULT {json}`.

## Guide signals

`GuideSignals.cwe` is upstream’s `bug_type`. Fields `sink` and `taint_summary` are human-readable summaries. Ranking evidence lives under `metadata["evidence"]`:

- `log_lines`
- `statements` (unique `file:line` in target code, excluding library paths under `/klee` and `/opt/zlib`)
- `total_statements` (heuristic count in files the trace touched)
- `sink` with `file`, `line`, `function`, `message`, and `text`, taken from KLEE `*.err` when possible, otherwise from the last target record in the trace

## Ranking configs

Shared ranking helpers live under repair. The lab package exposes a thin wrapper that builds `GuideSignals` and calls them.

| Config | Score | keep_k | Sink check | Use |
|---|---|---|---|---|
| `RankingConfig.paper()` | TSC = statements / total | 1 | yes | Paper section 3.3 |
| `RankingConfig.upstream()` | `taint.log` line count | 2 | no | Upstream `scenario.py` style |
| `RankingConfig.disabled()` | none | 1 | no | Ablation without ranking |

`rank(items, baseline_signals, config)` returns `selected`, `ranked`, `rejected` (with reasons), and `effective_features` with `{"trace_ranking": bool}` for campaign attestation.

Sink comparison defaults to `sink_match="text"` (file, function, and normalized source line). A patch that inserts lines moves the crash line, so `"loc"` matching can reject patches that are still useful under text matching.

## Measured on CVE-2016-3186 (real KLEE runs, 2026-12-13)

| Candidate | Statements | Total | TSC | Log lines | Sink |
|---|---|---|---|---|---|
| baseline | 32 | 379 | 0.084433 | 47828 | 355 |
| no-op comment | 32 | 379 | 0.084433 | 47828 | 356 |
| assert changed | 32 | 379 | 0.084433 | 47828 | 355, different text |
| tainted `if` guard | 33 | 381 | 0.086614 | 47834 | 358 |

Paper config selects the guard and rejects the changed assert. Location-style sink matching would reject both shifted patches and keep the one with the changed sink text.

## Assumptions for the writeup

**Without ranking.** We treat the ablation as “keep the newest failing patch with no quality score.” The paper does not spell that fallback out.

**Statement totals.** `total_statements` is a heuristic that drops blank lines, comments, preprocessor lines, and lone braces. The paper does not define the exact total.

**Missing analysis.** Evidence exists only where upstream analysis finishes. On our smoke machines CVE-2017-7595 and CVE-2016-5314 were killed for memory around 7.6 GB, so those cases fail closed (`analyze` skip or `analyze_for_guide` raises).

**After guide.** Source is restored. With `restore_build=True`, binaries are rebuilt clean before the next validate.

## Checks

```bash
make lint test                        # no Docker
python -m looprepair.lab.e2e_check    # needs the container, about 12 minutes
```

## From the CLI

`--lab docker` builds `DockerLab` with a `ValidationEngine` that shares one `DockerRunner`, writes under `--runs-dir`, and uses the run’s `config_fingerprint` for baseline caching. Docker is touched only when the run starts.

`--bug-json` is the **container** path to VulnLoc `bug.json`. It must be absolute. The host does not check that the file exists inside the container.

`--repair mock` or `--repair openai` also needs `--repair-input`: a **host** JSON with `source`, `expected_behavior`, `first_line`, and `source_file` (relative to the bug’s source directory). For mock, include `patched_function` or `mock_response`. `first_line` must match the real file in the container because validation replaces that line range.

`--container` names the running container (default `LoopRepair`, as created by `setup_lab.sh`).

```bash
looprepair repair --lab docker --repair mock \
  --project libtiff --vul-id CVE-2016-3186 \
  --bug-json /data/vulnloc/libtiff/CVE-2016-3186/bug.json \
  --repair-input inputs/libtiff-CVE-2016-3186.json \
  --work-dir work/3186 --runs-dir runs
```

Batch rows use the same split of container `bug_json` and host `repair_input`:

```json
{"project": "libtiff", "vul_id": "CVE-2016-3186", "bug_json": "/data/vulnloc/libtiff/CVE-2016-3186/bug.json", "repair_input": "inputs/libtiff-CVE-2016-3186.json"}
```
