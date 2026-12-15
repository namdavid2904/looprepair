# Lab adapter and ranking (P1)

`looprepair.lab.docker_lab.DockerLab` implements the frozen `LabAdapter` Protocol against the
`fino2020/looprepair:v1.0` container. `looprepair.lab.ranking` ranks failing patches from the
`GuideSignals` it returns. Tests need no Docker, KLEE or network.

The CLI can select `DockerLab` with the validation adapter (see [From the CLI](#from-the-cli)). Offline tests verify adapter construction and input handling. The historical measurements below predate that CLI integration. Live CLI behavior remains unverified for PR #11.

| `LabAdapter` method | Implementation |
|---|---|
| `rebuild` | container `lab_ctl.py rebuild` (upstream `Scenario.rebuild(prebuild=True)`) |
| `analyze` | container `lab_ctl.py analyze` (upstream `Scenario.analyze`, cached by upstream). Paths in `AnalyzeResult` are **container paths**. `metadata["guide_baseline"]` holds the unpatched `GuideSignals`. `metadata["vulnerable_locations"]` is a list of `{file, line, constraint?}` parsed from CrashRepair `localization.json` (malformed localization fails analyze). |
| `validate` | delegates to the injected validator (PR #4 `ValidationEngine`); raises `LabError` if none |
| `analyze_for_guide` | container `lab_ctl.py guide`: apply candidate, rebuild, analyze, read taint evidence **while patched**, revert, restore source and baseline analysis. Candidate file is resolved like the validation engine (absolute, relative to the source dir, or a unique file name); `metadata["diff"]` (paper patches) works as well as a line range. By default (`restore_build=True`) runs the validator's clean `prepare()` after each guide so binaries match the restored source. Failure/timeout raises `LabError` (orchestrator must not refine blind); pass `restore_build=False` only when a caller will rebuild before the next validate. |

```python
runner = DockerRunner()                      # PR #4; any object with Runner.run works
lab = DockerLab(runner, validator=ValidationEngine(runner, runs_root="runs"))
signals = lab.analyze_for_guide(scenario, candidate)   # candidate.metadata["file"] required
```

The container scripts (`lab/container/`) are copied in through stdin on first use
(`/opt/looprepair_lab`) and run with `/root/miniconda3/envs/looprepair/bin/python`. Their
wire format is one final stdout line `LABCTL_RESULT {json}`.

## Signals

`GuideSignals.cwe` is upstream's `bug_type`; `sink` and `taint_summary` are human-readable.
Everything ranking needs is in `metadata["evidence"]`: `log_lines`, `statements` (unique
`file:line` in target code, library paths `/klee` and `/opt/zlib` excluded), `total_statements`
(rough count in the files the trace touched), and `sink` (`file`, `line`, `function`,
`message`, `text`) taken from KLEE's `*.err`, falling back to the last target record of the trace.

## Ranking configs

| Config | score | keep_k | sink check | Use |
|---|---|---|---|---|
| `RankingConfig.paper()` | TSC = statements / total | 1 | yes | paper, section 3.3 |
| `RankingConfig.upstream()` | `taint.log` line count | 2 | no | upstream `scenario.py` |
| `RankingConfig.disabled()` | none | 1 | no | ablation "without ranking" |

`rank(items, baseline_signals, config)` returns `selected`, `ranked`, `rejected` (with reasons)
and `effective_features` = `{"trace_ranking": bool}`, the attestation PR #3 compares with the
requested ablation flags.

Sink comparison defaults to `sink_match="text"` (file + function + normalized source line).
A patch that adds lines moves the crash line, so `"loc"` rejects valid patches.

## Measured on CVE-2016-3186 (real KLEE runs, 2026-12-13)

| candidate | statements | total | TSC | log lines | sink |
|---|---|---|---|---|---|
| baseline | 32 | 379 | 0.084433 | 47828 | 355 |
| no-op comment | 32 | 379 | 0.084433 | 47828 | 356 |
| assert changed | 32 | 379 | 0.084433 | 47828 | 355, different text |
| tainted `if` guard | 33 | 381 | 0.086614 | 47834 | 358 |

Paper config selects the guard and rejects the changed assert; `loc` matching would reject both
shifted patches and keep the one with the changed sink.

## Assumptions to state in the writeup

- **Ablation "without ranking" is our assumption**: newest failing patch, no quality assessment.
  The paper does not specify it.
- `total_statements` is a heuristic (blank, comment, `#` and lone-brace lines excluded). The paper
  does not define "total number of statements".
- Evidence exists only where upstream analysis completes. 7595 and 5314 were OOM-killed (~7.6 GB)
  in our smoke runs, so those cases fail closed (`analyze` skip / `analyze_for_guide` raises).
- After `guide` the source is restored; with the default `restore_build=True`, DockerLab also
  runs the validator's clean `prepare()` so binaries match before the next validate.

## Checks

```bash
make lint test                        # no Docker
python -m looprepair.lab.e2e_check    # needs the container; ~12 min; compares with the table above
```

## From the CLI

`--lab docker` builds `DockerLab` with a `ValidationEngine` that shares its `DockerRunner`,
writes under `--runs-dir`, and uses the run's `config_fingerprint` for baseline caching.
Docker is only touched when the run starts.

- `--bug-json` is the **container** path to the VulnLoc `bug.json` (must be absolute; the host
  does not check that it exists).
- `--repair mock|openai` also needs `--repair-input`: a **host** JSON with `source`,
  `expected_behavior`, `first_line` and `source_file` (relative to the bug's source dir), plus
  `patched_function` or `mock_response` for `mock`. `first_line` must match the real file in the
  container, since validation replaces those lines.
- `--container` names the running container (default `LoopRepair`, as created by `setup_lab.sh`).

```bash
looprepair repair --lab docker --repair mock \
  --project libtiff --vul-id CVE-2016-3186 \
  --bug-json /data/vulnloc/libtiff/CVE-2016-3186/bug.json \
  --repair-input inputs/libtiff-CVE-2016-3186.json \
  --work-dir work/3186 --runs-dir runs
```

Batch rows take the same split: `{"project": ..., "vul_id": ..., "bug_json": "<container path>",
"repair_input": "<host path>"}` with `looprepair batch --lab docker --repair mock ...`.
