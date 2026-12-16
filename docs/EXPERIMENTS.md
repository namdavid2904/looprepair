# LoopRepair evaluation suite

Phase 1 supports planning, synthetic test execution, and analysis of existing structured run evidence. The suite performs no network requests, benchmark execution, patch generation, or service startup. RQ1 through RQ3 replicate the paper’s questions. RQ4 is the team’s extension.

| Experiment | Research question | Default scope | Reporting |
| --- | --- | --- | --- |
| 1. Smoke replication | RQ1 replication check | Three fixed cases | Per-case agreement with the corresponding Table 2 iteration column |
| 2. Plausible patches | RQ1 | 15 of the 40 evaluated cases | Unique vulnerabilities, coverage, project totals, and matched published systems |
| 3. Correct patches | RQ2 | Every accepted candidate supplied for Experiment 2 | Independent reviews, adjudication, candidate counts, and unique case counts |
| 4. Ablation | RQ3 | Same 15 cases in four arms | Paired plausibility, assessment coverage, and change in correct-case count |
| 5. Original versus improved runner | RQ4 | Same three cases as Experiment 1 | Matched outcomes, elapsed and setup time, LLM usage, and separate recovery trials |

## Cohorts and methodology

The case manifest transcribes the 40 evaluation rows of the paper’s Table 2, including the nine published baselines and LoopRepair’s three iteration columns. The paper describes 53 VulnLoc+ cases before localization exclusions. Its three-iteration column records 27 plausible cases and 15 correct cases across the 40 evaluated cases. A blank published result is encoded as `none`. An empty CSV field denotes unavailable reference data and is excluded from comparisons. [Paper and Table 2](https://arxiv.org/html/2512.20203v1#S4.T2)

The smoke subset was fixed before any Phase 1 execution. It reuses the existing lab smoke CSV’s three cases, which have published reference outcomes and a shared project with prior setup evidence. The three-iteration results are correct for `libtiff/CVE-2016-3186` and `libtiff/CVE-2017-7595`, and show no plausible patch for `libtiff/CVE-2016-5314`. This convenience subset has limited generalizability. The lab CSV records a successful analysis status and two errors. Those records describe lab operations and are excluded from repair-outcome counts. [Lab smoke CSV at e2b32e4](https://github.com/namdavid2904/looprepair/blob/e2b32e4136814715cfbcf9201ce2832ee047728d/docs/validation/results/smoke/smoke.csv)

Experiment 2 ranks case keys by SHA-256 of `520:<project>/<case_id>` and selects the first 15. The seed and cohort size are fixed in the TOML. Changing file order leaves membership unchanged. Set `plausible_size = "all"` to cover all 40 evaluated cases and expand the ablation cohort with it. Experiment 4 uses the same cases and condition fields in every arm.

The paper verifies compilation and all original PoVs for plausibility and uses semantic equivalence to a developer fix for correctness. The team records additional validation separately. Candidate counts and unique case counts use separate denominators. Experiment 4 reports the paired plausible count on observed case pairs and computes final correctness deltas only when both arms have complete case-level outcomes and reviews. Table 3 establishes the four experimental arms. The exact disabled-ranking and disabled-location behavior remains unverified in the publication and pinned controller, so the suite records requested and effective flags and leaves the behavior to the repair integration. Nam owns location prediction. Gaurang owns refine-time ranking helpers. Both features attest through `effective_features` when the matching CLI flags are on. [Evaluation methodology](https://arxiv.org/html/2512.20203v1#S4.SS2) · [Paper ablation](https://arxiv.org/html/2512.20203v1#S5.T3)

For RQ4, the two runners use the same case, pinned image, platform, source benchmark revision, model snapshot, decoding limits, timeouts, CPU and memory limits, candidate and iteration budgets, feature settings, and validation policy. Verify these values from each producer before import.

The steady-state comparison requires an explicit analysis cache miss from both runners. Resumed or cache-hit records are rejected for steady slots. The suite retains steady-state observations with missing attestations for audit. The RQ4 summary reports `steady_cache_unverified` and `steady_model_unverified`. The file `cases.csv` identifies each recorded observation that has a report but no actual provider model. Those observations are excluded from pairing. Mock observations may pair without a provider model attestation.

Record the elapsed monotonic case duration from entry to the first per-case stage through the final outcome. Image setup, initial dataset provisioning, and campaign setup belong to `setup_seconds`. Reports keep their start and end timestamps for provenance. Each paired aggregate reports how many pairs have that measure. The steady-state sample excludes interrupted and failed runs and requires positive or negative completed outcomes and a confirmed actual model for both runners. Counts include both repair outcomes. Failures and timeouts appear in each runner’s coverage.

Recovery trials have their own slots. Record the checkpoint and interruption stage, terminal resume outcome, and repeated stage executions where measured. An upstream controller without checkpoint support can be recorded as unsupported. Record upstream adaptations with their own revision. Mixed upstream variants suppress steady-state comparisons. [Upstream entry point](https://github.com/Fino2020/LoopRepair/blob/d71a9387e2e793b9764c007edd17bdebfb8c3c81/src/looprepair/run.py)

## Setup and offline usage

Use Python 3.11, the CI version. The package declares Python 3.11 or later. A local virtual environment keeps the system installation separate. Docker and credentials are optional for all commands on this page.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make lint test
ruff format --check src/looprepair/platform tests/platform
pytest -q tests/platform
```

Plan all five experiments. Omit `--mode` for the default dry run.

```bash
python -m looprepair.platform.experiment_cli --run-id phase1-plan
python -m looprepair.platform.experiment_cli --run-id phase1-offline --mode mock
```

Run one experiment or pass multiple `--experiment` options. Use a fresh run ID for a different plan or mode.

```bash
python -m looprepair.platform.experiment_cli --run-id smoke-offline --mode mock --experiment smoke
python -m looprepair.platform.experiment_cli --run-id cohort-offline --mode mock --experiment plausible
python -m looprepair.platform.experiment_cli --run-id cohort-offline --mode mock --experiment correctness
python -m looprepair.platform.experiment_cli --run-id ablation-offline --mode mock --experiment ablation
python -m looprepair.platform.experiment_cli --run-id runners-offline --mode mock --experiment runners
```

Experiment 3 derives packets and decisions from plausible evidence already present in the campaign. In a single-experiment run, reuse the Experiment 2 run ID. A full run uses both the Experiment 2 and Experiment 4 evidence to generate packets. A mock run uses synthetic outcomes and artifact identifiers throughout.

Campaign output defaults to `experiments/out/<campaign_id>/`. Use `--output PATH` to select another directory. Control and validation artifacts live separately under `runs/<project>/<vul_id>/<run_id>/`.

At campaign start, record the Git SHA with `--git-commit` if the working checkout will advance. Otherwise the command uses `git rev-parse HEAD`. Uncommitted changes are outside that SHA’s provenance. Resume a started campaign with the same run ID, mode, config, manifest, and SHA. With `--limit 1`, each invocation adds at most one new observation. Completed inputs are reused after process interruption and conflicting replacements are rejected. To refresh output after interruption, repeat the original invocation.

## Importing existing run evidence

Copy the config and adjacent manifest to a local ignored directory. Use a verified digest in `image = "repository@sha256:…"` and an agreed execution-platform identifier. Keep the experiment, case, runner, arm, and trial names from `plan.json`. Each existing run is represented by one `Observation` wrapping the team’s version-2 `RunReport`. Generate the input schema locally if needed.

```bash
python -c 'import json; from looprepair.platform.observations import Observation; print(json.dumps(Observation.model_json_schema(), indent=2))'
```

Each wire report must explicitly declare `schema_version: "2"` and provide a `run_id`. The envelope’s `source_run_id` must equal that report ID. Its uniqueness is scoped to the project and vulnerability within the campaign. Supply task slot, implementation SHA, conditions, effective feature flags, and runner identity. Optional `report.experiment_id` must equal the campaign `--run-id`. Optional `report.model_name` must exactly match the planned model string. A reported provider model must also match the plan. A model alias does not attest to a concrete snapshot. Preserve producer `config_fingerprint` and `analysis_cache_hit` for audit. A report accepted as plausible needs baseline-failure and all-original-PoV attestations plus an artifact reference. Use relative logical artifact identifiers and keep the original files in the artifact store. Free-form report diagnostics and metadata are stripped during import. Elapsed measures require an explicit `wall_clock_seconds` and timing scope. Provide the actual model and usage where measured. For accepted candidates intended for review, include each candidate’s patch and validation artifact reference plus the patch SHA-256. Mark the candidate list complete after reconciling it with the artifact store.

The control-plane artifact writer keeps schema version 2 explicit and lists measured report fields in `measured_fields`. It omits unset `llm_calls` and `wall_clock_seconds` while preserving stage timings, diagnostics, and other report fields. Producers who write JSON directly should list each measured field by name. A listed, supplied zero remains a measurement. A missing field is unavailable. For older untagged reports and campaign checkpoints, nonzero values are retained and ambiguous default zeros are unavailable. Confirm historical zeros with producer evidence before attesting to them. Each RQ4 metric uses only pairs with both corresponding measurements.

On resume, the orchestrator writes through `ArtifactStore.save_report`. LLM call counts come from the attempt ledger or an attested prior report. When earlier checkpointed work has no elapsed measurement, the cumulative wall-clock value stays unavailable and per-stage timings remain in the report.

The report's project, case, and run IDs must match its artifact directory. If the prior report attests to a different configuration fingerprint, resume fails and requires a new run ID.

```bash
python -m looprepair.platform.experiment_cli \
  --config experiments/out/config/phase2.toml --mode import --run-id phase2-records \
  --experiment smoke --evidence artifacts/record-01.json --evidence artifacts/record-02.json
```

Omit `--experiment` to import any planned slot. Repeating a valid record is idempotent. A scoped source run can only occupy one slot in a campaign. Invalid files produce an error exit and other valid files still checkpoint. Keep unavailable evidence absent so it can be added later. A recorded failure or explicit skip is a terminal observation in that run ID. A replacement trial belongs to a new campaign with its own recorded provenance.

| Status | Interpretation |
| --- | --- |
| `planned` | Pending dry-run or mock slot |
| `blocked` | Missing evidence or recorded dependency block |
| `skipped` | Source explicitly excluded the run |
| `completed` | Recognized validation outcome with a confirmed failing baseline |
| `failed` | Tool error, invalid baseline, or incomplete validation evidence |
| `timed_out` | Explicit source timeout |

An existing checkpoint with a legacy global ID constraint migrates transactionally if every row validates against the v2 contract. A checkpoint containing a v1 report is preserved and opening it fails explicitly. Keep prior outputs as historical evidence and use a new campaign with genuine v2 reports or fresh mocks.

The campaign writes `plan.json`, versioned normalized `observations.json`, `cases.csv`, `summary.json`, `summary.md`, `review-packets.json`, and `review-decisions.json`. The exports distinguish campaign `experiment_id`, scoped `report_run_id`, and envelope `source_run_id`. CSV prefixes formula-like IDs for spreadsheet display, and the JSON observation preserves the exact ID. The CLI flag and serialized plan retain `run_id` as the campaign input. The SQLite file stores the authoritative evidence checkpoints. Outputs are replaceable derivations. JSON nulls and blank CSV fields represent unavailable measures. A count of zero is meaningful within a reported denominator. In the CSV and JSON summaries, the plan and observations supply provenance, and the metrics tables supply derived values. The `origin` and campaign `mode` fields distinguish fixtures from recorded evidence. Import validates the record’s schema and declared provenance. Empirical interpretation requires independent verification of the producer’s evidence.

## Independent correctness review

Keep developer-fix metadata and verdicts in local review files supplied only to this evaluation command. Store one JSON mapping from case key to an HTTPS `repository` and 40-character Git `revision`, using trusted developer-fix references. Keep the files under the ignored `experiments/out/` directory or in the team’s review store.

1. Rerun the campaign with `--experiment correctness --fixes experiments/out/review/fixes.json` to produce packets. For ablation reviews, use the same process on that campaign. Verify each patch digest against its artifact.
2. Share each packet and referenced artifacts with two independent reviewers. Each privately writes a JSON array of verdict objects. Each object holds `review_id`, distinct `reviewer`, `role` of `independent`, `verdict` of `correct` or `incorrect`, `reasoning`, and `evidence`. Reviewers judge semantic equivalence using the developer fix and candidate evidence.
3. Supply both files using repeatable `--reviews` options. Send disputed packets to a distinct third reviewer. Add their verdict file with `role` of `adjudicator`. Preserve the underlying independent verdicts and supporting material in the review store.
4. Rerun the same campaign with the fix references and all verdict files. Agreement is measured over candidates with two independent verdicts. An adjudicated case requires every plausible candidate to be resolved.

The CLI writes decisions and counts. Reviewers control submissions, identities, and reviewer independence. Changing the developer-fix reference or candidate evidence changes the review ID.

## API accounting

The suite never loads `.env` or dispatches API requests. For the separate provider integration, the ignored `.env` can be created from `.env.example`. Keep the key out of command arguments and exported artifacts. The config records the study model snapshot `gpt-4o-mini-2024-07-18`. PR #5 records a prior benign connectivity check. Current availability should be reverified before paid execution. Standard rates observed December 13, 2026 were $0.15 per million uncached input tokens and $0.60 per million output tokens. Reverify snapshot availability and rates before any authorized use. [OpenAI pricing](https://developers.openai.com/api/docs/pricing?latest-pricing=standard&latest-pricing-expanded=true)

`Budget` provides a SQLite ledger for one funded campaign and a $2.00 maximum estimate. It uses decimal pricing, charges upper bounds before each request, and reserves independently for each retry. One unsettled request blocks new reservations across processes using the same ledger. A confirmed failed request without measured usage retains its full reservation. The model must match the configured snapshot and retries are capped per stable operation ID. A transport integration must supply the verified price window, accurate input-token bound, request timeout, output cap, and terminal usage, with client-side automatic retries disabled. Keep one shared ledger across the funded phase. These estimates depend on transport enforcement and pricing, and provider charges can differ.

## RQ3 preliminary execution (December 15, 2026)

The planned RQ3 evaluation uses 15 cases across four ablation arms. The committed live execution is a preliminary subset of two VulnLoc+ `libtiff` cases (`CVE-2016-3186` and `CVE-2017-7595`), with one run per case in each arm: eight runs total. It must not be presented as the completed 15-case evaluation.

| Arm | Location prediction | Trace ranking |
| --- | --- | --- |
| Full | enabled | enabled |
| Without Location | disabled | enabled |
| Without Ranking | enabled | disabled |
| Without Both | disabled | disabled |

All eight runs used `gpt-4o-mini-2024-07-18`. Each report records `final_outcome=accept`, `plausible=true`, `attempts=1`, and `llm_calls=1`. No plausibility difference was observed across the four arms on these two cases. This small descriptive result does not establish equivalence or general effectiveness.

Location prediction was exercised in the location-enabled arms; those run directories contain `location_predict_attempt_1.json`. Trace ranking was not exercised because no run reached the refine stage where ranking is applied. Therefore, these runs do not measure the effect of trace ranking. The `plausible` result is PoV-based and the patches were not independently reviewed for semantic correctness.

Committed evidence is under `experiments/final-report-runs/rq3/`. The eight summaries are in `logs/`; per-run JSON, patch, and validation evidence is under `runs/libtiff/<CVE>/<run-id>/`. `rq3_provenance.txt` records the base revision (`d1cd178af73801d0706814b9a1fe755391bf634d`) and the local `file:line:column` parsing fix in `src/looprepair/lab/container/localization.py`. See [the RQ3 report](RQ3_ABLATION_REPORT.md) and [the reproduction instructions](reproduce.md).

## Dependencies and Phase 2 handoff

The control orchestrator and CLI, validation engine, DockerLab, ranking helpers, and location prediction are merged. The CLI selects DockerLab with `--lab docker` and turns location prediction or ranking on with the matching flags. Matched experiment conditions for full live campaigns remain pending where noted below.

| Experiments | Owner and interface | Missing evidence or integration | Verification after integration |
| --- | --- | --- | --- |
| 1, 2, 4, 5 | Nam, `looprepair.control` | The orchestrator emits v2 reports and resumes checkpoints. Recorded campaign integration still needs the producer envelope with timing scope, model evidence, and recovery observations. | Import a representative existing recorded report, confirm case identity and output coverage, then rerun `pytest -q tests/platform`. |
| 1, 2, 4, 5 | Batuhan and Aarya, `LabAdapter` and validation artifacts | A shared-contract validation record attesting the baseline, compilation and all original PoVs, with a persistent artifact ID. The historical lab evidence has differing baselines and does not supply this end-to-end report. | Exercise acceptance, unsuccessful repair, invalid baseline and timeout records through the import CLI. |
| 1, 2, 4, 5 | Nam for location prediction, Gaurang for base repair and provider accounting, `RepairAdapter` | Provider model, usage, and iteration evidence. The interface currently exposes one candidate per call and lacks the paper’s five-candidate round policy. | Verify producer evidence against the frozen plan and confirm retries and usage are accounted for by the shared budget ledger. |
| 3, 4 | Aarya and human reviewers, artifact store and evaluation | Stable candidate IDs, patch digests, developer-fix references, and actual independent verdicts and adjudication. | Supply one complete evidence bundle and inspect the packet and review decisions. |
| 4 | Nam for location-prediction flags, Gaurang and Batuhan for ranking controls | Explicit effective flags and verified fallback semantics for all four variants. The upstream publication does not specify enough to reproduce the disabled-arm fallback reliably. | Check effective flag attestations across all arms, including rejection of a mismatch. |
| 5 | Nam with lab and repair owners, upstream runner provenance | Comparable conditions for the upstream controller, an adaptation revision if required, and real checkpoint and interruption measurements. Upstream documents an x86-oriented environment and model values in source. | Import matched steady and recovery evidence and verify compatibility, coverage, and timing denominators before drawing conclusions. |

Repository ownership follows `docs/TEAM.md` and `docs/STRUCTURE.md`. The proposal names individual contributors and the repository assigns control, lab, repair, and platform folders by role. This feature lives in `looprepair.platform` with matching tests. Existing teammate packages and contracts required no edits for Phase 1. The preliminary two-case RQ3 execution is documented above. It does not complete the planned 15-case evaluation, provide independent correctness verdicts, or establish the full matched-campaign evidence described in the handoff table.

## Requirements map

| Requirement | Implementation and verification |
| --- | --- |
| Cohorts, references, stable IDs, condition parity | `experiments/phase1.toml`, Table 2 manifest, `experiments.py`, plan and cohort tests |
| Experiment dispatch, offline fixtures, result ingestion, durable resume | `experiment_cli.py`, `campaign.py`, CLI and forced process exit tests |
| Failure states, validation evidence, plausible counts and project breakdowns | `observations.py`, `experiment_metrics.py`, coverage and contract tests |
| Independent review packets, agreement and adjudication | `reviews.py`, review workflow tests, and output packets and decisions |
| Ablation flags and full-arm comparison | `experiments.py`, effective feature checks in `observations.py`, and ablation tests |
| Paired timing, model usage, runner identity and recovery metrics | `observations.py`, `experiment_metrics.py`, paired-cohort and checkpoint tests |
| Safe credentials and phase cap calculation | `.env.example`, `experiment_budget.py`, and secret-exclusion, concurrent reservation, and budget tests |
