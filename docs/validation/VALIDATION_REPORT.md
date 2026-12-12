# P1 Validation Report

## 1. Scope

This report documents the Docker-based validation experiments
performed for the LoopRepair replication project.

The experiments cover 14 VulnLoc+ benchmark cases from libtiff
and Bugzilla.

The work includes:
- Docker lab execution and environment checks.
- Baseline Proof-of-Vulnerability (PoV) validation.
- Patch application checks.
- Patched-version rebuilding and PoV validation.
- Collection of per-bug logs and CSV summaries.

## 2. Environment

The experiments were performed using the Docker image:

`fino2020/looprepair:v1.0`

The validation scripts use the VulnLoc+ dataset and its
bug metadata, source code, PoV inputs, and development patches.

The scripts currently depend on container-specific paths,
including `/root`, `/data/vulnloc`, and `/data_bak`.

They are experimental scripts from the executed lab workflow
and are not yet configured as portable project commands.

## 3. Final Results

The following table records the final results from `final14.csv`.

| Bug | Baseline | Patched |
|---|---|---|
| CVE-2016-10092 | pov_fail | plausible |
| CVE-2016-10094 | pov_fail | apply_fail |
| CVE-2016-10272 | pov_fail | plausible |
| CVE-2016-5314 | plausible | plausible |
| CVE-2016-5321 | pov_fail | no_patch |
| CVE-2016-9273 | pov_fail | plausible |
| CVE-2016-9532 | plausible | plausible |
| CVE-2017-5225 | pov_fail | plausible |
| CVE-2017-7595 | pov_fail | plausible |
| CVE-2017-7599 | pov_fail | plausible |
| CVE-2017-7600 | plausible | plausible |
| CVE-2017-7601 | pov_fail | plausible |
| bugzilla-2611 | pov_fail | plausible |
| bugzilla-2633 | pov_fail | plausible |

## 4. Result Interpretation

- `plausible`: The validation procedure did not detect the
  configured PoV failure condition in the tested patched version.
- `pov_fail`: The PoV failure condition was detected.
- `apply_fail`: The patch could not be applied successfully.
- `no_patch`: No patch file was available for the case.

A plausible result is not proof of complete vulnerability
removal or patch correctness.

## 5. Baseline Warnings

Three cases did not fail their baseline PoV validation:

- CVE-2016-5314
- CVE-2016-9532
- CVE-2017-7600

These results are marked with `WARNING_baseline_not_failing`
in the final validation output.

Consequently, their patched results cannot be treated as
confirmed successful repairs.

## 6. Notable Validation Issues

### CVE-2016-10094

The final validation reported `apply_fail`.
The patch could not be applied successfully to the tested
source tree.

### CVE-2016-5321

The final validation reported `no_patch`.
No development patch was available for this case.

### CVE-2016-10272

The earlier validation attempts reported different patched
statuses. The final summary records `plausible`, while an
earlier run reported `pov_fail`.

This discrepancy is preserved in the individual run outputs
and should be investigated before drawing a definitive
conclusion.

## 7. Reproducibility and Artifacts

Validation scripts are stored under:

`src/looprepair/lab/validation/`

Collected CSV summaries and per-bug outputs are stored under:

`docs/validation/results/`

The artifacts include:
- Final 14-case summary.
- Earlier validation summaries.
- Per-bug validation outputs.
- Smoke-test CSV and timing results.

The original experimental outputs are retained to preserve
the validation history.

## 8. Limitations

- The scripts depend on the original Docker environment.
- Some cases have baseline PoV failures that prevent
  meaningful patch comparisons.
- Patch application failures and missing patches remain
  unresolved.
- Plausible classifications require further investigation
  and do not establish patch correctness.
- Earlier and final validation runs contain discrepancies.

## 9. P1 Contribution

This work covers the Docker lab and validation component
of the LoopRepair replication project.

It provides the experimental scripts, collected validation
results, and documentation of observed issues.
