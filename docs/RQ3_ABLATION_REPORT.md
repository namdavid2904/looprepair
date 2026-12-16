# RQ3 Ablation Study Report

## 1. Research Question

RQ3 investigates the contribution of location prediction and
trace-based ranking to LoopRepair's repair performance.

We compare four configurations while keeping the evaluated
benchmark cases consistent across configurations.

## 2. Experimental Design

The experiment uses a 2 × 2 ablation design:

| Configuration | Location Prediction | Trace Ranking |
|---|---:|---:|
| Full | Enabled | Enabled |
| Without Location | Disabled | Enabled |
| Without Ranking | Enabled | Disabled |
| Without Both | Disabled | Disabled |

The current experimental run covers two VulnLoc+ cases:

- libtiff / CVE-2016-3186
- libtiff / CVE-2017-7595

Each configuration is evaluated on the same two cases.
This is a limited two-case experiment and should not be
interpreted as a full 15-case evaluation.

## 3. Results

Results will be added after all four configurations finish.
No outcome is inferred or reported before the run artifacts
have been inspected.

### 3.1 Per-configuration results

| Configuration | Cases Completed | Plausible Cases | Assessment Coverage | Correct Cases |
|---|---:|---:|---:|---:|
| Full | TBD | TBD | TBD | TBD |
| Without Location | TBD | TBD | TBD | TBD |
| Without Ranking | TBD | TBD | TBD | TBD |
| Without Both | TBD | TBD | TBD | TBD |

### 3.2 Case-level outcomes

| Case | Full | Without Location | Without Ranking | Without Both |
|---|---|---|---|---|
| CVE-2016-3186 | TBD | TBD | TBD | TBD |
| CVE-2017-7595 | TBD | TBD | TBD | TBD |

### 3.3 Paired comparison

The comparison will report:

- Plausibility on matched observed case pairs.
- Assessment coverage for each configuration.
- Change in correct-case count, where both configurations
  have complete case-level outcomes and reviews.

| Comparison | Paired Plausibility Change | Assessment Coverage Change | Correct-case Change |
|---|---:|---:|---:|
| Full vs. Without Location | TBD | TBD | TBD |
| Full vs. Without Ranking | TBD | TBD | TBD |
| Full vs. Without Both | TBD | TBD | TBD |

## 4. Implementation and Reproducibility Notes

The location-prediction implementation has a known parsing
issue involving CrashRepair source locations formatted as
file:line:column. The experiment operator reports applying
a local parsing fix before running the location-enabled arms.

The exact patch and source revision used for the experiment
must be recorded from the operator's run artifacts before
the results are finalized.

## 5. Limitations

- Only two benchmark cases are included in this run.
- The results have limited generalizability.
- Correctness results require the corresponding reviews.
- Requested feature flags must be checked against effective
  feature attestations in the run artifacts.
- The local localization parsing fix must be documented
  to support reproducibility.

## 6. Conclusion

To be completed after the experimental results and logs
have been reviewed.
