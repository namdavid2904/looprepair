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

The experiment covers two VulnLoc+ libtiff cases:

- CVE-2016-3186
- CVE-2017-7595

Each configuration was evaluated on both cases, resulting
in eight runs.

## 3. Experimental Results

All eight runs completed with a plausible outcome on the
first attempt. No errors were recorded in the report files.

### 3.1 Per-configuration results

| Configuration | Cases Completed | Plausible Cases | Assessment Coverage | Correct Cases |
|---|---:|---:|---|---|
| Full | 2/2 | 2/2 | Not reported | Not reviewed |
| Without Location | 2/2 | 2/2 | Not reported | Not reviewed |
| Without Ranking | 2/2 | 2/2 | Not reported | Not reviewed |
| Without Both | 2/2 | 2/2 | Not reported | Not reviewed |

### 3.2 Case-level outcomes

| Case | Full | Without Location | Without Ranking | Without Both |
|---|---|---|---|---|
| CVE-2016-3186 | Plausible | Plausible | Plausible | Plausible |
| CVE-2017-7595 | Plausible | Plausible | Plausible | Plausible |

### 3.3 Paired comparison

There was no observed difference in plausibility between
the configurations on the two matched cases.

| Comparison | Plausibility Change | Assessment Coverage Change | Correct-case Change |
|---|---:|---|---|
| Full vs. Without Location | 0 cases | Not available | Not available |
| Full vs. Without Ranking | 0 cases | Not available | Not available |
| Full vs. Without Both | 0 cases | Not available | Not available |

Correctness comparisons are unavailable because the
plausible patches have not been manually reviewed.

## 4. Implementation and Reproducibility

The experiment operator confirmed that
`location_prediction=True` was effective in the
location-enabled configurations.


The experiment used the following base repository commit:

`d1cd178af73801d0706814b9a1fe755391bf634d`

The experiment operator applied a local fix to
`src/looprepair/lab/container/localization.py` to parse
CrashRepair locations formatted as `file:line:column`.

The fix uses the first colon to separate the file path
from the remaining location fields, then extracts the
line number.

The model recorded in the run reports was:

`gpt-4o-mini-2024-07-18`

The run artifacts include per-case analysis, candidate,
validation, and report JSON files, together with a
provenance record.

## 5. Important Experimental Limitations

### 5.1 Ranking was not exercised

The ranking component only runs when the repair process
reaches the refine stage. None of these eight runs reached
that stage.

Consequently, this experiment does not measure the effect
of trace-based ranking. The identical outcomes across
ranking-enabled and ranking-disabled configurations
cannot be interpreted as evidence that ranking has no
effect.

### 5.2 Plausibility is not correctness

All eight runs were classified as plausible. However,
the generated patches have not been manually reviewed
for correctness.

Therefore, the results do not establish that the
vulnerabilities were correctly fixed.

### 5.3 Limited benchmark scope

Only two VulnLoc+ cases were evaluated. The findings
should not be generalized to the full benchmark suite.

### 5.4 Run-to-run variation

The experiment operator reported that CVE-2017-7595
required two attempts in an earlier smoke run, compared
with one attempt in the RQ3 runs.

This indicates potential run-to-run variation and should
be considered when interpreting the results.

### 5.5 Assessment coverage

Assessment coverage and manually reviewed correct-case
counts were not available in the supplied report files.

These metrics are therefore not reported.

## 6. Conclusion

All four configurations produced plausible outcomes on
both evaluated cases, with one attempt per run.

No plausibility difference was observed across the four
configurations in this limited experiment.

However, the ranking component was never activated, and
the generated patches have not been manually reviewed.
Therefore, these results do not establish the independent
contribution of trace-based ranking or patch correctness.

Further experiments that exercise the refine stage and
manual patch reviews are needed for stronger conclusions.
