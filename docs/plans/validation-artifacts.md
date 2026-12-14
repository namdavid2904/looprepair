# Plan: Validation engine + artifacts (Aarya)

**Branch:** `looprepair/validation`
**Owns:** `src/looprepair/validation/`, tests in `tests/validation/`
**Uses:** frozen `contracts/` (Nam), the `LoopRepair` container (Batuhan)

| | Done when | Status |
|---|---|---|
| A | Engine on frozen contracts: apply (function or diff), rebuild, PoV, restore, artifacts; unit + real-gcc tests | this PR |
| B | Paper patch for libtiff/CVE-2016-3186 replays as `accept` and its unpatched PoV crashes | needs lab run |
| C | `--all`: the 27 released paper patches replay as `accept`, or each miss is explained | needs lab run |
| D | Called from Batuhan's `LabAdapter.validate` / Nam's runner | with Nam, Batuhan |
| E | `summarize.py` sanity table checked before importing into PR #3 (final metrics live there) | after runs |
