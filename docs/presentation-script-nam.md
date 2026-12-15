# Nam — what to say (natural)

Whole group has 7 minutes. You’re on for about two and a half minutes total (slides 1–4, then 12 at the end).

---

## Slide 1 — Title

Hi everyone. I’m Nam, and this is Gaurang, Aarya, and Batuhan. We worked on reproducing and extending LoopRepair, which is the ICSE 2026 paper on using LLMs to repair security vulnerabilities.

---

## Slide 2 — The problem

So the basic problem with iterative LLM repair is that if the model guesses the wrong place to patch first, every later attempt is kind of wasted. You’re burning time and money refining something that was already off.

What LoopRepair does differently is: first it tries to predict where the patch should go, and then when patches fail, it looks at the taint trace to rank which failure got closest to fixing the crash, and it refines from that one.

We’re replicating their main questions: plausible patches, correct patches, and whether location prediction and ranking actually help, on VulnLoc+, using the same model family they used, GPT-4o-mini.

And we added our own question, RQ4: if we build our own runner that can pause and resume, can we still get the same kind of results as their original script, but with less wasted work when something crashes mid-run.

---

## Slide 3 — What we built

We didn’t build one giant script. We split the system into four packages that only talk through shared contracts we froze up front.

I own the control plane (the orchestrator and the CLI) and location prediction (the paper’s two-call predict-then-generate path and its checkpoints). Batuhan owns the Docker lab and guide signals. Gaurang owns the base repair path, OpenAI provider, ranking helpers, and the experiment suite. Aarya owns validation and the evidence we keep for every attempt.

That’s gone through about eighteen pull requests, all reviewed and merged, and CI runs a few hundred tests offline so we don’t need Docker or a live API key just to check the plumbing.

---

## Slide 4 — Control plane

On my side, the orchestrator is basically a stage machine. For each bug it goes rebuild, analyze, generate a candidate, validate it, and if it still fails, it pulls guide signals from the lab and refines, up to the attempt budget.

The important part for us is that every stage leaves a checkpoint under a run folder. So if the machine dies, or you interrupt a long Docker rebuild, you can come back with the same run id and pick up.

If we already paid for an LLM candidate and only validation hadn’t finished, resume re-validates that candidate. It doesn’t call the model again. Analyze can also be skipped when the cache key still matches. When location prediction is on, a finished predict checkpoint skips the first model call on resume for that attempt.

We also fingerprint the config, including the location-prediction and ranking flags, so two different settings don’t accidentally share cached analysis or reports.

And from the outside it’s just `looprepair repair` for one bug, or `batch` for a list. Non-zero exit means something actually failed for that run.

---

## Slides 5–11

You’re quiet here. Batuhan, Gaurang, Aarya.

---

## Slide 12 — Status

Okay, honest status: the pieces are built and merged. Contracts, validation, orchestrator with resume, CLI, Docker lab, ranking, location prediction, repair engine with a budget ledger, and the experiment harness.

Smoke runs from Docker through the CLI are in. What’s still in flight for full ablation is live four-arm campaigns with location prediction and ranking on, plus finishing review packets for correctness. KLEE analysis is also memory-heavy, so some bugs need bigger machines than a laptop.

So next step is: run the ablation arms that need the flags, finish the review process, then scale beyond the smoke set.

---

## Slide 13 — Thanks

Thanks. Happy to take questions. Repo is on the slide: github.com/namdavid2904/looprepair.

---

## If someone asks you

**“Why no full numbers yet?”**  
Pipeline’s verified through smoke. The bottleneck has been lab memory and completing the live ablation arms with location prediction and ranking. Developer-fix checks already showed the validate path works.

**“What does resume save?”**  
Finished analyze when the key matches, finished predict checkpoints when location prediction is on, and finished candidate and validate pairs, so we don’t re-pay the LLM for work we already did.

**“How do you avoid mixing configs?”**  
Config fingerprint on the cache and the report. If you resume with different settings, we fail loud instead of silently reusing the old run.

**“Who implemented location prediction?”**  
I did, end to end: consuming localization hunks, the two model calls, predict checkpoints, and the CLI flag. Gaurang owns the base repair path and ranking helpers when that flag is off.
