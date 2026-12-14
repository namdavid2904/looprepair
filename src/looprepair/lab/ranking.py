"""Rank failing patches from lab signals: LoopRepair paper (TSC) vs upstream vs ablation.

One module, three behaviours, switched by `RankingConfig`:

    paper     score=tsc             keep_k=1  sink_check=True   (paper, section 3.3)
    upstream  score=klee_log_lines  keep_k=2  sink_check=False  (upstream scenario.py)
    disabled  score=none            keep_k=1  sink_check=False  (ablation arm "without ranking")

The "disabled" fallback (newest failing patch first, no assessment) is OUR assumption: the paper
only says existing iterative approaches continue from the latest patch. Record it as such.

Inputs are `GuideSignals` from `LabAdapter.analyze_for_guide`; the facts live in
`signals.metadata["evidence"]` (see `signals_from_evidence`). Nothing here touches the lab.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from looprepair.contracts.models import GuideSignals

SCORES = ("tsc", "klee_log_lines", "none")
SINK_MATCHES = ("loc", "text", "function")
DENOMINATORS = ("none", "trace_files")


@dataclass(frozen=True)
class RankingConfig:
    score: str = "tsc"
    keep_k: int = 1
    sink_check: bool = True
    sink_match: str = "text"  # loc: file:line | text: file+function+source text | function
    denominator: str = "trace_files"  # none: raw statement count | trace_files: ratio

    def __post_init__(self) -> None:
        if self.score not in SCORES:
            raise ValueError(f"score must be one of {SCORES}, got {self.score!r}")
        if self.sink_match not in SINK_MATCHES:
            raise ValueError(f"sink_match must be one of {SINK_MATCHES}, got {self.sink_match!r}")
        if self.denominator not in DENOMINATORS:
            raise ValueError(f"denominator must be one of {DENOMINATORS}")
        if self.keep_k < 1:
            raise ValueError("keep_k must be >= 1")

    @classmethod
    def paper(cls) -> RankingConfig:
        return cls()

    @classmethod
    def upstream(cls) -> RankingConfig:
        return cls(score="klee_log_lines", keep_k=2, sink_check=False)

    @classmethod
    def disabled(cls) -> RankingConfig:
        return cls(score="none", keep_k=1, sink_check=False)

    @classmethod
    def for_ablation(cls, trace_ranking: bool) -> RankingConfig:
        return cls.paper() if trace_ranking else cls.disabled()

    @property
    def effective_features(self) -> dict[str, bool]:
        """What PR #3 compares against the requested ablation flags."""
        return {"trace_ranking": self.score != "none"}


@dataclass(frozen=True)
class RankItem:
    candidate_id: str
    signals: GuideSignals
    order: int  # generation order, 0 = oldest


@dataclass
class RankResult:
    config: RankingConfig
    selected: list[RankItem]
    ranked: list[tuple[RankItem, float]] = field(default_factory=list)
    rejected: list[tuple[RankItem, str]] = field(default_factory=list)

    @property
    def effective_features(self) -> dict[str, bool]:
        return self.config.effective_features


# ----------------------------------------------------------------- signals
def signals_from_evidence(evidence: dict[str, Any]) -> GuideSignals:
    """Build compact `GuideSignals` from the container's taint evidence."""
    sink = evidence.get("sink") or None
    statements = int(evidence.get("statements", 0))
    total = int(evidence.get("total_statements", 0))
    tsc = statements / total if total > 0 else 0.0
    return GuideSignals(
        cwe=evidence.get("bug_type") or None,
        sink=(
            f"{os.path.basename(sink['file'])}:{sink['line']} {sink.get('text', '')}".strip()
            if sink
            else None
        ),
        taint_summary=(
            f"{statements} executed taint statements / {total} total (TSC {tsc:.4f}); "
            f"{int(evidence.get('log_lines', 0))} taint.log lines"
        ),
        metadata={"ok": True, "evidence": evidence},
    )


def failed_signals(stage: str, error: str) -> GuideSignals:
    return GuideSignals(metadata={"ok": False, "stage": stage, "error": error})


def _evidence(signals: GuideSignals) -> dict[str, Any]:
    value = signals.metadata.get("evidence")
    return value if isinstance(value, dict) else {}


def _failed(signals: GuideSignals) -> bool:
    return signals.metadata.get("ok") is False


# ----------------------------------------------------------------- ranking
def score(signals: GuideSignals, config: RankingConfig) -> float:
    evidence = _evidence(signals)
    if config.score == "none":
        return 0.0
    if config.score == "klee_log_lines":
        return float(evidence.get("log_lines", 0))
    statements = int(evidence.get("statements", 0))
    total = int(evidence.get("total_statements", 0))
    if config.denominator == "none":
        return float(statements)
    return statements / total if total > 0 else 0.0


def sink_equal(a: dict[str, Any], b: dict[str, Any], mode: str) -> bool:
    if a.get("file") != b.get("file"):
        return False
    if mode == "loc":
        return a.get("line") == b.get("line")
    if mode == "function":
        return a.get("function") == b.get("function")
    if a.get("function") != b.get("function"):
        return False
    if a.get("text") and b.get("text"):
        return a["text"] == b["text"]
    return a.get("message") == b.get("message")


def _sink_label(sink: dict[str, Any]) -> str:
    where = f"{os.path.basename(sink.get('file', '?'))}:{sink.get('line', '?')}"
    return f"{where} {sink.get('text') or sink.get('message') or ''}".strip()


def reject_reason(
    signals: GuideSignals, baseline: GuideSignals | None, config: RankingConfig
) -> str:
    """Why a failing patch must not be refined further ('' = keep it)."""
    if config.score == "none":  # ablation: no quality assessment at all
        return ""
    if _failed(signals):
        meta = signals.metadata
        return f"analysis failed at {meta.get('stage', '?')}: {meta.get('error', '')}".strip()
    if baseline is None or _failed(baseline):
        return ""
    if signals.cwe and baseline.cwe and signals.cwe != baseline.cwe:
        return f"bug type changed: {baseline.cwe!r} -> {signals.cwe!r}"
    base_sink, new_sink = _evidence(baseline).get("sink"), _evidence(signals).get("sink")
    if config.sink_check and base_sink:
        if not new_sink:
            return "no sink found"
        if not sink_equal(base_sink, new_sink, config.sink_match):
            return f"sink changed: {_sink_label(base_sink)} -> {_sink_label(new_sink)}"
    return ""


def rank(
    items: list[RankItem], baseline: GuideSignals | None, config: RankingConfig
) -> RankResult:
    kept: list[RankItem] = []
    rejected: list[tuple[RankItem, str]] = []
    for item in items:
        reason = reject_reason(item.signals, baseline, config)
        if reason:
            rejected.append((item, reason))
        else:
            kept.append(item)
    if config.score == "none":  # fallback: newest failing patch first, no scores
        ranked = [(item, 0.0) for item in sorted(kept, key=lambda i: -i.order)]
    else:
        ranked = sorted(
            ((item, score(item.signals, config)) for item in kept),
            key=lambda pair: (-pair[1], pair[0].order),
        )
    return RankResult(config, [item for item, _ in ranked[: config.keep_k]], ranked, rejected)
