"""Convert lab evidence into shared ranking signals."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Any

from looprepair.contracts.models import Candidate, GuideSignals
from looprepair.repair.ranking import (
    RankingConfig,
    RankingItem,
    rank_candidates,
)


@dataclass(frozen=True)
class RankItem:
    candidate_id: str
    signals: GuideSignals
    order: int


@dataclass
class RankResult:
    config: RankingConfig
    selected: list[RankItem]
    ranked: list[tuple[RankItem, float]] = field(default_factory=list)
    rejected: list[tuple[RankItem, str]] = field(default_factory=list)

    @property
    def effective_features(self) -> dict[str, bool]:
        return self.config.effective_features


def signals_from_evidence(evidence: dict[str, Any]) -> GuideSignals:
    """Build typed GuideSignals from container taint evidence."""
    sink = evidence.get("sink") or None
    statements = int(evidence.get("statements", 0))
    total = int(evidence.get("total_statements", 0))
    log_lines = int(evidence.get("log_lines", 0))
    tsc = statements / total if total > 0 else None

    sink_label = None
    if sink:
        sink_label = (
            f"{os.path.basename(sink['file'])}:{sink['line']} {sink.get('text', '')}"
        ).strip()

    return GuideSignals(
        cwe=evidence.get("bug_type") or None,
        sink=sink_label,
        taint_summary=(
            f"{statements} executed taint statements / {total} total "
            f"(TSC {tsc:.4f}); {log_lines} taint.log lines"
            if tsc is not None
            else f"{statements} executed taint statements / {total} total"
        ),
        tsc=tsc,
        unique_taint_statements=statements if total > 0 else None,
        total_statements=total if total > 0 else None,
        taint_log_lines=log_lines,
        metadata={"ok": True, "evidence": evidence},
    )


def failed_signals(stage: str, error: str) -> GuideSignals:
    return GuideSignals(metadata={"ok": False, "stage": stage, "error": error})


def rank(
    items: list[RankItem],
    baseline: GuideSignals | None,
    config: RankingConfig,
) -> RankResult:
    """Compatibility adapter; all scoring and filtering live in repair.ranking."""
    shared_items: list[RankingItem] = []

    for item in items:
        candidate = Candidate(
            patched_function="",
            attempt=max(1, item.order + 1),
            metadata={"candidate_id": item.candidate_id},
        )
        shared_items.append(RankingItem(candidate, item.signals))

    # The legacy lab API exposes every scored candidate in `ranked`.
    # Selection is a separate top-k view.
    adapter_config = replace(
        config,
        keep_k=max(1, len(items)),
        sink_check=(baseline is not None and (config.sink_check or config.score_mode == "tsc")),
    )
    report = rank_candidates(shared_items, adapter_config, baseline=baseline)

    by_id = {item.candidate_id: item for item in items}
    ranked_items = [(by_id[result.candidate_id], result.score) for result in report.ranked]
    selected = [item for item, _ in ranked_items[: config.keep_k]]

    rejected: list[tuple[RankItem, str]] = []
    for skipped in report.skipped:
        original = by_id[skipped.candidate_id]
        if skipped.reason == "below_top_k":
            reason = "below top-k"
        elif skipped.reason == "cwe_mismatch":
            reason = "bug type changed"
        elif skipped.reason == "sink_mismatch":
            evidence = original.signals.metadata.get("evidence", {})
            sink = evidence.get("sink", {}) if isinstance(evidence, dict) else {}
            detail = sink.get("text") or sink.get("message") or ""
            reason = f"sink changed: {detail}".strip()
        else:
            meta = original.signals.metadata
            reason = (
                f"analysis failed at {meta.get('stage', '?')}: "
                f"{meta.get('error', 'signals are not scoreable')}"
            )
        rejected.append((original, reason))

    return RankResult(config, selected, ranked_items, rejected)
