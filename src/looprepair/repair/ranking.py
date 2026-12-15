"""Deterministic candidate ranking using compact lab signals."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from math import isfinite
from typing import TYPE_CHECKING, Literal

from looprepair.contracts.candidate_ids import candidate_id as make_candidate_id

if TYPE_CHECKING:
    from looprepair.contracts.models import Candidate, GuideSignals


ScoreMode = Literal["tsc", "taint_log_lines"]
SkipReason = Literal[
    "cwe_mismatch",
    "sink_mismatch",
    "unscorable",
    "below_top_k",
]


@dataclass(frozen=True)
class RankingConfig:
    score_mode: ScoreMode = "tsc"
    keep_k: int = 1
    sink_check: bool = False

    def __post_init__(self) -> None:
        if self.score_mode not in ("tsc", "taint_log_lines"):
            raise ValueError(f"Unsupported score mode: {self.score_mode}")
        if isinstance(self.keep_k, bool) or not isinstance(self.keep_k, int):
            raise TypeError("keep_k must be an integer")
        if self.keep_k < 1:
            raise ValueError("keep_k must be at least 1")

    @classmethod
    def paper(cls) -> RankingConfig:
        return cls(score_mode="tsc", keep_k=1, sink_check=True)

    @classmethod
    def upstream(cls) -> RankingConfig:
        return cls(score_mode="taint_log_lines", keep_k=2)


@dataclass(frozen=True)
class RankingItem:
    candidate: Candidate
    signals: GuideSignals


@dataclass(frozen=True)
class RankedCandidate:
    candidate: Candidate
    signals: GuideSignals
    candidate_id: str
    score: float


@dataclass(frozen=True)
class SkippedCandidate:
    candidate_id: str
    reason: SkipReason


@dataclass(frozen=True)
class RankingReport:
    ranked: list[RankedCandidate]
    skipped: list[SkippedCandidate]


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    result = float(value)
    return result if isfinite(result) else None


def _score(signals: GuideSignals, mode: ScoreMode) -> float | None:
    if mode == "taint_log_lines":
        lines = _number(signals.taint_log_lines)
        if lines is None or lines < 0 or not lines.is_integer():
            return None
        return lines

    direct_tsc = _number(signals.tsc)
    if direct_tsc is not None and 0 <= direct_tsc <= 1:
        return direct_tsc

    unique = _number(signals.unique_taint_statements)
    total = _number(signals.total_statements)

    if unique is None or total is None or total <= 0 or unique < 0 or unique > total:
        return None

    return unique / total


def _same_sink(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False

    return " ".join(left.casefold().split()) == " ".join(right.casefold().split())


def rank_candidates(
    items: Sequence[RankingItem],
    config: RankingConfig,
    *,
    expected_cwe: str | None = None,
    expected_sink: str | None = None,
) -> RankingReport:
    if expected_cwe is not None and not expected_cwe.strip():
        raise ValueError("expected_cwe must not be blank")
    if expected_sink is not None and not expected_sink.strip():
        raise ValueError("expected_sink must not be blank")

    if config.sink_check:
        if expected_cwe is None:
            raise ValueError("expected_cwe is required when sink_check is enabled")
        if expected_sink is None:
            raise ValueError("expected_sink is required when sink_check is enabled")

    candidate_ids = [make_candidate_id(item.candidate) for item in items]
    if len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError("candidate_id values must be unique within a ranking batch")

    ranked: list[RankedCandidate] = []
    skipped: list[SkippedCandidate] = []

    for item, candidate_id in zip(items, candidate_ids, strict=True):
        signals = item.signals
        reason: SkipReason | None = None

        if expected_cwe is not None and (
            signals.cwe is None or signals.cwe.strip().casefold() != expected_cwe.strip().casefold()
        ):
            reason = "cwe_mismatch"
        elif config.sink_check and not _same_sink(signals.sink, expected_sink):
            reason = "sink_mismatch"

        if reason is not None:
            skipped.append(SkippedCandidate(candidate_id, reason))
            continue

        score = _score(signals, config.score_mode)
        if score is None:
            skipped.append(SkippedCandidate(candidate_id, "unscorable"))
            continue

        ranked.append(
            RankedCandidate(
                candidate=item.candidate,
                signals=signals,
                candidate_id=candidate_id,
                score=score,
            )
        )

    ranked.sort(key=lambda result: (-result.score, result.candidate_id))

    selected = ranked[: config.keep_k]
    for item in ranked[config.keep_k :]:
        skipped.append(SkippedCandidate(item.candidate_id, "below_top_k"))

    skipped.sort(key=lambda item: (item.candidate_id, item.reason))

    return RankingReport(ranked=selected, skipped=skipped)
