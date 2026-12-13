"""Deterministic candidate ranking using compact lab signals."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from math import isfinite
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from looprepair.contracts.models import Candidate, GuideSignals


ScoreMode = Literal["tsc", "taint_log_lines"]

TSC_KEY = "tsc"
UNIQUE_STATEMENTS_KEY = "unique_taint_statements"
TOTAL_STATEMENTS_KEY = "total_statements"
TAINT_LOG_LINES_KEY = "taint_log_lines"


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


def _candidate_id(candidate: Candidate) -> str:
    supplied_id = candidate.metadata.get("candidate_id")
    if isinstance(supplied_id, str) and supplied_id:
        return supplied_id

    identity = f"{candidate.attempt}:{candidate.patched_function}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    result = float(value)
    return result if isfinite(result) else None


def _score(signals: GuideSignals, mode: ScoreMode) -> float | None:
    metadata = signals.metadata

    if mode == "taint_log_lines":
        lines = _number(metadata.get(TAINT_LOG_LINES_KEY))
        if lines is None or lines < 0 or not lines.is_integer():
            return None
        return lines

    direct_tsc = _number(metadata.get(TSC_KEY))
    if direct_tsc is not None:
        return direct_tsc if 0 <= direct_tsc <= 1 else None

    unique = _number(metadata.get(UNIQUE_STATEMENTS_KEY))
    total = _number(metadata.get(TOTAL_STATEMENTS_KEY))

    if (
        unique is None
        or total is None
        or total <= 0
        or unique < 0
        or unique > total
    ):
        return None

    return unique / total


def _same_sink(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False

    return " ".join(left.casefold().split()) == " ".join(
        right.casefold().split()
    )


def rank_candidates(
    items: Sequence[RankingItem],
    config: RankingConfig,
    *,
    expected_cwe: str | None = None,
    expected_sink: str | None = None,
) -> list[RankedCandidate]:
    ranked: list[RankedCandidate] = []

    for item in items:
        signals = item.signals

        if expected_cwe is not None and (
            signals.cwe is None or signals.cwe.strip().casefold() != expected_cwe.strip().casefold()
        ):
            continue

        if (
            config.sink_check
            and expected_sink is not None
            and not _same_sink(signals.sink, expected_sink)
        ):
            continue

        score = _score(signals, config.score_mode)
        if score is None:
            continue

        ranked.append(
            RankedCandidate(
                candidate=item.candidate,
                signals=signals,
                candidate_id=_candidate_id(item.candidate),
                score=score,
            )
        )

    ranked.sort(key=lambda result: (-result.score, result.candidate_id))
    return ranked[: config.keep_k]
