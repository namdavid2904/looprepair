"""Shared deterministic candidate ranking for repair and lab workflows."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from math import isfinite
from typing import TYPE_CHECKING, Literal

from looprepair.contracts.candidate_ids import candidate_id as make_candidate_id

if TYPE_CHECKING:
    from looprepair.contracts.models import Candidate, GuideSignals


ScoreMode = Literal["tsc", "taint_log_lines", "none"]
SinkMatch = Literal["loc", "text", "function"]
Denominator = Literal["none", "trace_files"]
TieBreaker = Literal["candidate_id", "order"]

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
    sink_match: SinkMatch = "text"
    denominator: Denominator = "trace_files"
    tie_breaker: TieBreaker = "candidate_id"

    def __post_init__(self) -> None:
        if self.score_mode not in ("tsc", "taint_log_lines", "none"):
            raise ValueError(f"Unsupported score mode: {self.score_mode}")
        if isinstance(self.keep_k, bool) or not isinstance(self.keep_k, int):
            raise TypeError("keep_k must be an integer")
        if self.keep_k < 1:
            raise ValueError("keep_k must be at least 1")
        if self.sink_match not in ("loc", "text", "function"):
            raise ValueError(f"Unsupported sink match: {self.sink_match}")
        if self.denominator not in ("none", "trace_files"):
            raise ValueError(f"Unsupported denominator: {self.denominator}")
        if self.tie_breaker not in ("candidate_id", "order"):
            raise ValueError(f"Unsupported tie breaker: {self.tie_breaker}")

    @classmethod
    def paper(cls) -> RankingConfig:
        return cls(
            score_mode="tsc",
            keep_k=1,
            sink_check=True,
            sink_match="text",
            denominator="trace_files",
            tie_breaker="order",
        )

    @classmethod
    def upstream(cls) -> RankingConfig:
        return cls(
            score_mode="taint_log_lines",
            keep_k=2,
            sink_check=False,
            tie_breaker="order",
        )

    @classmethod
    def disabled(cls) -> RankingConfig:
        return cls(score_mode="none", keep_k=1, tie_breaker="order")

    @classmethod
    def for_ablation(cls, trace_ranking: bool) -> RankingConfig:
        return cls.paper() if trace_ranking else cls.disabled()

    @property
    def effective_features(self) -> dict[str, bool]:
        return {"trace_ranking": self.score_mode != "none"}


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


def _score(signals: GuideSignals, config: RankingConfig) -> float | None:
    if config.score_mode == "none":
        return 0.0

    if config.score_mode == "taint_log_lines":
        lines = _number(signals.taint_log_lines)
        if lines is None or lines < 0 or not lines.is_integer():
            return None
        return lines

    if config.denominator == "none":
        statements = _number(signals.unique_taint_statements)
        if statements is None or statements < 0 or not statements.is_integer():
            return None
        return statements

    direct_tsc = _number(signals.tsc)
    if direct_tsc is not None and 0 <= direct_tsc <= 1:
        return direct_tsc

    unique = _number(signals.unique_taint_statements)
    total = _number(signals.total_statements)
    if (
        unique is None
        or total is None
        or total <= 0
        or unique < 0
        or unique > total
    ):
        return None
    return unique / total


def _evidence(signals: GuideSignals) -> dict:
    value = signals.metadata.get("evidence")
    return value if isinstance(value, dict) else {}


def _sink_equal(left: dict, right: dict, mode: SinkMatch) -> bool:
    if not left or not right:
        return False

    if left.get("file") != right.get("file"):
        return False

    if mode == "loc":
        return left.get("line") == right.get("line")

    if mode == "function":
        return left.get("function") == right.get("function")

    if left.get("function") != right.get("function"):
        return False

    left_text = left.get("text") or left.get("message")
    right_text = right.get("text") or right.get("message")
    if not left_text or not right_text:
        return False

    return " ".join(str(left_text).casefold().split()) == (
        " ".join(str(right_text).casefold().split())
    )


def _same_sink(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False
    return " ".join(left.casefold().split()) == " ".join(right.casefold().split())


def _reject_reason(
    signals: GuideSignals,
    baseline: GuideSignals | None,
    config: RankingConfig,
    expected_cwe: str | None,
    expected_sink: str | None,
) -> SkipReason | None:
    if config.score_mode == "none":
        return None

    if signals.metadata.get("ok") is False:
        return "unscorable"

    reference = baseline
    if reference is not None and reference.metadata.get("ok") is False:
        reference = None

    reference_cwe = expected_cwe or (reference.cwe if reference else None)
    if reference_cwe is not None:
        if not signals.cwe or signals.cwe.strip().casefold() != reference_cwe.strip().casefold():
            return "cwe_mismatch"

    if config.sink_check:
        if reference is not None:
            base_sink = _evidence(reference).get("sink")
            candidate_sink = _evidence(signals).get("sink")
            if base_sink:
                if not _sink_equal(base_sink, candidate_sink, config.sink_match):
                    return "sink_mismatch"
            elif not _same_sink(signals.sink, reference.sink):
                return "sink_mismatch"
        elif expected_sink is not None and not _same_sink(signals.sink, expected_sink):
            return "sink_mismatch"

    return None


def rank_candidates(
    items: Sequence[RankingItem],
    config: RankingConfig,
    *,
    baseline: GuideSignals | None = None,
    expected_cwe: str | None = None,
    expected_sink: str | None = None,
) -> RankingReport:
    if expected_cwe is not None and not expected_cwe.strip():
        raise ValueError("expected_cwe must not be blank")
    if expected_sink is not None and not expected_sink.strip():
        raise ValueError("expected_sink must not be blank")

    if config.sink_check and baseline is None:
        if expected_sink is None:
            raise ValueError("expected_sink is required when sink_check is enabled")
        if expected_cwe is None:
            raise ValueError("expected_cwe is required when sink_check is enabled")

    candidate_ids = [make_candidate_id(item.candidate) for item in items]
    if len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError("candidate_id values must be unique within a ranking batch")

    ranked: list[RankedCandidate] = []
    skipped: list[SkippedCandidate] = []

    for item, candidate_id in zip(items, candidate_ids, strict=True):
        reason = _reject_reason(
            item.signals, baseline, config, expected_cwe, expected_sink
        )
        if reason is not None:
            skipped.append(SkippedCandidate(candidate_id, reason))
            continue

        score = _score(item.signals, config)
        if score is None:
            skipped.append(SkippedCandidate(candidate_id, "unscorable"))
            continue

        ranked.append(
            RankedCandidate(item.candidate, item.signals, candidate_id, score)
        )

    if config.score_mode == "none":
        ranked.sort(
            key=lambda result: (
                -result.candidate.attempt,
                result.candidate_id,
            )
        )
    elif config.tie_breaker == "order":
        ranked.sort(
            key=lambda result: (
                -result.score,
                result.candidate.attempt,
                result.candidate_id,
            )
        )
    else:
        ranked.sort(key=lambda result: (-result.score, result.candidate_id))

    selected = ranked[: config.keep_k]
    for item in ranked[config.keep_k:]:
        skipped.append(SkippedCandidate(item.candidate_id, "below_top_k"))

    skipped.sort(key=lambda item: (item.candidate_id, item.reason))
    return RankingReport(ranked=selected, skipped=skipped)
