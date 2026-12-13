from looprepair.contracts.models import Candidate, GuideSignals
from looprepair.repair.ranking import (
    RankingConfig,
    RankingItem,
    rank_candidates,
)


def make_item(candidate_id: str, score: float, *, cwe: str = "CWE-119",
              sink: str = "memcpy") -> RankingItem:
    candidate = Candidate(
        patched_function=f"void repaired_{candidate_id}() {{}}",
        attempt=1,
        metadata={"candidate_id": candidate_id},
    )
    signals = GuideSignals(
        cwe=cwe,
        sink=sink,
        metadata={"tsc": score},
    )
    return RankingItem(candidate=candidate, signals=signals)


def test_tsc_ranks_higher_score_first():
    items = [
        make_item("candidate-a", 0.2),
        make_item("candidate-b", 0.8),
    ]

    ranked = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in ranked] == [
        "candidate-b",
        "candidate-a",
    ]


def test_keep_k_limits_number_of_results():
    items = [
        make_item("candidate-a", 0.2),
        make_item("candidate-b", 0.8),
        make_item("candidate-c", 0.5),
    ]

    ranked = rank_candidates(items, RankingConfig(keep_k=2))

    assert len(ranked) == 2
    assert [item.candidate_id for item in ranked] == [
        "candidate-b",
        "candidate-c",
    ]


def test_upstream_mode_uses_taint_log_lines():
    items = [
        RankingItem(
            candidate=make_item("candidate-a", 0.9).candidate,
            signals=GuideSignals(metadata={"taint_log_lines": 10}),
        ),
        RankingItem(
            candidate=make_item("candidate-b", 0.1).candidate,
            signals=GuideSignals(metadata={"taint_log_lines": 100}),
        ),
    ]

    ranked = rank_candidates(items, RankingConfig.upstream())

    assert [item.candidate_id for item in ranked] == [
        "candidate-b",
        "candidate-a",
    ]


def test_expected_cwe_rejects_mismatch():
    items = [
        make_item("candidate-a", 0.9, cwe="CWE-120"),
        make_item("candidate-b", 0.5, cwe="CWE-119"),
    ]

    ranked = rank_candidates(
        items,
        RankingConfig(),
        expected_cwe="CWE-119",
    )

    assert [item.candidate_id for item in ranked] == ["candidate-b"]


def test_paper_mode_rejects_sink_mismatch():
    items = [
        make_item("candidate-a", 0.9, sink="strcpy"),
        make_item("candidate-b", 0.5, sink="memcpy"),
    ]

    ranked = rank_candidates(
        items,
        RankingConfig.paper(),
        expected_sink="memcpy",
    )

    assert [item.candidate_id for item in ranked] == ["candidate-b"]


def test_missing_or_invalid_score_is_skipped():
    items = [
        RankingItem(
            candidate=make_item("candidate-a", 0.1).candidate,
            signals=GuideSignals(metadata={}),
        ),
        RankingItem(
            candidate=make_item("candidate-b", 0.1).candidate,
            signals=GuideSignals(metadata={"tsc": float("nan")}),
        ),
        make_item("candidate-c", 0.4),
    ]

    ranked = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in ranked] == ["candidate-c"]


def test_ties_are_broken_by_candidate_id():
    items = [
        make_item("candidate-z", 0.5),
        make_item("candidate-a", 0.5),
    ]

    ranked = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in ranked] == [
        "candidate-a",
        "candidate-z",
    ]


def test_invalid_keep_k_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="keep_k must be at least 1"):
        RankingConfig(keep_k=0)


def test_invalid_score_mode_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="Unsupported score mode"):
        RankingConfig(score_mode="invalid")


def test_tsc_outside_zero_to_one_is_skipped():
    items = [
        make_item("candidate-a", 1.2),
        make_item("candidate-b", -0.1),
        make_item("candidate-c", 0.7),
    ]

    ranked = rank_candidates(items, RankingConfig())

    assert [item.candidate_id for item in ranked] == ["candidate-c"]


def test_tsc_ratio_with_unique_greater_than_total_is_skipped():
    candidate = make_item("candidate-a", 0.1).candidate
    signals = GuideSignals(
        metadata={
            "unique_taint_statements": 120,
            "total_statements": 100,
        }
    )

    ranked = rank_candidates(
        [RankingItem(candidate=candidate, signals=signals)],
        RankingConfig(),
    )

    assert ranked == []


def test_tsc_ratio_with_negative_unique_is_skipped():
    candidate = make_item("candidate-a", 0.1).candidate
    signals = GuideSignals(
        metadata={
            "unique_taint_statements": -5,
            "total_statements": 100,
        }
    )

    ranked = rank_candidates(
        [RankingItem(candidate=candidate, signals=signals)],
        RankingConfig(),
    )

    assert ranked == []


def test_negative_taint_log_lines_is_skipped():
    candidate = make_item("candidate-a", 0.1).candidate
    signals = GuideSignals(metadata={"taint_log_lines": -10})

    ranked = rank_candidates(
        [RankingItem(candidate=candidate, signals=signals)],
        RankingConfig.upstream(),
    )

    assert ranked == []


def test_boolean_keep_k_is_rejected():
    import pytest

    with pytest.raises(TypeError, match="keep_k must be an integer"):
        RankingConfig(keep_k=True)


def test_fractional_taint_log_lines_is_skipped():
    candidate = make_item("candidate-a", 0.1).candidate
    signals = GuideSignals(metadata={"taint_log_lines": 12.5})

    ranked = rank_candidates(
        [RankingItem(candidate=candidate, signals=signals)],
        RankingConfig.upstream(),
    )

    assert ranked == []


def test_expected_cwe_ignores_surrounding_whitespace():
    items = [
        make_item("candidate-a", 0.9, cwe=" CWE-119 "),
    ]

    ranked = rank_candidates(
        items,
        RankingConfig(),
        expected_cwe="CWE-119",
    )

    assert [item.candidate_id for item in ranked] == ["candidate-a"]
