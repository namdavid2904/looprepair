import pytest
from pydantic import ValidationError

from looprepair.contracts.models import Candidate, GuideSignals
from looprepair.repair.ranking import (
    RankingConfig,
    RankingItem,
    rank_candidates,
)


def make_item(
    candidate_id: str, score: float, *, cwe: str = "CWE-119", sink: str = "memcpy"
) -> RankingItem:
    candidate = Candidate(
        patched_function=f"void repaired_{candidate_id}() {{}}",
        attempt=1,
        metadata={"candidate_id": candidate_id},
    )
    signals = GuideSignals(
        cwe=cwe,
        sink=sink,
        tsc=score,
    )
    return RankingItem(candidate=candidate, signals=signals)


def test_tsc_ranks_higher_score_first():
    items = [
        make_item("candidate-a", 0.2),
        make_item("candidate-b", 0.8),
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in report.ranked] == [
        "candidate-b",
        "candidate-a",
    ]


def test_keep_k_limits_number_of_results():
    items = [
        make_item("candidate-a", 0.2),
        make_item("candidate-b", 0.8),
        make_item("candidate-c", 0.5),
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert len(report.ranked) == 2
    assert [item.candidate_id for item in report.ranked] == [
        "candidate-b",
        "candidate-c",
    ]


def test_upstream_mode_uses_taint_log_lines():
    items = [
        RankingItem(
            candidate=make_item("candidate-a", 0.9).candidate,
            signals=GuideSignals(taint_log_lines=10),
        ),
        RankingItem(
            candidate=make_item("candidate-b", 0.1).candidate,
            signals=GuideSignals(taint_log_lines=100),
        ),
    ]

    report = rank_candidates(items, RankingConfig.upstream())

    assert [item.candidate_id for item in report.ranked] == [
        "candidate-b",
        "candidate-a",
    ]


def test_expected_cwe_rejects_mismatch():
    items = [
        make_item("candidate-a", 0.9, cwe="CWE-120"),
        make_item("candidate-b", 0.5, cwe="CWE-119"),
    ]

    report = rank_candidates(
        items,
        RankingConfig(),
        expected_cwe="CWE-119",
    )

    assert [item.candidate_id for item in report.ranked] == ["candidate-b"]


def test_paper_mode_rejects_sink_mismatch():
    items = [
        make_item("candidate-a", 0.9, sink="strcpy"),
        make_item("candidate-b", 0.5, sink="memcpy"),
    ]

    report = rank_candidates(
        items,
        RankingConfig.paper(),
        expected_cwe="CWE-119",
        expected_sink="memcpy",
    )

    assert [item.candidate_id for item in report.ranked] == ["candidate-b"]


def test_missing_score_is_skipped():
    items = [
        RankingItem(
            candidate=make_item("candidate-a", 0.1).candidate,
            signals=GuideSignals(),
        ),
        make_item("candidate-c", 0.4),
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in report.ranked] == ["candidate-c"]


def test_nan_tsc_is_rejected_by_contract():
    with pytest.raises(ValidationError):
        GuideSignals(tsc=float("nan"))


def test_ties_are_broken_by_candidate_id():
    items = [
        make_item("candidate-z", 0.5),
        make_item("candidate-a", 0.5),
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in report.ranked] == [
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


@pytest.mark.parametrize("score", [1.2, -0.1])
def test_tsc_outside_zero_to_one_is_rejected(score):
    with pytest.raises(ValidationError):
        GuideSignals(tsc=score)


def test_tsc_ratio_with_unique_greater_than_total_is_rejected():
    with pytest.raises(ValidationError):
        GuideSignals(unique_taint_statements=120, total_statements=100)


def test_tsc_ratio_with_negative_unique_is_rejected():
    with pytest.raises(ValidationError):
        GuideSignals(unique_taint_statements=-5, total_statements=100)


def test_negative_taint_log_lines_is_rejected():
    with pytest.raises(ValidationError):
        GuideSignals(taint_log_lines=-10)


def test_boolean_keep_k_is_rejected():
    import pytest

    with pytest.raises(TypeError, match="keep_k must be an integer"):
        RankingConfig(keep_k=True)


def test_fractional_taint_log_lines_is_rejected():
    with pytest.raises(ValidationError):
        GuideSignals(taint_log_lines=12.5)


def test_expected_cwe_ignores_surrounding_whitespace():
    items = [
        make_item("candidate-a", 0.9, cwe=" CWE-119 "),
    ]

    report = rank_candidates(
        items,
        RankingConfig(),
        expected_cwe="CWE-119",
    )

    assert [item.candidate_id for item in report.ranked] == ["candidate-a"]


def test_tsc_ratio_ranks_candidates():
    candidate_a = make_item("candidate-a", 0.1).candidate
    candidate_b = make_item("candidate-b", 0.1).candidate

    items = [
        RankingItem(
            candidate=candidate_a,
            signals=GuideSignals(
                unique_taint_statements=2,
                total_statements=10,
            ),
        ),
        RankingItem(
            candidate=candidate_b,
            signals=GuideSignals(
                unique_taint_statements=8,
                total_statements=10,
            ),
        ),
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert [item.candidate_id for item in report.ranked] == [
        "candidate-b",
        "candidate-a",
    ]
    assert [item.score for item in report.ranked] == [0.8, 0.2]


def test_skipped_cwe_candidate_has_structured_reason():
    report = rank_candidates(
        [make_item("candidate-a", 0.9, cwe="CWE-120")],
        RankingConfig(),
        expected_cwe="CWE-119",
    )

    assert report.ranked == []
    assert len(report.skipped) == 1
    assert report.skipped[0].candidate_id == "candidate-a"
    assert report.skipped[0].reason == "cwe_mismatch"


def test_skipped_sink_candidate_has_structured_reason():
    report = rank_candidates(
        [make_item("candidate-a", 0.9, sink="strcpy")],
        RankingConfig.paper(),
        expected_cwe="CWE-119",
        expected_sink="memcpy",
    )

    assert report.ranked == []
    assert len(report.skipped) == 1
    assert report.skipped[0].reason == "sink_mismatch"


def test_unscorable_candidate_has_structured_reason():
    item = RankingItem(
        candidate=make_item("candidate-a", 0.1).candidate,
        signals=GuideSignals(),
    )

    report = rank_candidates([item], RankingConfig())

    assert report.ranked == []
    assert len(report.skipped) == 1
    assert report.skipped[0].reason == "unscorable"


def test_paper_mode_requires_expected_sink():
    with pytest.raises(ValueError, match="expected_sink is required"):
        rank_candidates([], RankingConfig.paper(), expected_cwe="CWE-119")


def test_fallback_candidate_ids_include_line_range():
    candidates = [
        Candidate(
            patched_function="void repaired() {}",
            start_line=10,
            end_line=15,
            attempt=1,
        ),
        Candidate(
            patched_function="void repaired() {}",
            start_line=20,
            end_line=25,
            attempt=1,
        ),
    ]
    items = [
        RankingItem(candidate=candidate, signals=GuideSignals(tsc=0.5)) for candidate in candidates
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert len(report.ranked) == 2
    assert len({item.candidate_id for item in report.ranked}) == 2


def test_candidates_below_top_k_are_reported():
    items = [
        make_item("candidate-a", 0.2),
        make_item("candidate-b", 0.9),
        make_item("candidate-c", 0.5),
    ]

    report = rank_candidates(items, RankingConfig(keep_k=1))

    assert [item.candidate_id for item in report.ranked] == ["candidate-b"]
    assert {(item.candidate_id, item.reason) for item in report.skipped} == {
        ("candidate-a", "below_top_k"),
        ("candidate-c", "below_top_k"),
    }


def test_duplicate_candidate_ids_are_rejected():
    items = [
        make_item("duplicate", 0.2),
        make_item("duplicate", 0.8),
    ]

    with pytest.raises(ValueError, match="candidate_id values must be unique"):
        rank_candidates(items, RankingConfig(keep_k=2))


def test_ratio_is_used_when_direct_tsc_is_missing():
    signals = GuideSignals(
        tsc=None,
        unique_taint_statements=8,
        total_statements=10,
    )
    item = RankingItem(
        candidate=make_item("candidate-a", 0.1).candidate,
        signals=signals,
    )

    report = rank_candidates([item], RankingConfig())

    assert len(report.ranked) == 1
    assert report.ranked[0].score == 0.8


def test_candidate_ids_are_unique_after_sanitization():
    first = make_item("a/b", 0.2)
    second = make_item("a-b", 0.8)

    with pytest.raises(ValueError, match="candidate_id values must be unique"):
        rank_candidates([first, second], RankingConfig(keep_k=2))


def test_fallback_candidate_ids_include_file_and_diff():
    candidates = [
        Candidate(
            patched_function="void repaired() {}",
            start_line=10,
            end_line=15,
            attempt=1,
            metadata={"file": "src/first.c", "diff": "diff --git a/first.c"},
        ),
        Candidate(
            patched_function="void repaired() {}",
            start_line=10,
            end_line=15,
            attempt=1,
            metadata={"file": "src/second.c", "diff": "diff --git a/second.c"},
        ),
    ]
    items = [
        RankingItem(candidate=candidate, signals=GuideSignals(tsc=0.5)) for candidate in candidates
    ]

    report = rank_candidates(items, RankingConfig(keep_k=2))

    assert len(report.ranked) == 2
    assert len({item.candidate_id for item in report.ranked}) == 2


def test_paper_mode_requires_expected_cwe():
    with pytest.raises(ValueError, match="expected_cwe is required"):
        rank_candidates(
            [],
            RankingConfig.paper(),
            expected_sink="memcpy",
        )


def test_blank_expected_cwe_is_rejected():
    with pytest.raises(ValueError, match="expected_cwe must not be blank"):
        rank_candidates(
            [],
            RankingConfig(),
            expected_cwe=" ",
        )
