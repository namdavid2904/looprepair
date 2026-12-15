"""Ranking tests. Numbers come from the real CVE-2016-3186 probe run (rank_probe.py)."""

from __future__ import annotations

from looprepair.contracts.models import GuideSignals
from looprepair.lab.ranking import (
    RankingConfig,
    RankItem,
    failed_signals,
    rank,
    signals_from_evidence,
)

SRC = "/data/vulnloc/libtiff/CVE-2016-3186/src/tools/gif2tiff.c"


def evidence(
    *, line=355, text="assert(count >= 0);", stmts=32, total=379, log=47828, bug="assertion error"
):
    return {
        "bug_type": bug,
        "log_lines": log,
        "statements": stmts,
        "total_statements": total,
        "taint_log": "/x/taint.log",
        "sink": {
            "file": SRC,
            "line": line,
            "function": "readextension",
            "message": f"ASSERTION FAIL: {text}",
            "text": text,
        },
    }


def item(cid: str, order: int, **kw) -> RankItem:
    return RankItem(cid, signals_from_evidence(evidence(**kw)), order)


BASE = signals_from_evidence(evidence())


def probe_items() -> list[RankItem]:
    return [
        item("noop", 0, line=356),  # comment only: crash line shifts, nothing new executed
        item("changed", 1, text="assert(count >= 1);"),  # same line, different sink text
        item("guard", 2, line=358, stmts=33, total=381, log=47834),  # tainted if-guard
    ]


def ids(items: list[RankItem]) -> list[str]:
    return [i.candidate_id for i in items]


def test_paper_picks_guard_rejects_changed_sink_tolerates_line_shift():
    result = rank(probe_items(), BASE, RankingConfig.paper())
    assert ids(result.selected) == ["guard"]
    assert [i.candidate_id for i, _ in result.ranked] == ["guard", "noop"]
    assert [i.candidate_id for i, _ in result.rejected] == ["changed"]
    assert "sink changed" in result.rejected[0][1]
    assert "count >= 1" in result.rejected[0][1]  # message names the differing sink text


def test_tsc_value_matches_probe():
    result = rank(probe_items(), BASE, RankingConfig.paper())
    assert round(result.ranked[0][1], 6) == 0.086614
    assert round(result.ranked[1][1], 6) == 0.084433


def test_sink_match_loc_rejects_every_shifted_patch():
    result = rank(probe_items(), BASE, RankingConfig(sink_match="loc"))
    assert ids(result.selected) == ["changed"]  # why `text` is the default


def test_denominator_none_uses_raw_statement_count():
    result = rank(probe_items(), BASE, RankingConfig(denominator="none"))
    assert [s for _, s in result.ranked] == [33.0, 32.0]


def test_upstream_ranks_by_log_lines_keeps_two_no_sink_check():
    result = rank(probe_items(), BASE, RankingConfig.upstream())
    assert ids(result.selected) == ["guard", "noop"]  # tie noop/changed -> generation order
    assert result.rejected == []


def test_bug_type_change_rejected_in_every_scoring_mode():
    items = [item("other", 0, bug="buffer overflow")]
    for cfg in (RankingConfig.paper(), RankingConfig.upstream()):
        result = rank(items, BASE, cfg)
        assert result.selected == [] and "bug type changed" in result.rejected[0][1]


def test_failed_analysis_is_rejected_but_ablation_keeps_it():
    bad = RankItem("bad", failed_signals("compile", "boom"), 0)
    assert rank([bad], BASE, RankingConfig.paper()).selected == []
    assert ids(rank([bad], BASE, RankingConfig.disabled()).selected) == ["bad"]


def test_disabled_arm_takes_newest_without_assessment():
    items = [item("old", 0, stmts=40), item("new", 1, stmts=1, text="assert(0);")]
    result = rank(items, BASE, RankingConfig.disabled())
    assert ids(result.selected) == ["new"] and result.rejected == []


def test_effective_features_attestation():
    assert RankingConfig.paper().effective_features == {"trace_ranking": True}
    assert RankingConfig.upstream().effective_features == {"trace_ranking": True}
    assert RankingConfig.for_ablation(False).effective_features == {"trace_ranking": False}
    assert rank([], BASE, RankingConfig.disabled()).effective_features == {"trace_ranking": False}


def test_missing_baseline_disables_filters_but_still_scores():
    result = rank(probe_items(), None, RankingConfig.paper())
    assert ids(result.selected) == ["guard"] and result.rejected == []


def test_signals_are_compact_and_json_safe():
    signals = signals_from_evidence(evidence())
    assert signals.cwe == "assertion error"
    assert signals.sink == "gif2tiff.c:355 assert(count >= 0);"
    assert "32 executed taint statements / 379" in (signals.taint_summary or "")
    assert GuideSignals.model_validate_json(signals.model_dump_json()) == signals
