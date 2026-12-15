"""Pure helpers for location prediction."""

from __future__ import annotations

import pytest

from looprepair.repair.engine import RepairInput
from looprepair.repair.location_predict import (
    parse_predict_response,
    resolve_vulnerable_hunks,
)


def _approved() -> RepairInput:
    return RepairInput(
        source="int f(void)\n{\n    int c = g();\n    assert(c >= 0);\n    return c;\n}\n",
        expected_behavior="keep assert safe",
        first_line=10,
        source_file="tools/gif2tiff.c",
    )


def test_resolve_hunks_suffix_match_and_relative_lines():
    hunks = resolve_vulnerable_hunks(
        _approved(),
        [
            {"file": "/data/vulnloc/x/src/tools/gif2tiff.c", "line": 13},
            {"file": "/data/other/a.c", "line": 13},
            {"file": "/data/vulnloc/x/src/tools/gif2tiff.c", "line": 99},
        ],
    )
    assert [(h.relative_line, h.file_line, h.line_text) for h in hunks] == [
        (4, 13, "    assert(c >= 0);"),
    ]


def test_resolve_empty_when_no_match():
    assert resolve_vulnerable_hunks(_approved(), [{"file": "other.c", "line": 10}]) == []


def test_parse_predict_accepts_paper_sequence():
    text = '{"sequence": "1,2,3,4,5,[ADD],6,[7],[ADD],8"}'
    assert parse_predict_response(text).startswith("1,2,3")


def test_parse_predict_rejects_empty_tokens():
    with pytest.raises(ValueError, match="invalid location-prediction"):
        parse_predict_response('{"sequence": "???,!!!"}')
