"""Parse CrashRepair localization.json into vulnerable_locations."""

from __future__ import annotations

import pytest

from looprepair.lab.container.localization import parse_vulnerable_locations


def test_parse_localization_list_extracts_file_and_line():
    raw = [{"location": "/data/vulnloc/libtiff/CVE-2016-3186/src/tools/gif2tiff.c:355"}]
    out = parse_vulnerable_locations(raw)
    assert out == [
        {"file": "/data/vulnloc/libtiff/CVE-2016-3186/src/tools/gif2tiff.c", "line": 355}
    ]


def test_parse_keeps_constraint_when_present():
    raw = [
        {
            "location": "/data/x/src/tools/gif2tiff.c:353",
            "constraint": "(@var(integer, count) >= 0)",
        }
    ]
    out = parse_vulnerable_locations(raw)
    assert out == [
        {
            "file": "/data/x/src/tools/gif2tiff.c",
            "line": 353,
            "constraint": "(@var(integer, count) >= 0)",
        }
    ]


def test_parse_skips_bad_entries_keeps_good():
    raw = [
        {"location": "not-a-location"},
        {"location": "/data/x/a.c:10"},
        {"nope": True},
        12,
    ]
    out = parse_vulnerable_locations(raw)
    assert out == [{"file": "/data/x/a.c", "line": 10}]


def test_parse_rejects_non_list():
    with pytest.raises(ValueError, match="localization must be a JSON list"):
        parse_vulnerable_locations({"location": "/a.c:1"})


def test_parse_localization_file_line_column():
    # CrashRepair writes file:line:column; the column must not be read as the line.
    raw = [{"location": "/data/vulnloc/libtiff/CVE-2016-3186/src/tools/gif2tiff.c:357:13"}]
    assert parse_vulnerable_locations(raw) == [
        {"file": "/data/vulnloc/libtiff/CVE-2016-3186/src/tools/gif2tiff.c", "line": 357}
    ]
