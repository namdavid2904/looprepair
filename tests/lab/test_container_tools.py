"""Container-side helpers, tested on the host with synthetic analysis directories."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from looprepair.lab.container import lab_ctl, taint_evidence

SOURCE = "int f(void)\n{\n    int c = g();\n    assert(c >= 0);\n    return c;\n}\n"


def make_analysis(tmp_path, *, crash_line=4, repeats=2):
    src = tmp_path / "t.c"
    src.write_text(SOURCE)
    kdir = tmp_path / "analysis" / "klee-out-taint-0"
    kdir.mkdir(parents=True)
    lines = ["KLEE: TaintTrack: /klee-uclibc/libc/x.c:278:0:0 : argument : (_ bv1 64)\n\n"]
    for ln in (3, 4):
        lines += [f"KLEE: TaintTrack: {src}:{ln}:5:7{ln} : integer : true\n\n"] * repeats
    (kdir / "taint.log").write_text("".join(lines))
    (kdir / "test000001.assert.err").write_text(
        f"Error: ASSERTION FAIL: c >= 0\nFile: {src}\nLine: {crash_line}\nColumn: 2\nStack:\n"
        f"        #000073639 in f () at {src}:{crash_line}:2\n        #5 in main (=7)\n"
    )
    (tmp_path / "analysis" / "analysis.json").write_text(
        json.dumps({"analysis_output": [{"bug_type": "assertion error"}]})
    )
    return tmp_path / "analysis", src


def test_read_evidence_dedups_loops_and_skips_library(tmp_path):
    adir, src = make_analysis(tmp_path)
    ev = taint_evidence.read_evidence(str(adir))
    assert ev["statements"] == 2  # lines 3 and 4, repeats collapsed, klee-uclibc excluded
    assert ev["total_statements"] == 4  # signature, decl, assert, return; braces excluded
    assert ev["log_lines"] == 1 * 2 + 2 * 2 * 2  # every physical line, blank ones included
    assert ev["bug_type"] == "assertion error"
    assert ev["sink"] == {
        "file": str(src),
        "line": 4,
        "function": "f",
        "message": "ASSERTION FAIL: c >= 0",
        "text": "assert(c >= 0);",
    }


def test_sink_falls_back_to_last_target_record_without_error_file(tmp_path):
    adir, src = make_analysis(tmp_path)
    (adir / "klee-out-taint-0" / "test000001.assert.err").unlink()
    ev = taint_evidence.read_evidence(str(adir))
    assert ev["sink"]["line"] == 4 and ev["sink"]["text"] == "assert(c >= 0);"


def test_no_taint_log_gives_empty_evidence(tmp_path):
    ev = taint_evidence.read_evidence(str(tmp_path))
    assert ev["log_lines"] == 0 and ev["sink"] is None and ev["taint_log"] is None


def test_function_diff_replaces_the_line_range():
    hunks = lab_ctl.function_diff(SOURCE, 3, 4, "    int c = g();\n    if (c < 0) return 0;\n")
    assert hunks.startswith("@@") and "+    if (c < 0) return 0;" in hunks
    assert "-    assert(c >= 0);" in hunks


@pytest.mark.parametrize(
    ("start", "end", "body"),
    [(0, 2, "x\n"), (3, 99, "x\n"), (4, 3, "x\n"), (3, 3, "    int c = g();")],
)
def test_function_diff_rejects_bad_ranges_and_noops(start, end, body):
    with pytest.raises(ValueError, match="outside|does not change"):
        lab_ctl.function_diff(SOURCE, start, end, body)


def test_function_diff_rejects_non_ascii():
    with pytest.raises(ValueError, match="ASCII"):
        lab_ctl.function_diff(SOURCE, 3, 3, "    int c = 'é';\n")


@pytest.mark.skipif(shutil.which("patch") is None, reason="needs the patch utility")
def test_function_diff_applies_and_reverts_with_patch(tmp_path):
    target = tmp_path / "t.c"
    target.write_text(SOURCE)
    hunks = lab_ctl.function_diff(SOURCE, 4, 4, "    if (c < 0) return 0;\n    assert(c >= 0);\n")
    patch_file = tmp_path / "p.diff"
    patch_file.write_text(f"--- {target}\n+++ {target}\n{hunks}")  # what PatchCandidate.write does
    run = {"stdin": subprocess.DEVNULL, "capture_output": True, "check": True}
    subprocess.run(["patch", "-u", str(target), str(patch_file)], **run)
    assert "if (c < 0) return 0;" in target.read_text()
    subprocess.run(["patch", "-R", "-u", str(target), str(patch_file)], **run)
    assert target.read_text() == SOURCE


def test_resolve_source_matches_validation_engine_rules(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "gif2tiff.c").write_text("x")
    assert lab_ctl.resolve_source(str(tmp_path), str(tmp_path / "tools" / "gif2tiff.c")) == str(
        tmp_path / "tools" / "gif2tiff.c"
    )
    with pytest.raises(ValueError, match="escapes source directory"):
        lab_ctl.resolve_source(str(tmp_path), "/abs/a.c")
    assert lab_ctl.resolve_source(str(tmp_path), "tools/gif2tiff.c") == str(
        tmp_path / "tools" / "gif2tiff.c"
    )
    assert lab_ctl.resolve_source(str(tmp_path), "gif2tiff.c") == str(
        tmp_path / "tools" / "gif2tiff.c"
    )
    with pytest.raises(ValueError, match="found 0"):
        lab_ctl.resolve_source(str(tmp_path), "missing.c")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "gif2tiff.c").write_text("y")
    with pytest.raises(ValueError, match="found 2"):
        lab_ctl.resolve_source(str(tmp_path), "gif2tiff.c")


def test_hunks_only_strips_headers_and_validates():
    assert lab_ctl.hunks_only("--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y").startswith("@@")
    assert lab_ctl.hunks_only("@@ -1 +1 @@\n-x\n+y\n").endswith("+y\n")
    with pytest.raises(ValueError, match="no hunks"):
        lab_ctl.hunks_only("--- a\n+++ b\n")


def test_validate_evidence_rejects_missing_taint_log():
    evidence = {
        "taint_log": None,
        "sink": {"file": "/src/test.c"},
        "statements": 1,
        "total_statements": 4,
    }
    assert "taint.log is missing" in lab_ctl.validate_evidence(evidence)


def test_validate_evidence_rejects_empty_taint_log(tmp_path):
    taint_log = tmp_path / "taint.log"
    taint_log.write_text("")
    evidence = {
        "taint_log": str(taint_log),
        "sink": {"file": "/src/test.c"},
        "statements": 1,
        "total_statements": 4,
    }
    assert "taint.log is empty" in lab_ctl.validate_evidence(evidence)


def test_validate_evidence_rejects_missing_sink(tmp_path):
    taint_log = tmp_path / "taint.log"
    taint_log.write_text("some taint evidence\n")
    evidence = {
        "taint_log": str(taint_log),
        "sink": None,
        "statements": 1,
        "total_statements": 4,
    }
    assert "no valid sink found" in lab_ctl.validate_evidence(evidence)


def test_validate_evidence_accepts_complete_evidence(tmp_path):
    taint_log = tmp_path / "taint.log"
    taint_log.write_text("some taint evidence\n")
    evidence = {
        "taint_log": str(taint_log),
        "sink": {"file": "/src/test.c"},
        "statements": 2,
        "total_statements": 4,
    }
    assert lab_ctl.validate_evidence(evidence) == []
