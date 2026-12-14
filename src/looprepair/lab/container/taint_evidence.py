"""Taint evidence extraction. Runs INSIDE the lab container (stdlib only, Python >= 3.9).

Reads an analysis directory written by upstream LoopRepair / CrashRepair and prints one JSON
document with the facts that ranking needs. The host never parses raw taint logs.

    python taint_evidence.py <analysis_dir>
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

TAINT_RE = re.compile(r"^KLEE: TaintTrack: (.+?):(\d+):(\d+):(\d+) : (\w+) : ")
FRAME_RE = re.compile(r"^\s*#\d+\s+in\s+(\S+)\s+\(.*\)\s+at\s+(.+?):(\d+)(?::(\d+))?\s*$")
DEFAULT_EXCLUDE = ("/klee", "/opt/zlib")  # same filter as CrashRepair's parallel.py


def norm(text: str) -> str:
    return " ".join(text.split())


def is_excluded(path: str, exclude: tuple[str, ...]) -> bool:
    return any(part in path for part in exclude)


def source_line(path: str, line: int) -> str:
    try:
        with open(path, errors="replace") as fh:
            for number, raw in enumerate(fh, 1):
                if number == line:
                    return norm(raw)
    except OSError:
        pass
    return ""


def count_statements(path: str) -> int:
    """Rough statement count: lines that are not blank, comments, '#' lines or lone braces."""
    count, in_block = 0, False
    try:
        fh = open(path, errors="replace")  # noqa: SIM115 - closed by the with below
    except OSError:
        return 0
    with fh:
        for raw in fh:
            text = raw.strip()
            if in_block:
                if "*/" not in text:
                    continue
                in_block = False
                text = text.split("*/", 1)[1].strip()
            if text.startswith("/*"):
                if "*/" in text:
                    text = text.split("*/", 1)[1].strip()
                else:
                    in_block = True
                    continue
            if not text or text.startswith(("//", "#")) or text in ("{", "}", "};"):
                continue
            count += 1
    return count


def taint_log_path(analysis_dir: str) -> str | None:
    # upstream: klee-out-taint-0 overrides klee-out-concrete-0
    for sub in ("klee-out-taint-0", "klee-out-concrete-0"):
        candidate = os.path.join(analysis_dir, sub, "taint.log")
        if os.path.exists(candidate):
            return candidate
    return None


def parse_klee_error(path: str, exclude: tuple[str, ...]) -> dict | None:
    message, header_file, header_line = "", "", 0
    frames: list[tuple[str, str, int]] = []
    with open(path, errors="replace") as fh:
        for raw in fh:
            raw = raw.rstrip("\n")
            if raw.startswith("Error:"):
                message = raw[6:].strip()
            elif raw.startswith("File:"):
                header_file = raw[5:].strip()
            elif raw.startswith("Line:"):
                try:
                    header_line = int(raw[5:].strip())
                except ValueError:
                    pass
            else:
                match = FRAME_RE.match(raw)
                if match:
                    frames.append((match.group(1), match.group(2), int(match.group(3))))
    if header_file and not is_excluded(header_file, exclude):
        file, line = header_file, header_line
        function = next((f for f, p, n in frames if p == file and n == line), "")
    else:  # crash reported inside the klee/libc runtime: first frame in target code
        target = next(((f, p, n) for f, p, n in frames if not is_excluded(p, exclude)), None)
        if target is None:
            return None
        function, file, line = target
    return {
        "file": file,
        "line": line,
        "function": function,
        "message": message,
        "text": source_line(file, line),
    }


def bug_type(analysis_dir: str) -> str:
    try:
        with open(os.path.join(analysis_dir, "analysis.json"), encoding="utf-8") as fh:
            return json.load(fh)["analysis_output"][0]["bug_type"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return ""


def read_evidence(analysis_dir: str, exclude: tuple[str, ...] = DEFAULT_EXCLUDE) -> dict:
    """Facts for ranking. Call while the candidate patch is still applied: the denominator and
    the sink line text are read from the (patched) source tree."""
    evidence: dict = {
        "bug_type": bug_type(analysis_dir),
        "log_lines": 0,
        "statements": 0,
        "total_statements": 0,
        "taint_log": None,
        "sink": None,
    }
    log = taint_log_path(analysis_dir)
    if log is None:
        return evidence
    evidence["taint_log"] = log
    statements: set[tuple[str, int]] = set()
    last: tuple[str, int] | None = None
    with open(log, errors="replace") as fh:
        for raw in fh:
            evidence["log_lines"] += 1
            match = TAINT_RE.match(raw)
            if not match or is_excluded(match.group(1), exclude):
                continue
            statements.add((match.group(1), int(match.group(2))))
            last = (match.group(1), int(match.group(2)))
    evidence["statements"] = len(statements)
    evidence["total_statements"] = sum(count_statements(f) for f in {f for f, _ in statements})
    for err in sorted(glob.glob(os.path.join(os.path.dirname(log), "*.err"))):
        evidence["sink"] = parse_klee_error(err, exclude)
        if evidence["sink"]:
            break
    if evidence["sink"] is None and last is not None:  # fallback: last record in target code
        evidence["sink"] = {
            "file": last[0],
            "line": last[1],
            "function": "",
            "message": "",
            "text": source_line(*last),
        }
    return evidence


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: taint_evidence.py <analysis_dir>", file=sys.stderr)
        return 2
    print(json.dumps(read_evidence(args[0])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
