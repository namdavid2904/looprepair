"""Container-side control for the lab adapter (Python >= 3.9, run with the looprepair conda python).

    python lab_ctl.py analyze  BUG_JSON [--minutes N]
    python lab_ctl.py rebuild  BUG_JSON
    python lab_ctl.py guide    BUG_JSON   < candidate.json
    python lab_ctl.py evidence ANALYSIS_DIR

Every command prints exactly one result line, "LABCTL_RESULT {json}", as its last stdout line.
Upstream code is imported lazily so this file can be imported (and unit-tested) without it.

`guide` replays what upstream Scenario.analyze_for_guide does (apply -> rebuild -> analyze ->
revert) but reads the taint evidence while the patch is still applied, and always restores the
source file and the baseline analysis directory afterwards.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import shutil
import sys

UPSTREAM = os.environ.get("LOOPREPAIR_UPSTREAM", "/looprepair/looprepair")
MARKER = "LABCTL_RESULT "
HERE = os.path.dirname(os.path.abspath(__file__))


def emit(result: dict) -> int:
    print(MARKER + json.dumps(result), flush=True)
    return 0


def function_diff(source_text: str, start: int, end: int, patched_function: str) -> str:
    """Unified-diff hunks that replace lines start..end (1-based, inclusive) with the function.

    upstream PatchCandidate.write() adds the ---/+++ header itself, so hunks only."""
    old = source_text.splitlines(True)
    if not (1 <= start <= end <= len(old)):
        raise ValueError(f"line range {start}-{end} is outside the file ({len(old)} lines)")
    body = patched_function if patched_function.endswith("\n") else patched_function + "\n"
    new = old[: start - 1] + body.splitlines(True) + old[end:]
    hunks = "".join(list(difflib.unified_diff(old, new, "a", "b", n=3))[2:])
    if not hunks:
        raise ValueError("candidate does not change the file")
    if not hunks.isascii():
        raise ValueError("candidate diff is not ASCII (upstream writes it with the locale codec)")
    return hunks


def resolve_source(source_directory: str, file: str) -> str:
    """Same rules as the validation engine: absolute | relative to the source dir | unique name."""
    if os.path.isabs(file):
        return file
    if "/" in file:
        return os.path.join(source_directory, file)
    matches = [
        os.path.join(root, name)
        for root, _, names in os.walk(source_directory)
        for name in names
        if name == file
    ]
    if len(matches) != 1:
        raise ValueError(f"expected one {file} under {source_directory}, found {len(matches)}")
    return matches[0]


def hunks_only(diff: str) -> str:
    """Strip ---/+++ headers: upstream PatchCandidate.write() adds its own."""
    lines = diff.splitlines(True)
    while lines and not lines[0].startswith("@@"):
        lines.pop(0)
    text = "".join(lines)
    if not text:
        raise ValueError("diff has no hunks")
    if not text.isascii():
        raise ValueError("candidate diff is not ASCII (upstream writes it with the locale codec)")
    return text if text.endswith("\n") else text + "\n"


def load_scenario(bug_json: str, minutes: int | None = None):
    for path in (UPSTREAM, HERE):
        if path not in sys.path:
            sys.path.insert(0, path)
    os.chdir(UPSTREAM)
    import scenario  # upstream module  # noqa: PLC0415

    scn = scenario.Scenario.for_file(bug_json, skip_fuzzing=True)
    if minutes:
        scn.time_limit_minutes_analysis = minutes
    return scn


def cmd_analyze(args: argparse.Namespace) -> int:
    import taint_evidence  # noqa: PLC0415

    scn = load_scenario(args.bug_json, args.minutes)
    try:
        scn.analyze()
    except Exception as exc:  # any analyzer failure becomes a skip reason, never a crash
        return emit({"ok": False, "skip_reason": f"{type(exc).__name__}: {exc}"})
    adir = scn.analysis_directory
    if not os.path.exists(scn.localization_path):
        return emit({"ok": False, "skip_reason": "analysis produced no localization.json"})
    evidence = taint_evidence.read_evidence(adir)
    return emit(
        {
            "ok": True,
            "analysis_dir": adir,
            "localization_path": scn.localization_path,
            "analysis_path": scn.analysis_path,
            "taint_path": evidence["taint_log"],
            "bug_type": evidence["bug_type"],
            "evidence": evidence,
        }
    )


def cmd_rebuild(args: argparse.Namespace) -> int:
    scn = load_scenario(args.bug_json)
    try:
        scn.rebuild(prebuild=True)
    except Exception as exc:
        return emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return emit({"ok": True})


def cmd_evidence(args: argparse.Namespace) -> int:
    for path in (UPSTREAM, HERE):
        if path not in sys.path:
            sys.path.insert(0, path)
    import taint_evidence  # noqa: PLC0415

    return emit({"ok": True, "evidence": taint_evidence.read_evidence(args.analysis_dir)})


def cmd_guide(args: argparse.Namespace) -> int:
    request = json.load(sys.stdin)
    scn = load_scenario(args.bug_json, args.minutes)
    import taint_evidence  # noqa: PLC0415
    from candidate import PatchCandidate  # noqa: PLC0415
    from location import Location  # noqa: PLC0415

    try:
        path = resolve_source(scn.source_directory, request["file"])
        with open(path, "rb") as fh:
            original = fh.read()
        if request.get("diff"):
            diff = hunks_only(request["diff"])
        else:
            diff = function_diff(
                original.decode("latin-1"),
                int(request["start_line"]),
                int(request["end_line"]),
                request["patched_function"],
            )
    except (ValueError, OSError, KeyError) as exc:
        return emit({"ok": False, "stage": "apply", "error": f"{type(exc).__name__}: {exc}"})
    patch = PatchCandidate(
        id_=int(request.get("attempt", 0)),
        location=Location(filename=path, line=int(request.get("start_line") or 1), column=1),
        diff=diff,
    )

    adir = scn.analysis_directory
    backup = adir + ".guide_bak"
    shutil.rmtree(backup, ignore_errors=True)
    if os.path.isdir(adir):
        shutil.copytree(adir, backup)
    result: dict = {"ok": False, "stage": "apply", "error": "unknown"}
    applied = False
    try:
        patch.apply()
        applied = True
        try:
            scn.rebuild(prebuild=False, clean=False, record_compile_commands=False)
        except Exception as exc:
            result = {"ok": False, "stage": "compile", "error": f"{type(exc).__name__}: {exc}"}
        else:
            if os.path.isdir(adir):
                shutil.rmtree(adir)
            try:
                scn.analyze()
            except Exception as exc:
                result = {"ok": False, "stage": "analyze", "error": f"{type(exc).__name__}: {exc}"}
            else:
                evidence = taint_evidence.read_evidence(adir)  # patch is still applied here
                result = {"ok": True, "stage": "done", "evidence": evidence}
    except Exception as exc:
        result = {"ok": False, "stage": "apply", "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if applied:
            try:
                patch.revert()
            except Exception as exc:
                result.setdefault("warnings", []).append(f"revert failed: {exc}")
        with open(path, "rb") as fh:
            restored = hashlib.sha256(fh.read()).digest() == hashlib.sha256(original).digest()
        if not restored:  # never leave the lab tree dirty
            with open(path, "wb") as fh:
                fh.write(original)
            result.setdefault("warnings", []).append("source restored from memory copy")
        if os.path.isdir(adir):
            shutil.rmtree(adir)
        if os.path.isdir(backup):
            shutil.move(backup, adir)
    return emit(result)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name, handler in (("analyze", cmd_analyze), ("rebuild", cmd_rebuild), ("guide", cmd_guide)):
        p = sub.add_parser(name)
        p.add_argument("bug_json")
        if name != "rebuild":
            p.add_argument("--minutes", type=int, default=None)
        p.set_defaults(handler=handler)
    p = sub.add_parser("evidence")
    p.add_argument("analysis_dir")
    p.set_defaults(handler=cmd_evidence)
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
