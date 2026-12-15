"""Container-side control for the lab adapter."""

from __future__ import annotations

import argparse
import base64
import difflib
import json
import os
import shutil
import signal
import sys
import tempfile

UPSTREAM = os.environ.get("LOOPREPAIR_UPSTREAM", "/looprepair/looprepair")
MARKER = "LABCTL_RESULT "
HERE = os.path.dirname(os.path.abspath(__file__))


def emit(result: dict) -> int:
    print(MARKER + json.dumps(result), flush=True)
    return 0


def atomic_write(path: str, content: bytes) -> None:
    directory = os.path.dirname(path) or "."
    fd, temporary = tempfile.mkstemp(prefix=".looprepair-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def recovery_paths(analysis_dir: str) -> tuple[str, str]:
    return (
        analysis_dir + ".guide_recovery.json",
        analysis_dir + ".guide_bak",
    )


def recover_guide_state(analysis_dir: str) -> bool:
    """Restore source and analysis state after an interrupted guide operation."""
    marker_path, backup_dir = recovery_paths(analysis_dir)
    if not os.path.isfile(marker_path):
        return False

    with open(marker_path, encoding="utf-8") as fh:
        state = json.load(fh)

    source_path = state["source_path"]
    original = base64.b64decode(state["original_source"])

    # Restore source first. This operation is safe to repeat.
    atomic_write(source_path, original)

    # Restore the previous analysis directory, or remove the generated one.
    if os.path.isdir(analysis_dir):
        shutil.rmtree(analysis_dir)

    if state["analysis_existed"]:
        if not os.path.isdir(backup_dir):
            raise RuntimeError(f"Recovery backup is missing: {backup_dir}")
        os.replace(backup_dir, analysis_dir)
    elif os.path.exists(backup_dir):
        shutil.rmtree(backup_dir)

    os.unlink(marker_path)
    return True


def begin_guide_recovery(
    source_path: str,
    original: bytes,
    analysis_dir: str,
) -> str:
    """Persist all recovery data before modifying source or analysis output."""
    marker_path, backup_dir = recovery_paths(analysis_dir)

    if os.path.exists(marker_path):
        recover_guide_state(analysis_dir)

    if os.path.exists(backup_dir):
        shutil.rmtree(backup_dir)

    analysis_existed = os.path.isdir(analysis_dir)
    if analysis_existed:
        shutil.copytree(analysis_dir, backup_dir)

    state = {
        "source_path": os.path.abspath(source_path),
        "original_source": base64.b64encode(original).decode("ascii"),
        "analysis_existed": analysis_existed,
    }
    payload = json.dumps(state, sort_keys=True).encode("utf-8")
    atomic_write(marker_path, payload)
    return marker_path


def function_diff(
    source_text: str,
    start: int,
    end: int,
    patched_function: str,
) -> str:
    """Create unified-diff hunks using the validation engine's line semantics."""
    parts = source_text.split("\n")
    old = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        old.append(parts[-1])

    if not (1 <= start <= end <= len(old)):
        raise ValueError(f"line range {start}-{end} is outside the file ({len(old)} lines)")

    body = patched_function
    if body and not body.endswith("\n"):
        body += "\n"

    new_parts = body.split("\n")
    new = [part + "\n" for part in new_parts[:-1]]
    if new_parts[-1]:
        new.append(new_parts[-1])

    updated = old[: start - 1] + new + old[end:]
    hunks = "".join(list(difflib.unified_diff(old, updated, "a", "b", n=3))[2:])
    if not hunks:
        raise ValueError("candidate does not change the file")
    if not hunks.isascii():
        raise ValueError("candidate diff is not ASCII (upstream writes it with the locale codec)")
    return hunks


def resolve_source(source_directory: str, file: str) -> str:
    """Resolve a source file and reject paths outside the source directory."""
    source_root = os.path.realpath(source_directory)

    if os.path.isabs(file):
        target = os.path.realpath(file)
    elif "/" in file:
        target = os.path.realpath(os.path.join(source_root, file))
    else:
        matches = [
            os.path.realpath(os.path.join(root, name))
            for root, _, names in os.walk(source_root)
            for name in names
            if name == file
        ]
        if len(matches) != 1:
            raise ValueError(f"expected one {file} under {source_directory}, found {len(matches)}")
        target = matches[0]

    if os.path.commonpath((source_root, target)) != source_root:
        raise ValueError(f"source file escapes source directory: {file}")
    if not os.path.isfile(target):
        raise ValueError(f"source file does not exist: {target}")
    return target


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
    import scenario  # noqa: PLC0415

    scn = scenario.Scenario.for_file(bug_json, skip_fuzzing=True)
    if minutes:
        scn.time_limit_minutes_analysis = minutes
    return scn


def validate_evidence(evidence: dict) -> list[str]:
    """Return validation errors for incomplete taint evidence."""
    errors = []
    taint_path = evidence.get("taint_log")
    sink = evidence.get("sink")
    statements = int(evidence.get("statements", 0))
    total = int(evidence.get("total_statements", 0))

    if not taint_path or not os.path.isfile(taint_path):
        errors.append("taint.log is missing")
    elif os.path.getsize(taint_path) == 0:
        errors.append("taint.log is empty")

    if not isinstance(sink, dict) or not sink.get("file"):
        errors.append("no valid sink found")

    if statements < 0 or total < 0:
        errors.append("statement counts cannot be negative")
    elif statements > total:
        errors.append("taint statements exceed total statements")

    if total == 0 and statements > 0:
        errors.append("total_statements is zero while taint statements are positive")

    return errors


def cmd_analyze(args: argparse.Namespace) -> int:
    import localization  # noqa: PLC0415
    import taint_evidence  # noqa: PLC0415

    scn = load_scenario(args.bug_json, args.minutes)
    recover_guide_state(scn.analysis_directory)

    try:
        scn.analyze()
    except Exception as exc:
        return emit({"ok": False, "skip_reason": f"{type(exc).__name__}: {exc}"})

    adir = scn.analysis_directory
    if not os.path.exists(scn.localization_path):
        return emit({"ok": False, "skip_reason": "analysis produced no localization.json"})

    try:
        with open(scn.localization_path, encoding="utf-8") as fh:
            localization_raw = json.load(fh)
        vulnerable_locations = localization.parse_vulnerable_locations(localization_raw)
    except Exception as exc:
        return emit(
            {
                "ok": False,
                "skip_reason": (
                    f"could not parse localization.json: {type(exc).__name__}: {exc}"
                ),
            }
        )

    try:
        evidence = taint_evidence.read_evidence(adir)
    except Exception as exc:
        return emit(
            {
                "ok": False,
                "skip_reason": f"could not read taint evidence: {type(exc).__name__}: {exc}",
            }
        )

    taint_path = evidence.get("taint_log")
    sink = evidence.get("sink")
    statements = int(evidence.get("statements", 0))
    total_statements = int(evidence.get("total_statements", 0))

    evidence_errors = []

    if not taint_path or not os.path.isfile(taint_path):
        evidence_errors.append("taint.log is missing")
    elif os.path.getsize(taint_path) == 0:
        evidence_errors.append("taint.log is empty")

    if not isinstance(sink, dict) or not sink.get("file"):
        evidence_errors.append("no valid sink found")

    if statements < 0 or total_statements < 0:
        evidence_errors.append("statement counts cannot be negative")
    elif statements > total_statements:
        evidence_errors.append("taint statements exceed total statements")

    if total_statements == 0 and statements > 0:
        evidence_errors.append("total_statements is zero while taint statements are positive")

    if evidence_errors:
        return emit(
            {
                "ok": False,
                "evidence_ok": False,
                "skip_reason": "; ".join(evidence_errors),
                "analysis_dir": adir,
                "evidence": evidence,
            }
        )

    return emit(
        {
            "ok": True,
            "evidence_ok": True,
            "analysis_dir": adir,
            "localization_path": scn.localization_path,
            "analysis_path": scn.analysis_path,
            "taint_path": taint_path,
            "bug_type": evidence["bug_type"],
            "evidence": evidence,
            "vulnerable_locations": vulnerable_locations,
        }
    )


def cmd_rebuild(args: argparse.Namespace) -> int:
    scn = load_scenario(args.bug_json)
    recover_guide_state(scn.analysis_directory)

    try:
        scn.rebuild(prebuild=True)
    except Exception as exc:
        return emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return emit({"ok": True})


def cmd_recover(args: argparse.Namespace) -> int:
    scn = load_scenario(args.bug_json)
    recovered = recover_guide_state(scn.analysis_directory)
    return emit({"ok": True, "recovered": recovered})


def cmd_evidence(args: argparse.Namespace) -> int:
    for path in (UPSTREAM, HERE):
        if path not in sys.path:
            sys.path.insert(0, path)
    import taint_evidence  # noqa: PLC0415

    return emit({"ok": True, "evidence": taint_evidence.read_evidence(args.analysis_dir)})


def cmd_guide(args: argparse.Namespace) -> int:
    request = json.load(sys.stdin)
    scn = load_scenario(args.bug_json, args.minutes)
    recover_guide_state(scn.analysis_directory)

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
        location=Location(
            filename=path,
            line=int(request.get("start_line") or 1),
            column=1,
        ),
        diff=diff,
    )

    adir = scn.analysis_directory
    try:
        begin_guide_recovery(path, original, adir)
    except Exception as exc:
        return emit({"ok": False, "stage": "backup", "error": f"{type(exc).__name__}: {exc}"})

    result: dict = {"ok": False, "stage": "apply", "error": "unknown"}

    try:
        patch.apply()
        try:
            scn.rebuild(
                prebuild=False,
                clean=False,
                record_compile_commands=False,
            )
        except Exception as exc:
            result = {
                "ok": False,
                "stage": "compile",
                "error": f"{type(exc).__name__}: {exc}",
            }
        else:
            if os.path.isdir(adir):
                shutil.rmtree(adir)
            try:
                scn.analyze()
            except Exception as exc:
                result = {
                    "ok": False,
                    "stage": "analyze",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            else:
                evidence = taint_evidence.read_evidence(adir)
                result = {
                    "ok": True,
                    "stage": "done",
                    "evidence": evidence,
                }
    except Exception as exc:
        result = {
            "ok": False,
            "stage": "apply",
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        try:
            recover_guide_state(adir)
        except Exception as exc:
            result.setdefault("warnings", []).append(
                f"recovery failed; marker retained for next command: {exc}"
            )

    return emit(result)


def _handle_sigterm(signum, frame):
    raise SystemExit("SIGTERM received; running guide cleanup")


def main(argv: list[str] | None = None) -> int:
    signal.signal(signal.SIGTERM, _handle_sigterm)

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    for name, handler in (
        ("analyze", cmd_analyze),
        ("rebuild", cmd_rebuild),
        ("guide", cmd_guide),
    ):
        parser_command = sub.add_parser(name)
        parser_command.add_argument("bug_json")
        if name != "rebuild":
            parser_command.add_argument("--minutes", type=int, default=None)
        parser_command.set_defaults(handler=handler)

    parser_recover = sub.add_parser("recover")
    parser_recover.add_argument("bug_json")
    parser_recover.set_defaults(handler=cmd_recover)

    parser_evidence = sub.add_parser("evidence")
    parser_evidence.add_argument("analysis_dir")
    parser_evidence.set_defaults(handler=cmd_evidence)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
