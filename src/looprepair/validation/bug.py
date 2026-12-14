"""Read a VulnLoc+ bug.json into the fields validation needs.

Field names and path rules are copied from upstream scenario.py
(Scenario.for_file and Scenario.build), so our crash test is the same
command the paper's validator runs.
"""

from __future__ import annotations

import json
import posixpath
from dataclasses import dataclass
from typing import Any

# Library paths inside fino2020/looprepair:v1.0 (upstream scenario.py)
CREPAIR_LIB_PATH = "/CrashRepair/lib"
KLEE_LIB_PATH = "/klee/build/lib"


@dataclass
class BugSpec:
    project: str
    vul_id: str
    bug_dir: str  # folder that holds bug.json; the crash test runs here
    binary_path: str
    source_directory: str
    build_directory: str
    build_command: str
    clean_command: str
    prebuild_command: str
    crashing_command: str
    crashing_input: str | None = None
    expected_exit_code: int = 0
    bad_output: str | None = None
    halt_on_error: bool = True
    asan_options: str | None = None
    ubsan_options: str | None = None
    sanitizer_flags: str = ""
    rebuild_for_validation: bool = False
    use_ghost_functions: bool = False

    @classmethod
    def from_dict(cls, bug: dict[str, Any], bug_dir: str) -> BugSpec:
        try:
            build = bug["build"]
            commands = build["commands"]
            crash = bug["crash"]
            return cls(
                project=bug["project"]["name"],
                vul_id=bug["name"],
                bug_dir=bug_dir,
                binary_path=_abs(bug["binary"], bug_dir),
                source_directory=_abs(bug["source-directory"], bug_dir),
                build_directory=_abs(build["directory"], bug_dir),
                build_command=commands["build"],
                clean_command=commands["clean"],
                prebuild_command=commands["prebuild"],
                crashing_command=crash["command"],
                crashing_input=crash.get("input"),
                expected_exit_code=crash.get("expected-exit-code", 0),
                bad_output=crash.get("bad_output"),
                halt_on_error=crash.get("halt-on-error", True),
                asan_options=crash.get("asan-options"),
                ubsan_options=crash.get("ubsan-options"),
                sanitizer_flags=build.get("sanitizerflags", ""),
                rebuild_for_validation=build.get("rebuild-for-validation", False),
                use_ghost_functions=build.get("use-ghost-functions", False),
            )
        except KeyError as exc:
            raise ValueError(f"missing field in bug.json: {exc}") from exc

    @classmethod
    def from_json_text(cls, text: str, bug_json_path: str) -> BugSpec:
        return cls.from_dict(json.loads(text), posixpath.dirname(bug_json_path))

    @property
    def crash_command(self) -> str:
        """Full PoV command, built exactly as upstream builds it."""
        command = f"{self.binary_path} {self.crashing_command}"
        if self.crashing_input:
            command = command.replace("$POC", self.crashing_input)
        return command

    def build_env(self) -> dict[str, str]:
        """INJECT_* flags upstream passes to every (re)build."""
        cflags = "-g -O0 -Wno-error"
        cflags += f" -L{KLEE_LIB_PATH} -lkleeRuntest"
        cflags += f" -I{CREPAIR_LIB_PATH} -L{CREPAIR_LIB_PATH} -lcrepair_runtime -lcrepair_proxy"
        if self.use_ghost_functions:
            cflags += " -lcrepair_ghost"
        if self.sanitizer_flags:
            cflags += f" {self.sanitizer_flags}"
        return {"INJECT_CFLAGS": cflags, "INJECT_CXXFLAGS": cflags, "INJECT_LDFLAGS": cflags}

    def test_env(self) -> dict[str, str]:
        """ASAN/UBSAN options for the crash test (upstream test.py)."""
        halt = "true" if self.halt_on_error else "false"
        env = {
            "ASAN_OPTIONS": self.asan_options
            or f"detect_odr_violation=0:detect_leaks=0:halt_on_error={halt}"
        }
        if self.ubsan_options:
            env["UBSAN_OPTIONS"] = self.ubsan_options
        return env


def _abs(path: str, base: str) -> str:
    return path if posixpath.isabs(path) else posixpath.join(base, path)
