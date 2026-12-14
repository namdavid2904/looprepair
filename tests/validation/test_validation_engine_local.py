"""Real apply -> gcc build -> PoV -> restore on a tiny C program (no Docker).

Shows the shell commands work for real, not only against the fake lab.
"""

import json
import shutil
from pathlib import Path

import pytest

from looprepair.contracts.models import Candidate, Scenario, ValidateOutcome
from looprepair.validation.engine import ValidationEngine
from looprepair.validation.runner import LocalRunner

pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("gcc", "patch", "timeout")),
    reason="needs gcc, patch and GNU timeout",
)

BUGGY = """#include <stdio.h>
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "r");
    int n = fgetc(f);
    if (n > 3) {
        return 1;
    }
    return 0;
}
"""
# lines 2-9 are the function; the fix adds a NULL check
FIXED_FUNCTION = """int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "r");
    if (!f) return 0;
    int n = fgetc(f);
    if (n > 3) {
        return 1;
    }
    return 0;
}
"""
FIX_DIFF = """@@ -1,6 +1,7 @@
 #include <stdio.h>
 int main(int argc, char **argv) {
     FILE *f = fopen(argv[1], "r");
+    if (!f) return 0;
     int n = fgetc(f);
     if (n > 3) {
         return 1;
"""


@pytest.fixture
def toy(tmp_path):
    bug_dir = tmp_path / "toy" / "BUG-1"
    (bug_dir / "src").mkdir(parents=True)
    (bug_dir / "src" / "prog.c").write_text(BUGGY)
    bug = {
        "project": {"name": "toy"},
        "name": "BUG-1",
        "binary": "src/prog",
        "source-directory": "src",
        "build": {
            "directory": "src",
            "commands": {"clean": "rm -f prog", "prebuild": "true", "build": "gcc -o prog prog.c"},
        },
        # missing input file -> fopen returns NULL -> unpatched program segfaults
        "crash": {"command": "$POC", "input": "/no/such/poc", "expected-exit-code": 0},
    }
    (bug_dir / "bug.json").write_text(json.dumps(bug))
    scenario = Scenario(
        project="toy",
        vul_id="BUG-1",
        run_id="run-1",
        bug_json=bug_dir / "bug.json",
        work_dir=bug_dir,
    )
    eng = ValidationEngine(LocalRunner(), runs_root=str(tmp_path / "runs"))
    assert eng.prepare(scenario).returncode == 0
    return eng, scenario, bug_dir / "src" / "prog.c"


def test_function_mode_accept(toy):
    eng, scenario, src = toy
    c = Candidate(
        patched_function=FIXED_FUNCTION,
        start_line=2,
        end_line=9,
        attempt=1,
        metadata={"file": "prog.c"},
    )
    result = eng.validate(scenario, c)
    assert result.outcome == ValidateOutcome.ACCEPT, result.message
    assert result.metadata["baseline_crash_confirmed"] is True
    assert src.read_text() == BUGGY


def test_diff_mode_accept(toy):
    eng, scenario, src = toy
    c = Candidate(patched_function="", attempt=1, metadata={"file": "prog.c", "diff": FIX_DIFF})
    result = eng.validate(scenario, c)
    assert result.outcome == ValidateOutcome.ACCEPT, result.message
    assert src.read_text() == BUGGY


def test_compile_fail_and_still_crashes(toy):
    eng, scenario, src = toy
    broken = Candidate(
        patched_function="int main( {\n",
        start_line=2,
        end_line=9,
        attempt=1,
        metadata={"file": "prog.c"},
    )
    assert eng.validate(scenario, broken).outcome == ValidateOutcome.COMPILE_FAIL
    no_fix = Candidate(
        patched_function=FIXED_FUNCTION.replace("    if (!f) return 0;\n", "    (void)argc;\n"),
        start_line=2,
        end_line=9,
        attempt=2,
        metadata={"file": "prog.c"},
    )
    assert eng.validate(scenario, no_fix).outcome == ValidateOutcome.STILL_CRASHES
    assert src.read_text() == BUGGY


def test_diff_that_does_not_apply(toy):
    eng, scenario, src = toy
    c = Candidate(
        patched_function="",
        attempt=1,
        metadata={"file": "prog.c", "diff": "@@ -1,1 +1,1 @@\n-nothing like this\n+x\n"},
    )
    result = eng.validate(scenario, c)
    assert result.outcome == ValidateOutcome.COMPILE_FAIL and "does not apply" in result.message
    assert src.read_text() == BUGGY
    assert not Path(str(src) + ".looprepair.bak").exists()
