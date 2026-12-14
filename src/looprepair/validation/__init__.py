"""Validation engine and artifacts.

Apply a candidate patch in the Docker lab, rebuild, run the PoV, restore the
source, and save every outcome under runs/<project>/<vul_id>/<run_id>/validation/.
"""

from looprepair.validation.artifacts import ValidationArtifacts
from looprepair.validation.bug import BugSpec
from looprepair.validation.engine import ValidationEngine
from looprepair.validation.runner import DockerRunner, LocalRunner

__all__ = ["BugSpec", "DockerRunner", "LocalRunner", "ValidationArtifacts", "ValidationEngine"]
