"""Named lab/repair adapter registry for the CLI.

This PR registers only ``fake``. Additional names (e.g. ``docker``, ``openai``)
are added by registering factories here when those adapters land on master —
the CLI flag surface does not change.
"""

from __future__ import annotations

from collections.abc import Callable

from looprepair.control.errors import ConfigError
from looprepair.control.fakes import FakeLab, FakeRepair
from looprepair.lab.base import LabAdapter
from looprepair.repair.base import RepairAdapter

LabFactory = Callable[[], LabAdapter]
RepairFactory = Callable[[], RepairAdapter]

KNOWN_LABS: dict[str, LabFactory] = {
    "fake": FakeLab,
}
KNOWN_REPAIRS: dict[str, RepairFactory] = {
    "fake": FakeRepair,
}


def resolve_lab(name: str) -> LabAdapter:
    key = name.strip().lower()
    factory = KNOWN_LABS.get(key)
    if factory is None:
        known = ", ".join(sorted(KNOWN_LABS)) or "(none)"
        raise ConfigError(f"unknown lab adapter {name!r}; known: {known}")
    return factory()


def resolve_repair(name: str) -> RepairAdapter:
    key = name.strip().lower()
    factory = KNOWN_REPAIRS.get(key)
    if factory is None:
        known = ", ".join(sorted(KNOWN_REPAIRS)) or "(none)"
        raise ConfigError(f"unknown repair adapter {name!r}; known: {known}")
    return factory()