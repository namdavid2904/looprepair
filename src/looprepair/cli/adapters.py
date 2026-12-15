"""Named lab/repair adapter registry for the CLI.

Registers only ``fake`` for CI-safe smoke. Production names (``docker``,
``openai`` / ``RepairEngine``) stay unregistered until their factories can be
built without silent fallback: lab image + approved-input map + budget ledger
for repair. Unknown names raise ``ConfigError``; the flag surface stays stable.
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