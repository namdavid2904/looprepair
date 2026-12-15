"""Durable, append-only checkpoints for experiment evidence."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pydantic import ValidationError

from looprepair.platform.experiments import Mode, Plan, WorkItem
from looprepair.platform.observations import Observation, check_observation

_EVIDENCE_SCHEMA = """
    CREATE TABLE evidence (
        slot TEXT PRIMARY KEY,
        project TEXT NOT NULL,
        vul_id TEXT NOT NULL,
        source_run_id TEXT NOT NULL,
        observation TEXT NOT NULL,
        UNIQUE (project, vul_id, source_run_id)
    )
"""


def _observation_payload(observation: Observation) -> str:
    return json.dumps(observation.model_dump(mode="json", exclude_unset=True), sort_keys=True)


class Campaign:
    def __init__(self, database: Path, plan: Plan, mode: Mode) -> None:
        self.db = sqlite3.connect(database)
        self.plan = plan
        self.mode = mode
        self.items = {item.key: item for item in plan.work}
        try:
            payload = self.plan.model_dump_json()
            with self.snapshot():
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS campaign (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        mode TEXT NOT NULL,
                        plan TEXT NOT NULL
                    )
                """)
                self.db.execute("INSERT OR IGNORE INTO campaign VALUES (1, ?, ?)", (mode, payload))
                existing = self.db.execute("SELECT mode, plan FROM campaign").fetchone()
                if existing != (mode, payload):
                    raise ValueError("run ID already belongs to another mode or plan")
                self._init_evidence()
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def _init_evidence(self) -> None:
        columns = tuple(row[1] for row in self.db.execute("PRAGMA table_info(evidence)"))
        if not columns:
            self.db.execute(_EVIDENCE_SCHEMA)
        elif columns == ("slot", "source_run_id", "observation"):
            self.db.execute("ALTER TABLE evidence RENAME TO legacy_evidence")
            self.db.execute(_EVIDENCE_SCHEMA)
            for slot, run_id, payload in self.db.execute("SELECT * FROM legacy_evidence"):
                item = self.items.get(slot)
                try:
                    evidence = Observation.model_validate_json(payload)
                except ValidationError:
                    raise ValueError(
                        "legacy campaign contains incompatible evidence; database left unchanged. "
                        "Keep its original output and import v2 reports in a new campaign."
                    ) from None
                if item is None or run_id != evidence.source_run_id:
                    raise ValueError("legacy campaign identity mismatch; database left unchanged")
                check_observation(
                    self.plan, item, evidence, "mock" if self.mode == Mode.MOCK else "recorded"
                )
                self._insert(item, run_id, payload)
            self.db.execute("DROP TABLE legacy_evidence")
        elif columns != ("slot", "project", "vul_id", "source_run_id", "observation"):
            raise ValueError("unrecognized campaign evidence schema")

    def _insert(self, item: WorkItem, run_id: str, payload: str) -> None:
        self.db.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?)",
            (item.key, item.case.project, item.case.case_id, run_id, payload),
        )

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            yield

    def observations(self) -> dict[str, Observation]:
        return {
            slot: Observation.model_validate_json(payload)
            for slot, payload in self.db.execute("SELECT slot, observation FROM evidence")
        }

    def record(self, item: WorkItem, observation: Observation) -> bool:
        if self.mode == Mode.DRY_RUN:
            raise ValueError("dry runs cannot store evidence")
        if self.items.get(item.key) != item:
            raise ValueError("evidence requires a planned work item")
        if self.mode == Mode.IMPORT:
            self.plan.conditions.require_pinned_image()
        check_observation(
            self.plan, item, observation, "mock" if self.mode == Mode.MOCK else "recorded"
        )
        payload = _observation_payload(observation)
        with self.snapshot():
            existing = self.db.execute(
                "SELECT observation FROM evidence WHERE slot = ?", (item.key,)
            ).fetchone()
            if existing:
                if existing[0] != payload and (
                    _observation_payload(Observation.model_validate_json(existing[0])) != payload
                ):
                    raise ValueError("conflicting evidence for an existing run slot")
                return False
            try:
                self._insert(item, observation.source_run_id, payload)
            except sqlite3.IntegrityError as error:
                raise ValueError("source run evidence already assigned to another slot") from error
        return True
