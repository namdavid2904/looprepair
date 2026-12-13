"""Durable, append-only checkpoints for experiment evidence."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from looprepair.platform.experiments import Mode, Plan, WorkItem
from looprepair.platform.observations import Observation, check_observation


class Campaign:
    def __init__(self, database: Path, plan: Plan, mode: Mode) -> None:
        self.db = sqlite3.connect(database)
        self.plan = plan
        self.mode = mode
        self.items = {item.key: item for item in plan.work}
        try:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS campaign (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    mode TEXT NOT NULL,
                    plan TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    slot TEXT PRIMARY KEY,
                    source_run_id TEXT UNIQUE NOT NULL,
                    observation TEXT NOT NULL
                );
            """)
            payload = self.plan.model_dump_json()
            with self.snapshot():
                self.db.execute("INSERT OR IGNORE INTO campaign VALUES (1, ?, ?)", (mode, payload))
                existing = self.db.execute("SELECT mode, plan FROM campaign").fetchone()
                if existing != (mode, payload):
                    raise ValueError("run ID already belongs to another mode or plan")
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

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
        payload = json.dumps(
            observation.model_dump(mode="json", exclude_unset=True), sort_keys=True
        )
        with self.snapshot():
            existing = self.db.execute(
                "SELECT observation FROM evidence WHERE slot = ?", (item.key,)
            ).fetchone()
            if existing:
                if existing[0] != payload:
                    raise ValueError("conflicting evidence for an existing run slot")
                return False
            try:
                self.db.execute(
                    "INSERT INTO evidence VALUES (?, ?, ?)",
                    (item.key, observation.source_run_id, payload),
                )
            except sqlite3.IntegrityError as error:
                raise ValueError("source run evidence already assigned to another slot") from error
        return True
