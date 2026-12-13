"""Offline cost estimates and a durable reservation ledger for model clients."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import date
from decimal import ROUND_CEILING, Decimal
from pathlib import Path

from pydantic import Field, HttpUrl, model_validator

from looprepair.platform.experiments import Identifier, ModelSettings, Record
from looprepair.platform.observations import Count

PHASE1_LIMIT_MICRODOLLARS = 2_000_000


class Rates(Record):
    provider: Identifier
    model: Identifier
    input_per_million: Decimal = Field(gt=0)
    output_per_million: Decimal = Field(gt=0)
    verified_on: date
    valid_through: date
    source: HttpUrl

    @model_validator(mode="after")
    def validate_dates(self) -> Rates:
        if self.valid_through < self.verified_on:
            raise ValueError("pricing validity ends before verification")
        return self

    def estimate(self, input_tokens: int, output_tokens: int) -> int:
        if min(input_tokens, output_tokens) < 0:
            raise ValueError("token counts cannot be negative")
        microdollars = (
            input_tokens * self.input_per_million + output_tokens * self.output_per_million
        )
        return int(microdollars.to_integral_value(rounding=ROUND_CEILING))


class RequestCaps(Record):
    operation: Identifier
    attempt: int
    max_input_tokens: Count
    max_output_tokens: Count
    timeout_seconds: int
    reserved_microdollars: Count


class Budget:
    """One ledger per funded campaign. A crash leaves the active reservation pending."""

    def __init__(
        self,
        path: Path,
        settings: ModelSettings,
        rates: Rates,
        limit_microdollars: int = PHASE1_LIMIT_MICRODOLLARS,
    ) -> None:
        if not 0 < limit_microdollars <= PHASE1_LIMIT_MICRODOLLARS:
            raise ValueError("invalid Phase 1 budget")
        if (settings.provider, settings.model) != (rates.provider, rates.model):
            raise ValueError("pricing must identify the configured provider and model")
        self.path, self.settings, self.rates, self.limit = path, settings, rates, limit_microdollars
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS budget (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    settings TEXT NOT NULL, rates TEXT NOT NULL, cap INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS requests (
                    operation TEXT NOT NULL, attempt INTEGER NOT NULL,
                    max_input INTEGER NOT NULL, max_output INTEGER NOT NULL,
                    charge INTEGER NOT NULL, state TEXT NOT NULL,
                    input_tokens INTEGER, output_tokens INTEGER,
                    PRIMARY KEY (operation, attempt)
                );
            """)
            config = (settings.model_dump_json(), rates.model_dump_json(), limit_microdollars)
            db.execute("INSERT OR IGNORE INTO budget VALUES (1, ?, ?, ?)", config)
            if db.execute("SELECT settings, rates, cap FROM budget").fetchone() != config:
                raise ValueError("budget ledger belongs to different campaign terms")

    def reserve(self, operation: str, max_input_tokens: int, *, today: date) -> RequestCaps:
        if not self.rates.verified_on <= today <= self.rates.valid_through:
            raise ValueError("pricing verification expired or unavailable for request date")
        max_output = self.settings.max_output_tokens
        charge = self.rates.estimate(max_input_tokens, max_output)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM requests WHERE state = 'pending'").fetchone():
                raise ValueError("an unresolved request is already reserved")
            attempt, complete = db.execute(
                """SELECT COUNT(*), COUNT(CASE WHEN state = 'complete' THEN 1 END)
                   FROM requests WHERE operation = ?""",
                (operation,),
            ).fetchone()
            if complete or attempt > self.settings.max_retries:
                raise ValueError("request already completed or retry limit reached")
            caps = RequestCaps(
                operation=operation,
                attempt=attempt + 1,
                max_input_tokens=max_input_tokens,
                max_output_tokens=max_output,
                timeout_seconds=self.settings.request_timeout_seconds,
                reserved_microdollars=charge,
            )
            (used,) = db.execute("SELECT COALESCE(SUM(charge), 0) FROM requests").fetchone()
            if used + charge > self.limit:
                raise ValueError("campaign budget exhausted")
            db.execute(
                "INSERT INTO requests VALUES (?, ?, ?, ?, ?, 'pending', NULL, NULL)",
                (caps.operation, caps.attempt, max_input_tokens, max_output, charge),
            )
        return caps

    def settle(
        self,
        caps: RequestCaps,
        *,
        success: bool,
        actual_model: str,
        tokens: tuple[int, int] | None = None,
    ) -> None:
        """Settle a confirmed terminal request. Pending or ambiguous requests stay reserved."""
        if actual_model != self.settings.model:
            raise ValueError("model mismatch keeps reservation unresolved")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT max_input, max_output, charge FROM requests
                   WHERE operation = ? AND attempt = ? AND state = 'pending'""",
                (caps.operation, caps.attempt),
            ).fetchone()
            if row != (caps.max_input_tokens, caps.max_output_tokens, caps.reserved_microdollars):
                raise ValueError("request caps do not match an active reservation")
            charge = caps.reserved_microdollars
            if tokens is not None:
                input_tokens, output_tokens = tokens
                if not 0 <= input_tokens <= caps.max_input_tokens or not (
                    0 <= output_tokens <= caps.max_output_tokens
                ):
                    raise ValueError("usage exceeded reserved limits")
                charge = self.rates.estimate(*tokens)
            db.execute(
                """UPDATE requests SET charge = ?, state = ?, input_tokens = ?, output_tokens = ?
                   WHERE operation = ? AND attempt = ?""",
                (
                    charge,
                    "complete" if success else "failed",
                    *(tokens if tokens is not None else (None, None)),
                    caps.operation,
                    caps.attempt,
                ),
            )

    def totals(self) -> dict[str, int | None]:
        with closing(sqlite3.connect(self.path)) as db:
            calls, retries, held, charged, input_tokens, output_tokens = db.execute("""
                SELECT COUNT(*), COUNT(CASE WHEN attempt > 1 THEN 1 END),
                       COALESCE(SUM(CASE WHEN state = 'pending' THEN charge END), 0),
                       COALESCE(SUM(CASE WHEN state != 'pending' THEN charge END), 0),
                       SUM(input_tokens), SUM(output_tokens)
                FROM requests
            """).fetchone()
        return {
            "reserved_requests": calls,
            "reserved_retries": retries,
            "held_microdollars": held,
            "accounted_microdollars": charged,
            "known_input_tokens": input_tokens,
            "known_output_tokens": output_tokens,
        }
