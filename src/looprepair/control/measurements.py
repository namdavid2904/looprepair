"""LLM call accounting: provenance-aware resume reconcile."""

from __future__ import annotations

from looprepair.control.errors import ArtifactError


def reconcile_llm_calls(*, attested: int | None, ledger_count: int) -> int | None:
    """Return the cumulative llm_calls seed for this run_id.

    Ledger is the source of truth when present. An attested report that lags the
    ledger is lifted. An attested report ahead of a non-empty ledger fails loud.
    Empty ledger + attested report is legacy (report-only) and is trusted.
    """
    if ledger_count < 0:
        raise ArtifactError(f"invalid llm ledger count: {ledger_count}")
    if attested is not None and attested < 0:
        raise ArtifactError(f"invalid attested llm_calls: {attested}")

    if ledger_count == 0:
        return attested
    if attested is None:
        return ledger_count
    if attested == ledger_count:
        return attested
    if attested < ledger_count:
        return ledger_count
    raise ArtifactError(
        f"llm_calls mismatch: report={attested} ahead of ledger={ledger_count}"
    )
