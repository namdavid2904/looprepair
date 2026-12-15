"""ArtifactStore-backed PredictCheckpoint for RepairEngine."""

from __future__ import annotations

from looprepair.contracts.models import Scenario
from looprepair.control.artifacts import ArtifactStore, LocationPredictRecord
from looprepair.control.errors import ArtifactError


class StorePredictCheckpoint:
    """Bind location_predict_attempt_N files to one scenario run."""

    def __init__(self, store: ArtifactStore, scenario: Scenario) -> None:
        self._store = store
        self._scenario = scenario

    def get(self, attempt: int) -> LocationPredictRecord | None:
        if not self._store.has_location_predict(
            self._scenario.project, self._scenario.vul_id, self._scenario.run_id, attempt
        ):
            return None
        try:
            return self._store.load_location_predict(
                self._scenario.project, self._scenario.vul_id, self._scenario.run_id, attempt
            )
        except ArtifactError:
            raise

    def put(self, record: LocationPredictRecord) -> None:
        self._store.save_location_predict(
            self._scenario.project, self._scenario.vul_id, self._scenario.run_id, record
        )
