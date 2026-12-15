"""Reproducible plans for the five LoopRepair evaluation experiments."""

from __future__ import annotations

import csv
import hashlib
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
CaseKey = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
]
GitSHA = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Image = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9./:@_-]{0,255}$")]
PositiveInt = Annotated[int, Field(strict=True, gt=0)]
Seconds = Annotated[float, Field(ge=0)]
SHA_IMAGE = "@sha256:"


class Experiment(StrEnum):
    SMOKE = "smoke"
    PLAUSIBLE = "plausible"
    CORRECTNESS = "correctness"
    ABLATION = "ablation"
    RUNNERS = "runners"


class Mode(StrEnum):
    DRY_RUN = "dry-run"
    MOCK = "mock"
    IMPORT = "import"


class PaperOutcome(StrEnum):
    NO_PLAUSIBLE_PATCH = "none"
    PLAUSIBLE = "plausible"
    CORRECT = "correct"


PAPER_SYSTEMS = (
    "vrepair",
    "vulrepair",
    "vqm",
    "vulmaster",
    "crashrepair",
    "vulnfix",
    "thinkrepair",
    "chatrepair",
    "iter",
    "looprepair_1",
    "looprepair_2",
    "looprepair_3",
)


class Case(Record):
    project: Identifier
    case_id: Identifier
    reference: dict[str, PaperOutcome | None] = Field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.project}/{self.case_id}"


def load_manifest(path: Path) -> tuple[Case, ...]:
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        columns = reader.fieldnames or []
        required = {"project", "case_id"}
        if len(set(columns)) != len(columns) or not required <= set(columns) <= required.union(
            PAPER_SYSTEMS
        ):
            raise ValueError("invalid benchmark manifest header")
        cases = []
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"invalid manifest record on line {reader.line_num}")
            cases.append(
                Case(
                    project=row["project"],
                    case_id=row["case_id"],
                    reference={name: row[name] or None for name in PAPER_SYSTEMS if name in row},
                )
            )
    if not cases or len({case.case_id.casefold() for case in cases}) != len(cases):
        raise ValueError("manifest must contain unique vulnerability IDs")
    return tuple(sorted(cases, key=lambda case: case.key))


class ModelSettings(Record):
    provider: Identifier
    model: Identifier
    temperature: float = Field(ge=0, le=2)
    top_p: float = Field(gt=0, le=1)
    max_output_tokens: PositiveInt
    request_timeout_seconds: PositiveInt
    max_retries: int = Field(strict=True, ge=0, le=3)


class Conditions(Record):
    upstream_revision: GitSHA
    benchmark_revision: Identifier
    image: Image
    execution_platform: Literal["linux/amd64", "linux/arm64"]
    cpus: PositiveInt
    memory_mib: PositiveInt
    validation_policy: Identifier
    max_iterations: PositiveInt
    candidates_per_iteration: PositiveInt
    case_timeout_seconds: PositiveInt
    model: ModelSettings

    def require_pinned_image(self) -> None:
        prefix, delimiter, digest = self.image.rpartition(SHA_IMAGE)
        if (
            not prefix
            or not delimiter
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise ValueError("evidence import requires a Docker image pinned by SHA-256 digest")


class CohortSettings(Record):
    smoke: tuple[CaseKey, ...] = Field(min_length=3, max_length=5)
    plausible_size: Literal["all"] | Annotated[int, Field(strict=True, ge=15)]
    seed: int = Field(strict=True)

    @model_validator(mode="after")
    def unique_smoke(self) -> CohortSettings:
        if len(set(self.smoke)) != len(self.smoke):
            raise ValueError("duplicate smoke case")
        return self


class Config(Conditions):
    schema_version: Literal[1]
    case_manifest: Path
    cohorts: CohortSettings


class Features(Record):
    location_prediction: bool = Field(strict=True)
    trace_ranking: bool = Field(strict=True)


VARIANTS = {
    "full": Features(location_prediction=True, trace_ranking=True),
    "without-location": Features(location_prediction=False, trace_ranking=True),
    "without-ranking": Features(location_prediction=True, trace_ranking=False),
    "without-both": Features(location_prediction=False, trace_ranking=False),
}


class WorkItem(Record):
    experiment: Experiment
    case: Case
    runner: Literal["team", "upstream"]
    arm: Identifier
    trial: Literal["steady", "recovery"] = "steady"
    features: Features

    @property
    def key(self) -> str:
        return f"{self.experiment}/{self.arm}/{self.trial}/{self.case.key}"


class Plan(Record):
    schema_version: Literal[1] = 1
    run_id: Identifier
    git_commit: GitSHA
    conditions: Conditions
    seed: int
    work: tuple[WorkItem, ...]


def load_plan(config_path: Path, run_id: str, git_commit: str) -> Plan:
    with config_path.open("rb") as stream:
        config = Config.model_validate(tomllib.load(stream))
    cases = load_manifest(config_path.parent / config.case_manifest)
    by_key = {case.key: case for case in cases}
    if set(config.cohorts.smoke).difference(by_key):
        raise ValueError("a smoke case is absent from the benchmark manifest")
    smoke = tuple(by_key[key] for key in config.cohorts.smoke)
    size = config.cohorts.plausible_size
    if size != "all" and size > len(cases):
        raise ValueError("configured plausible cohort exceeds available cases")
    if len(cases) < 15:
        raise ValueError("plausible cohort requires at least 15 cases")
    ranked = sorted(
        cases,
        key=lambda case: (
            hashlib.sha256(f"{config.cohorts.seed}:{case.key}".encode()).hexdigest(),
            case.key,
        ),
    )
    cohort = ranked if size == "all" else ranked[:size]

    work = [
        WorkItem(experiment=experiment, case=case, runner="team", arm=arm, features=VARIANTS[arm])
        for experiment, members, arms in (
            (Experiment.SMOKE, smoke, ("full",)),
            (Experiment.PLAUSIBLE, cohort, ("full",)),
            (Experiment.ABLATION, cohort, tuple(VARIANTS)),
        )
        for arm in arms
        for case in members
    ]
    work.extend(
        WorkItem(
            experiment=Experiment.RUNNERS,
            case=case,
            runner=runner,
            arm=runner,
            trial=trial,
            features=VARIANTS["full"],
        )
        for runner in ("team", "upstream")
        for trial in ("steady", "recovery")
        for case in smoke
    )
    return Plan(
        run_id=run_id,
        git_commit=git_commit,
        seed=config.cohorts.seed,
        conditions=Conditions.model_validate(
            config.model_dump(include=set(Conditions.model_fields))
        ),
        work=tuple(work),
    )
