"""Independent correctness review for plausible candidates from experiments 2 and 4."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

from pydantic import Field, HttpUrl, model_validator

from looprepair.platform.experiments import CaseKey, Digest, Experiment, GitSHA, Identifier, Record
from looprepair.platform.observations import ArtifactRef, CandidateEvidence, Observation

VerdictValue = Literal["correct", "incorrect"]


class FixReference(Record):
    repository: HttpUrl
    revision: GitSHA

    @model_validator(mode="after")
    def clean_reference(self) -> FixReference:
        url = self.repository
        if url.scheme != "https" or any((url.username, url.password, url.query, url.fragment)):
            raise ValueError("use an HTTPS repository without credentials, query, or fragment")
        return self


class ReviewPacket(Record):
    review_id: Digest
    slot: ArtifactRef
    case_key: CaseKey
    experiment_id: Identifier
    report_run_id: str
    source_run_id: str
    candidate: CandidateEvidence
    developer_fix: FixReference | None
    origin: Literal["mock", "recorded"]


class Verdict(Record):
    review_id: Digest
    reviewer: Identifier
    role: Literal["independent", "adjudicator"]
    verdict: VerdictValue
    reasoning: str = Field(min_length=1, max_length=8000)
    evidence: str = Field(min_length=1, max_length=4000)

    @model_validator(mode="after")
    def require_explanation(self) -> Verdict:
        if not self.reasoning.strip() or not self.evidence.strip():
            raise ValueError("review requires reasoning and supporting evidence")
        return self


@dataclass(frozen=True)
class Decision:
    status: Literal["pending", "reviewed", "disputed", "adjudicated"]
    verdict: VerdictValue | None = None


def packets(
    experiment_id: str,
    observations: dict[str, Observation],
    fixes: dict[str, FixReference],
) -> dict[str, ReviewPacket]:
    result = {}
    for slot, data in observations.items():
        if slot.split("/", 1)[0] not in {Experiment.PLAUSIBLE, Experiment.ABLATION}:
            continue
        case_key = "/".join(slot.split("/")[-2:])
        fix = fixes.get(case_key)
        if data.report is None:
            continue
        for candidate in data.candidates:
            identity = "|".join(
                (
                    slot,
                    experiment_id,
                    data.git_commit,
                    data.source_run_id,
                    data.origin,
                    candidate.model_dump_json(),
                    fix.model_dump_json() if fix else "",
                )
            )
            review_id = sha256(identity.encode()).hexdigest()
            result[review_id] = ReviewPacket(
                review_id=review_id,
                slot=slot,
                case_key=case_key,
                experiment_id=experiment_id,
                report_run_id=data.report.run_id,
                source_run_id=data.source_run_id,
                candidate=candidate,
                developer_fix=fix,
                origin=data.origin,
            )
    return result


def decisions(
    packets_by_id: dict[str, ReviewPacket], submissions: list[Verdict]
) -> dict[str, Decision]:
    submissions_by_id: dict[str, list[Verdict]] = {}
    for review in submissions:
        packet = packets_by_id.get(review.review_id)
        if packet is None or packet.developer_fix is None:
            raise ValueError("review refers to an unavailable packet or developer fix")
        submissions_by_id.setdefault(review.review_id, []).append(review)
    result = {}
    for review_id in packets_by_id:
        reviews = submissions_by_id.get(review_id, [])
        if len({review.reviewer.casefold() for review in reviews}) != len(reviews):
            raise ValueError("reviewers must be distinct for each candidate")
        independent = [review.verdict for review in reviews if review.role == "independent"]
        adjudicators = [review.verdict for review in reviews if review.role == "adjudicator"]
        if len(independent) > 2 or len(adjudicators) > 1:
            raise ValueError("expected two independent reviewers and at most one adjudicator")
        if adjudicators and (len(independent) != 2 or len(set(independent)) != 2):
            raise ValueError("adjudication requires two conflicting independent verdicts")
        if len(independent) < 2:
            result[review_id] = Decision("pending")
        elif independent[0] == independent[1]:
            result[review_id] = Decision("reviewed", independent[0])
        elif adjudicators:
            result[review_id] = Decision("adjudicated", adjudicators[0])
        else:
            result[review_id] = Decision("disputed")
    return result


def review_summary(records: list[Decision]) -> dict:
    counts = Counter(record.status for record in records)
    agreements = counts["reviewed"]
    disagreements = counts["disputed"] + counts["adjudicated"]
    paired = agreements + disagreements
    return {
        **{status: counts[status] for status in ("pending", "reviewed", "disputed", "adjudicated")},
        "correct_candidates": sum(record.verdict == "correct" for record in records),
        "incorrect_candidates": sum(record.verdict == "incorrect" for record in records),
        "paired_reviews": paired,
        "agreements": agreements,
        "disagreements": disagreements,
        "agreement_fraction": agreements / paired if paired else None,
    }
