"""Prioritisation: score = exposure x ease, then stable tie-breakers."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .config import DETECTOR_ORDER, SEVERITY_RANK
from .model import Finding, Severity

ORDERING_RULE = (
    "score = exposure (16/8/4/2/1) × ease (3/2/1); "
    "ties: severity, detector, path, line"
)

EXPOSURE = {
    "STO-POLICY-WILDCARD": 16,
    "STO-ACL-PUBLIC": 16,
    "DBG-FLASK-RUN": 16,
    "SEC-AWS-ID": 8,
    "SEC-AWS-SECRET": 8,
    "SEC-PEM": 8,
    "CRED-ENV-COMMITTED": 8,
    "SEC-URL-CRED": 8,
    "SEC-BEARER": 8,
    "SEC-GITHUB": 8,
    "SEC-SLACK": 8,
    "SEC-STRIPE": 8,
    "ACC-ROOT-MFA": 8,
    "DBG-PY-DEBUG": 8,
    "DBG-STACKTRACE": 8,
    "ACC-KEY-OLD": 4,
    "SEC-ENTROPY": 4,
    "DBG-ENV": 4,
    "DEP-PY-UNPINNED": 2,
    "DEP-NPM-UNPINNED": 2,
    "DEP-PY-NOLOCK": 2,
    "DEP-NPM-NOLOCK": 2,
    "DEP-NPM-LOCK-DRIFT": 2,
    "ACC-KEY-STALE": 1,
}

EASE = {
    "STO-POLICY-WILDCARD": 3,
    "STO-ACL-PUBLIC": 3,
    "DBG-FLASK-RUN": 3,
    "DBG-PY-DEBUG": 3,
    "DBG-STACKTRACE": 3,
    "DBG-ENV": 3,
    "SEC-AWS-ID": 2,
    "SEC-AWS-SECRET": 2,
    "SEC-PEM": 2,
    "CRED-ENV-COMMITTED": 2,
    "SEC-URL-CRED": 2,
    "SEC-BEARER": 2,
    "SEC-GITHUB": 2,
    "SEC-SLACK": 2,
    "SEC-STRIPE": 2,
    "SEC-ENTROPY": 2,
    "ACC-ROOT-MFA": 1,
    "ACC-KEY-OLD": 1,
    "ACC-KEY-STALE": 2,
    "DEP-PY-UNPINNED": 3,
    "DEP-NPM-UNPINNED": 3,
    "DEP-PY-NOLOCK": 2,
    "DEP-NPM-NOLOCK": 2,
    "DEP-NPM-LOCK-DRIFT": 2,
}

SEVERITY_BY_EXPOSURE = {
    16: "critical",
    8: "high",
    4: "medium",
    2: "low",
    1: "low",
}


@dataclass(frozen=True)
class Score:
    exposure: int
    ease: int
    score: int
    severity: Severity


def severity_for_exposure(exposure: int) -> Severity:
    if exposure >= 16:
        return "critical"
    if exposure >= 8:
        return "high"
    if exposure >= 4:
        return "medium"
    return "low"


def score_rule(
    rule: str,
    *,
    exposure_override: int | None = None,
    ease_override: int | None = None,
) -> Score:
    exposure = exposure_override if exposure_override is not None else EXPOSURE.get(rule, 1)
    ease = ease_override if ease_override is not None else EASE.get(rule, 3)
    return Score(
        exposure=exposure,
        ease=ease,
        score=exposure * ease,
        severity=severity_for_exposure(exposure),
    )


def finding_sort_key(f: Finding) -> tuple:
    return (
        -f.score,
        SEVERITY_RANK.get(f.severity, 99),
        DETECTOR_ORDER.get(f.detector, 99),
        f.location.path,
        f.location.line if f.location.line is not None else 0,
        f.location.field or "",
        f.rule,
    )


def rank_findings(findings: Iterable[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=finding_sort_key)
    for index, finding in enumerate(ordered, start=1):
        finding.rank = index
    return ordered
