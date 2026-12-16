"""Stable finding identifiers."""
from __future__ import annotations

import hashlib
import re

PREFIX_BY_RULE = {
    "SEC": "SEC",
    "CRED": "CRED",
    "DEP": "DEP",
    "STO": "STO",
    "ACC": "ACC",
    "DBG": "DBG",
}


def rule_prefix(rule: str) -> str:
    prefix = rule.split("-", 1)[0]
    return PREFIX_BY_RULE.get(prefix, prefix)


def normalize_evidence(evidence: str) -> str:
    return re.sub(r"\s+", " ", evidence).strip()


def make_finding_id(
    rule: str,
    path: str,
    field: str | None,
    masked_evidence: str,
    existing_ids: set[str] | None = None,
) -> str:
    normalized = normalize_evidence(masked_evidence)
    payload = f"{rule}|{path}|{field or ''}|{normalized}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:8]
    base = f"FF-{rule_prefix(rule)}-{digest}"
    if existing_ids is None or base not in existing_ids:
        return base
    n = 2
    while f"{base}-{n}" in existing_ids:
        n += 1
    return f"{base}-{n}"


finding_id = make_finding_id
normalized_masked_evidence = normalize_evidence
