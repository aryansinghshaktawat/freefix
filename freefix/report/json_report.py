"""JSON report writer."""
from __future__ import annotations

import json
from pathlib import Path

from .. import __version__
from ..engine import ScanResult
from ..model import Finding
from ..safety import redact_text


def _safe(value: object) -> object:
    if isinstance(value, str):
        return redact_text(value)
    return value


def _fix_to_dict(fix) -> dict:
    return {
        "kind": fix.kind,
        "diff": _safe(fix.diff) if fix.diff is not None else None,
        "applies": bool(fix.applies),
        "apply_root": fix.apply_root,
        "apply_hint": fix.apply_hint,
        "commands": [_safe(c) for c in fix.commands],
        "note": _safe(fix.note) if fix.note is not None else None,
    }


def finding_to_dict(finding: Finding) -> dict:
    loc = finding.location
    sup = finding.suppression
    return {
        "id": finding.id,
        "detector": finding.detector,
        "rule": finding.rule,
        "title": _safe(finding.title),
        "severity": finding.severity,
        "exposure": finding.exposure,
        "ease": finding.ease,
        "score": finding.score,
        "rank": finding.rank,
        "location": {
            "kind": loc.kind,
            "path": loc.path,
            "line": loc.line,
            "field": loc.field,
        },
        "evidence": _safe(finding.evidence),
        "why": _safe(finding.why),
        "fix": _fix_to_dict(finding.fix),
        "also_matched": list(finding.also_matched),
        "suppression": (
            {
                "reason": _safe(sup.reason),
                "owner": sup.owner,
                "expires": sup.expires.isoformat() if sup.expires else None,
            }
            if sup is not None
            else None
        ),
    }


def build_report_dict(result: ScanResult) -> dict:
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in result.active:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
    return {
        "tool": {"name": "freefix", "version": __version__},
        "scanned_at": result.scanned_at,
        "inputs": {
            "repo": result.repo_name,
            "account_export": result.account_export,
            "ignore_file": result.ignore_file,
        },
        "ordering_rule": result.ordering_rule,
        "summary": {
            "active": len(result.active),
            "suppressed": len(result.suppressed),
            "by_severity": by_severity,
        },
        "stats": result.stats.to_dict(),
        "findings": [finding_to_dict(f) for f in result.active],
        "suppressed": [finding_to_dict(f) for f in result.suppressed],
        "stale_suppressions": [rule.id for rule in result.stale],
        "expired_suppressions": [
            {
                "id": rule.id,
                "reason": _safe(rule.reason),
                "owner": rule.owner,
                "expires": rule.expires.isoformat() if rule.expires else None,
            }
            for rule in result.expired
        ],
    }


def _reject(obj: object) -> object:
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def render_json(result: ScanResult) -> str:
    data = build_report_dict(result)
    return json.dumps(data, indent=2, ensure_ascii=False, default=_reject) + "\n"


def write_json(result: ScanResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_json(result))
    return path
