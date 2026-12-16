"""CSV report writer with formula-injection guard."""
from __future__ import annotations

import csv
from pathlib import Path

from ..engine import ScanResult
from ..model import Finding
from ..safety import redact_text

COLUMNS = [
    "rank",
    "id",
    "severity",
    "score",
    "exposure",
    "ease",
    "detector",
    "rule",
    "title",
    "path",
    "line",
    "field",
    "evidence",
    "why",
    "fix_kind",
    "fix_applies",
    "apply_hint",
    "diff",
    "commands",
    "suppressed",
    "suppression_reason",
    "suppression_owner",
]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def guard_cell(value: object) -> str:
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def _finding_row(finding: Finding, suppressed: bool) -> list[str]:
    fix = finding.fix
    loc = finding.location
    sup = finding.suppression
    row = [
        finding.rank if finding.rank is not None else "",
        finding.id,
        finding.severity,
        finding.score,
        finding.exposure,
        finding.ease,
        finding.detector,
        finding.rule,
        redact_text(finding.title),
        loc.path,
        loc.line if loc.line is not None else "",
        loc.field or "",
        redact_text(finding.evidence),
        redact_text(finding.why),
        fix.kind,
        "true" if fix.applies else "false",
        fix.apply_hint or "",
        redact_text(fix.diff) if fix.diff is not None else "",
        " && ".join(redact_text(c) for c in fix.commands),
        "true" if suppressed else "false",
        redact_text(sup.reason) if sup is not None else "",
        (sup.owner or "") if sup is not None else "",
    ]
    return [guard_cell(v) for v in row]


def render_csv(result: ScanResult) -> str:
    import io

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
    writer.writerow(COLUMNS)
    for finding in result.active:
        writer.writerow(_finding_row(finding, False))
    for finding in result.suppressed:
        writer.writerow(_finding_row(finding, True))
    for rule in result.stale:
        row = {
            "id": rule.id,
            "title": "Stale suppression (no matching finding)",
            "suppressed": "stale",
            "suppression_reason": redact_text(rule.reason),
            "suppression_owner": rule.owner or "",
        }
        writer.writerow(
            [
                guard_cell(row.get(col, ""))
                for col in COLUMNS
            ]
        )
    for rule in result.expired:
        title = "Expired suppression"
        if rule.expires is not None:
            title += f" (expired {rule.expires.isoformat()})"
        row = {
            "id": rule.id,
            "title": title,
            "suppressed": "expired",
            "suppression_reason": redact_text(rule.reason),
            "suppression_owner": rule.owner or "",
        }
        writer.writerow([guard_cell(row.get(col, "")) for col in COLUMNS])
    return buffer.getvalue()


def write_csv(result: ScanResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(render_csv(result))
    return path
