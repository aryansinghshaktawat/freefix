"""Suppression file parser and application (strict YAML subset or JSON)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Iterable

from .config import SUPPRESSION_ID_RE
from .model import Finding, Suppression
from .priority import finding_sort_key

ID_RE = SUPPRESSION_ID_RE
_ALLOWED_KEYS = {"id", "reason", "owner", "expires"}


class SuppressError(ValueError):
    pass


@dataclass
class SuppressionRule:
    id: str
    reason: str
    owner: str | None
    expires: date | None
    line: int


@dataclass
class SuppressionOutcome:
    active: list[Finding]
    suppressed: list[Finding]
    stale: list[SuppressionRule]
    expired: list[SuppressionRule]


def _strip_comment(raw: str) -> str:
    out: list[str] = []
    quote: str | None = None
    escaped = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if quote:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or raw[i - 1].isspace()):
            break
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def _unquote(raw: str, line_no: int) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        quote = value[0]
        inner = value[1:-1]
        if quote == '"':
            try:
                return json.loads(value)
            except Exception:
                return inner
        return inner
    return value


def _parse_expires(raw: str) -> date:
    value = raw.strip()
    try:
        return date.fromisoformat(value)
    except ValueError:
        pass
    try:
        text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
        dt = datetime.fromisoformat(text)
        return dt.date()
    except ValueError:
        raise ValueError("not ISO") from None


def _validate_items(raw_items: list[dict], source: str = "ignore.yml") -> list[SuppressionRule]:
    rules: list[SuppressionRule] = []
    for item in raw_items:
        line = item.get("__line__", 1)
        keys: dict[str, tuple[object, int]] = {}
        for k, val in item.items():
            if k == "__line__":
                continue
            v, ln = val
            keys[k] = (v, ln)
        for key in keys:
            if key not in _ALLOWED_KEYS:
                raise SuppressError(
                    f"{source}:{keys[key][1]}: unknown key (allowed: id, reason, owner, expires)"
                )
        if "id" not in keys:
            raise SuppressError(f"{source} line {line}: id is required")
        id_val, id_line = keys["id"]
        id_str = str(id_val).strip()
        if not ID_RE.match(id_str):
            raise SuppressError(f"{source} line {id_line}: invalid id format")
        if "reason" not in keys:
            raise SuppressError(f"{source} line {line}: reason is required")
        reason_val, reason_line = keys["reason"]
        reason_str = str(reason_val).strip()
        if not reason_str:
            raise SuppressError(f"{source} line {reason_line}: reason must not be empty")
        if len(reason_str) < 10:
            raise SuppressError(
                f"{source} line {reason_line}: reason must be at least 10 characters"
            )
        owner: str | None = None
        if "owner" in keys:
            owner_val, _ = keys["owner"]
            owner = str(owner_val).strip() or None
        expires: date | None = None
        if "expires" in keys:
            exp_val, exp_line = keys["expires"]
            if exp_val is None:
                raise SuppressError(
                    f"{source} line {exp_line}: expires must be an ISO date (YYYY-MM-DD)"
                )
            try:
                expires = _parse_expires(str(exp_val))
            except ValueError:
                raise SuppressError(
                    f"{source} line {exp_line}: expires must be an ISO date (YYYY-MM-DD)"
                ) from None
        rules.append(
            SuppressionRule(
                id=id_str,
                reason=reason_str,
                owner=owner,
                expires=expires,
                line=line,
            )
        )
    return rules


def _parse_json_suppressions(text: str, source: str) -> list[SuppressionRule]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SuppressError(f"{source}:{exc.lineno}: invalid JSON") from None
    if isinstance(data, dict):
        if "ignore" not in data:
            raise SuppressError(f"{source} line 1: missing top-level 'ignore'")
        items = data["ignore"]
    elif isinstance(data, list):
        items = data
    else:
        raise SuppressError(f"{source} line 1: expected an object with 'ignore' or a list")
    if items is None:
        return []
    if not isinstance(items, list):
        raise SuppressError(f"{source} line 1: 'ignore' must be a list")
    raw_items: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise SuppressError(f"{source} line 1: each ignore entry must be an object")
        converted: dict = {"__line__": 1}
        for key, value in item.items():
            if key == "expires" and value is not None:
                value = str(value)
            converted[str(key)] = (value, 1)
        raw_items.append(converted)
    return _validate_items(raw_items, source)


def _parse_yaml_suppressions(text: str, source: str) -> list[SuppressionRule]:
    items: list[dict] = []
    current: dict | None = None
    seen_ignore = False
    saw_content = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw_line)
        if not line.strip():
            continue
        stripped = line.strip()
        leading_ws = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        if "\t" in leading_ws:
            raise SuppressError(
                f"{source} line {line_no}: tabs are not allowed in indentation"
            )
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if stripped.startswith("ignore:"):
                if seen_ignore:
                    raise SuppressError(f"{source} line {line_no}: duplicate top-level 'ignore'")
                seen_ignore = True
                rest = stripped[len("ignore:"):].strip()
                if rest == "[]":
                    return []
                if rest:
                    raise SuppressError(
                        f"{source} line {line_no}: inline value for 'ignore' is not supported"
                    )
                continue
            if stripped.startswith(("---", "...")):
                continue
            raise SuppressError(
                f"{source} line {line_no}: unknown top-level key (expected 'ignore:')"
            )
        if not seen_ignore:
            raise SuppressError(
                f"{source} line {line_no}: entry appears before top-level 'ignore:'"
            )
        if stripped.startswith("-"):
            saw_content = True
            current = {"__line__": line_no}
            items.append(current)
            rest = stripped[1:].strip()
            if rest:
                if ":" not in rest:
                    raise SuppressError(
                        f"{source} line {line_no}: expected key: value after '-'"
                    )
                key, _, value = rest.partition(":")
                key = key.strip()
                if key in current:
                    raise SuppressError(f"{source} line {line_no}: duplicate key")
                current[key] = (_unquote(value, line_no), line_no)
            continue
        if current is None:
            raise SuppressError(
                f"{source} line {line_no}: expected an item starting with '-'"
            )
        if ":" not in stripped:
            raise SuppressError(f"{source} line {line_no}: expected key: value")
        key, _, value = stripped.partition(":")
        key = key.strip()
        if not key:
            raise SuppressError(f"{source} line {line_no}: empty key")
        if key in current:
            raise SuppressError(f"{source} line {line_no}: duplicate key")
        current[key] = (_unquote(value, line_no), line_no)
    if not seen_ignore:
        raise SuppressError(f"{source} line 1: missing top-level 'ignore:'")
    return _validate_items(items, source)


def parse_suppressions_text(text: str, source: str = "ignore.yml") -> list[SuppressionRule]:
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith(("{", "[")):
        return _parse_json_suppressions(text.lstrip("\ufeff"), source)
    return _parse_yaml_suppressions(text.lstrip("\ufeff"), source)


def load_suppressions(path: Path | None) -> list[SuppressionRule]:
    if path is None:
        return []
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SuppressError(
            f"cannot read ignore file ({type(exc).__name__})"
        ) from None
    text = raw.decode("utf-8", errors="replace")
    return parse_suppressions_text(text, source=Path(path).name)


def apply_suppressions(
    findings: Iterable[Finding],
    rules: list[SuppressionRule],
    now_date: date,
) -> SuppressionOutcome:
    by_id: dict[str, SuppressionRule] = {}
    for rule in rules:
        by_id.setdefault(rule.id, rule)
    active: list[Finding] = []
    suppressed: list[Finding] = []
    matched_ids: set[str] = set()
    expired_ids: set[str] = set()

    for finding in findings:
        rule = by_id.get(finding.id)
        if rule is None:
            active.append(finding)
            continue
        matched_ids.add(finding.id)
        if rule.expires is None or rule.expires >= now_date:
            finding.suppression = Suppression(
                reason=rule.reason, owner=rule.owner, expires=rule.expires
            )
            finding.rank = None
            suppressed.append(finding)
        else:
            expired_ids.add(finding.id)
            note = f"suppression expired {rule.expires.isoformat()}"
            if finding.fix.note:
                finding.fix.note = f"{finding.fix.note}; {note}"
            else:
                finding.fix.note = note
            active.append(finding)

    stale = [r for r in rules if r.id not in matched_ids]
    expired = [r for r in rules if r.id in expired_ids]
    active.sort(key=finding_sort_key)
    suppressed.sort(key=finding_sort_key)
    return SuppressionOutcome(
        active=active, suppressed=suppressed, stale=stale, expired=expired
    )
