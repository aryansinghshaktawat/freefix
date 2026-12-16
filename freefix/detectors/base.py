"""Detector base class and shared scan context."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..account import AccountExport
from ..diffs import DiffResult, Edit, build_diff
from ..gitignore import GitignoreMatcher
from ..model import Finding, Fix, Location, ScanStats
from ..textfile import TextFile


@dataclass
class ScanContext:
    root: Path
    files: list[TextFile]
    files_by_path: dict[str, TextFile]
    account: AccountExport | None
    account_tf: TextFile | None
    account_lines: dict[str, int]
    gitignore: GitignoreMatcher
    now: datetime
    stats: ScanStats
    claimed_lines: set[tuple[str, int]] = field(default_factory=set)


class Detector:
    name: str = "detector"

    def run(self, ctx: ScanContext) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError


HISTORY_NOTE = (
    "If this repo was ever pushed or shared, the value is in git history; "
    "rotate first, then optionally rewrite history with git filter-repo."
)


def build_file_fix(
    relpath: str,
    tf: TextFile | None,
    edits: list[Edit],
    *,
    create: bool = False,
    kind: str = "diff",
    apply_root: str = "repo",
    commands: list[str] | None = None,
    note: str | None = None,
) -> Fix:
    result: DiffResult = build_diff(relpath, tf, edits, create=create)
    commands_list = list(commands or [])
    if result.contains_secret or not result.text:
        fix = Fix(
            kind=kind,  # type: ignore[arg-type]
            diff=result.masked_text if result.text else None,
            applies=False,
            apply_root=apply_root,  # type: ignore[arg-type]
            commands=commands_list,
            note=note,
        )
    else:
        fix = Fix(
            kind=kind,  # type: ignore[arg-type]
            diff=result.text,
            applies=True,
            apply_root=apply_root,  # type: ignore[arg-type]
            commands=commands_list,
            note=note,
        )
    fix._raw_diff = result.text  # type: ignore[attr-defined]
    fix._contains_secret = result.contains_secret  # type: ignore[attr-defined]
    fix._edits = list(edits)  # type: ignore[attr-defined]
    fix._edit_relpath = relpath  # type: ignore[attr-defined]
    fix._create = create  # type: ignore[attr-defined]
    return fix


def commands_fix(
    commands: list[str],
    *,
    apply_root: str = "repo",
    note: str | None = None,
) -> Fix:
    return Fix(
        kind="commands",
        diff=None,
        applies=False,
        apply_root=apply_root,  # type: ignore[arg-type]
        apply_hint=None,
        commands=list(commands),
        note=note,
    )


def make_location(
    path: str, line: int | None, *, kind: str = "file", field: str | None = None
) -> Location:
    return Location(
        kind=kind,  # type: ignore[arg-type]
        path=path,
        line=line,
        field=field,
    )


def _scan_json_value_end(line: str, start: int) -> int:
    if start >= len(line):
        return start
    ch = line[start]
    if ch == '"':
        i = start + 1
        while i < len(line):
            if line[i] == "\\":
                i += 2
                continue
            if line[i] == '"':
                return i + 1
            i += 1
        return len(line)
    if ch in "{[":
        open_ch = ch
        close_ch = "}" if ch == "{" else "]"
        depth = 0
        in_str = False
        escaped = False
        i = start
        while i < len(line):
            c = line[i]
            if in_str:
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == open_ch:
                    depth += 1
                elif c == close_ch:
                    depth -= 1
                    if depth == 0:
                        return i + 1
            i += 1
        return len(line)
    i = start
    while i < len(line) and line[i] not in ",]} \t":
        i += 1
    return i


def replace_json_value(line: str, key: str, new_json: str) -> str:
    """Replace the JSON value following "key": on one line, preserving the rest."""
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*', line)
    if not m:
        return line
    vstart = m.end()
    vend = _scan_json_value_end(line, vstart)
    return line[:vstart] + new_json + line[vend:]
