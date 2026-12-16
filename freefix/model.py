"""Data model shared across freefix."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Literal

Severity = Literal["critical", "high", "medium", "low"]


@dataclass(frozen=True)
class Location:
    kind: Literal["file", "export"]
    path: str
    line: int | None
    field: str | None = None


@dataclass
class Fix:
    kind: Literal["diff", "diff+commands", "commands"]
    diff: str | None
    applies: bool
    apply_root: Literal["repo", "export_dir"]
    apply_hint: str | None = None
    commands: list[str] = field(default_factory=list)
    note: str | None = None


@dataclass
class Suppression:
    reason: str
    owner: str | None = None
    expires: date | None = None


@dataclass
class Finding:
    id: str
    detector: str
    rule: str
    title: str
    severity: Severity
    exposure: int
    ease: int
    score: int
    rank: int | None
    location: Location
    evidence: str
    why: str
    fix: Fix
    also_matched: list[str] = field(default_factory=list)
    suppression: Suppression | None = None


@dataclass
class ScanStats:
    files_scanned: int = 0
    partially_scanned: list[str] = field(default_factory=list)
    skipped_binary: list[str] = field(default_factory=list)
    skipped_large: list[str] = field(default_factory=list)
    skipped_symlink: list[str] = field(default_factory=list)
    read_errors: list[dict] = field(default_factory=list)
    detector_errors: dict[str, str] = field(default_factory=dict)
    duration_ms: int = 0

    def to_dict(self) -> dict:
        return {
            "files_scanned": self.files_scanned,
            "partially_scanned": list(self.partially_scanned),
            "skipped_binary": list(self.skipped_binary),
            "skipped_large": list(self.skipped_large),
            "skipped_symlink": list(self.skipped_symlink),
            "read_errors": list(self.read_errors),
            "detector_errors": dict(self.detector_errors),
            "duration_ms": self.duration_ms,
        }
