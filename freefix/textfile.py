"""Safe text-file reading with newline metadata."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class TextFile:
    relpath: str
    lines: list[str] = field(default_factory=list)
    newline: str = "\n"
    has_final_newline: bool = True

    @property
    def line_count(self) -> int:
        return len(self.lines)

    def line(self, number: int) -> str | None:
        """1-based line access."""
        if 1 <= number <= len(self.lines):
            return self.lines[number - 1]
        return None

    def text(self) -> str:
        if not self.lines:
            return ""
        body = self.newline.join(self.lines)
        if self.has_final_newline:
            body += self.newline
        return body


def _strip_line_ending(raw: str) -> str:
    if raw.endswith("\r\n"):
        return raw[:-2]
    if raw.endswith("\n") or raw.endswith("\r"):
        return raw[:-1]
    return raw


def from_text(relpath: str, text: str) -> TextFile:
    raw_lines = text.splitlines(keepends=True)
    crlf = 0
    lf = 0
    for raw in raw_lines:
        if raw.endswith("\r\n"):
            crlf += 1
        elif raw.endswith("\n"):
            lf += 1
    newline = "\r\n" if crlf > lf else "\n"
    has_final = bool(raw_lines) and raw_lines[-1].endswith(("\n", "\r"))
    lines = [_strip_line_ending(raw) for raw in raw_lines]
    return TextFile(
        relpath=relpath,
        lines=lines,
        newline=newline,
        has_final_newline=has_final,
    )


def read_text_file(path: Path, relpath: str) -> TextFile:
    data = path.read_bytes()
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    text = data.decode("utf-8", errors="replace")
    return from_text(relpath, text)
