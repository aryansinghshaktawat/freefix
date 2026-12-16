"""Unified diff construction with a secret guard."""
from __future__ import annotations

import difflib
from dataclasses import dataclass, field

from .safety import contains_secret_text, redact_text
from .textfile import TextFile


@dataclass
class Edit:
    start: int
    end: int
    new_lines: list[str]


@dataclass
class DiffResult:
    text: str
    contains_secret: bool
    masked_text: str

    @property
    def applies(self) -> bool:
        return not self.contains_secret


def _apply_edits(lines: list[str], edits: list[Edit]) -> list[str]:
    result = list(lines)
    for edit in sorted(edits, key=lambda e: (e.start, e.end), reverse=True):
        if edit.end == edit.start - 1:
            idx = edit.start - 1
            if idx < 0:
                idx = 0
            if idx > len(result):
                idx = len(result)
            result[idx:idx] = list(edit.new_lines)
        else:
            start_idx = max(edit.start - 1, 0)
            end_idx = min(edit.end, len(result))
            result[start_idx:end_idx] = list(edit.new_lines)
    return result


def _join_text(lines: list[str], newline: str, has_final_newline: bool) -> str:
    if not lines:
        return ""
    body = newline.join(lines)
    if has_final_newline:
        body += newline
    return body


def _format_unified(raw_chunks: list[str]) -> str:
    pieces: list[str] = []
    for chunk in raw_chunks:
        if chunk.endswith("\n"):
            pieces.append(chunk)
        else:
            pieces.append(chunk + "\n\\ No newline at end of file\n")
    return "".join(pieces)


def _build_create_diff(relpath: str, lines: list[str]) -> str:
    p = relpath
    header = (
        f"diff --git a/{p} b/{p}\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        f"+++ b/{p}\n"
    )
    if not lines:
        return header
    hunk = f"@@ -0,0 +1,{len(lines)} @@\n"
    body = ""
    for idx, line in enumerate(lines):
        body += "+" + line + "\n"
    return header + hunk + body


def _diff_text(
    relpath: str,
    old_text: str,
    new_text: str,
    context: int,
) -> str:
    old_raw = old_text.splitlines(keepends=True)
    new_raw = new_text.splitlines(keepends=True)
    chunks = list(
        difflib.unified_diff(
            old_raw,
            new_raw,
            fromfile=f"a/{relpath}",
            tofile=f"b/{relpath}",
            n=context,
            lineterm="\n",
        )
    )
    if not chunks:
        return ""
    return f"diff --git a/{relpath} b/{relpath}\n" + _format_unified(chunks)


def _secret_flags(diff_text: str) -> tuple[bool, bool, bool]:
    removed = False
    context_or_added = False
    for line in diff_text.splitlines():
        if line.startswith(("diff --git ", "--- ", "+++ ", "@@", "new file ", "index ")):
            continue
        if line.startswith("-"):
            if contains_secret_text(line[1:]):
                removed = True
        elif line.startswith(" ") or line.startswith("+"):
            if contains_secret_text(line[1:]):
                context_or_added = True
    return removed, context_or_added, False


def build_diff(
    relpath: str,
    tf: TextFile | None,
    edits: list[Edit],
    create: bool = False,
) -> DiffResult:
    if create or tf is None:
        base_lines = list(tf.lines) if tf is not None else []
        new_lines = _apply_edits(base_lines, edits)
        new_text = _join_text(new_lines, "\n", True)
        text = _build_create_diff(relpath, new_lines)
        if _secret_flags(text)[0] or _secret_flags(text)[1]:
            return DiffResult(
                text=text,
                contains_secret=True,
                masked_text=redact_text(text),
            )
        return DiffResult(text=text, contains_secret=False, masked_text=text)

    old_text = tf.text()
    new_lines = _apply_edits(tf.lines, edits)
    new_text = _join_text(new_lines, tf.newline, tf.has_final_newline)

    text = _diff_text(relpath, old_text, new_text, context=3)
    if not text:
        return DiffResult(text="", contains_secret=False, masked_text="")
    removed, other, _ = _secret_flags(text)
    if not removed and not other:
        return DiffResult(text=text, contains_secret=False, masked_text=text)
    if not removed:
        for ctx in (2, 1):
            candidate = _diff_text(relpath, old_text, new_text, context=ctx)
            r2, o2, _ = _secret_flags(candidate)
            if not r2 and not o2:
                return DiffResult(
                    text=candidate, contains_secret=False, masked_text=candidate
                )
            if not r2:
                text = candidate
        # Re-run final secret check on the tightest candidate.
        r2, o2, _ = _secret_flags(text)
        if not r2 and not o2:
            return DiffResult(text=text, contains_secret=False, masked_text=text)
    masked = redact_text(text)
    return DiffResult(text=text, contains_secret=True, masked_text=masked)
