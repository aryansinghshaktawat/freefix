"""A small gitignore matcher covering the subset freefix needs."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Pattern:
    raw: str
    base: str
    negated: bool
    dir_only: bool
    anchored: bool
    regex: re.Pattern[str]


def _translate(glob: str) -> str:
    out: list[str] = []
    i = 0
    n = len(glob)
    while i < n:
        ch = glob[i]
        if ch == "*":
            if i + 1 < n and glob[i + 1] == "*":
                # **/
                if i + 2 < n and glob[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                # /** at end or general **
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and glob[j] in "!^":
                j += 1
            if j < n and glob[j] == "]":
                j += 1
            while j < n and glob[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                stuff = glob[i + 1:j]
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                elif stuff.startswith("^"):
                    stuff = "\\" + stuff
                out.append("[" + stuff + "]")
                i = j + 1
        elif ch == "\\" and i + 1 < n:
            out.append(re.escape(glob[i + 1]))
            i += 2
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def translate_pattern(
    line: str, base: str = "", line_number: int = 0
) -> Pattern | None:
    raw = line.rstrip("\r\n")
    # Unescaped trailing spaces are ignored by git.
    raw = raw.rstrip()
    if not raw:
        return None
    if raw.startswith("#"):
        return None
    if raw.startswith(r"\#"):
        raw = raw[1:]
    negated = False
    if raw.startswith("!"):
        negated = True
        raw = raw[1:]
    elif raw.startswith(r"\!"):
        raw = raw[1:]
    if not raw:
        return None

    dir_only = False
    if raw.endswith("/") and not raw.endswith(r"\/"):
        dir_only = True
        raw = raw[:-1]
    if not raw:
        return None

    anchored = False
    if raw.startswith("/"):
        anchored = True
        raw = raw[1:]
    if "/" in raw:
        anchored = True
    if not raw:
        return None

    pattern_body = _translate(raw)
    if anchored:
        regex_body = "^" + pattern_body + "$"
    else:
        regex_body = "^(?:.*/)?" + pattern_body + "$"
    try:
        compiled = re.compile(regex_body)
    except re.error:
        return None
    return Pattern(
        raw=line.rstrip("\r\n"),
        base=base,
        negated=negated,
        dir_only=dir_only,
        anchored=anchored,
        regex=compiled,
    )


def parse_gitignore_text(text: str, base: str = "") -> list[Pattern]:
    patterns: list[Pattern] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        pat = translate_pattern(line, base=base, line_number=idx)
        if pat is not None:
            patterns.append(pat)
    return patterns


# Supplied-module compatible names.
parse_gitignore = parse_gitignore_text


def is_ignored(relpath: str, is_dir: bool, rules: list[Pattern]) -> bool:
    ignored = False
    for pat in rules:
        if _match_pattern(pat, relpath, is_dir):
            ignored = not pat.negated
    return ignored


def _match_pattern(pat: Pattern, relpath: str, is_dir: bool) -> bool:
    rel = relpath.strip("/")
    if pat.base:
        if not rel.startswith(pat.base + "/"):
            return False
        rel = rel[len(pat.base) + 1:]
    if not rel:
        return False
    parts = rel.split("/")
    if pat.dir_only:
        limit = len(parts) if is_dir else len(parts) - 1
        candidates = ["/".join(parts[:i]) for i in range(1, limit + 1)]
    else:
        candidates = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(pat.regex.fullmatch(c) is not None for c in candidates)


class GitignoreMatcher:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._cache: dict[str, list[Pattern]] = {}

    def _rules_for_dir(self, base: str) -> list[Pattern]:
        if base in self._cache:
            return self._cache[base]
        gi = self.root / base / ".gitignore" if base else self.root / ".gitignore"
        rules: list[Pattern] = []
        try:
            if gi.is_file():
                text = gi.read_text(encoding="utf-8", errors="replace")
                rules = parse_gitignore_text(text, base=base)
        except OSError:
            rules = []
        self._cache[base] = rules
        return rules

    def rules_for_path(self, relpath: str) -> list[Pattern]:
        rel = relpath.strip("/")
        parts = rel.split("/")[:-1]
        rules: list[Pattern] = []
        bases = [""]
        current = ""
        for part in parts:
            current = f"{current}/{part}" if current else part
            bases.append(current)
        for base in bases:
            rules.extend(self._rules_for_dir(base))
        return rules

    def is_ignored(self, relpath: str, is_dir: bool = False) -> bool:
        ignored = False
        for pat in self.rules_for_path(relpath):
            if _match_pattern(pat, relpath, is_dir):
                ignored = not pat.negated
        return ignored

    # Convenient alias.
    def match(self, relpath: str, is_dir: bool = False) -> bool:
        return self.is_ignored(relpath, is_dir=is_dir)
