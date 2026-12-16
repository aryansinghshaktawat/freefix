"""Detector 2: credentials committed in .env and config files."""
from __future__ import annotations

import os
import re
from pathlib import PurePosixPath

from .. import gitinfo, policy
from ..config import (
    DOTENV_RE,
    GENERIC_KV_RE,
    NETRC_RE,
    NPMRC_RE,
    URL_CRED_RE,
)
from ..jsonpos import JsonParseError, parse_json_with_positions
from ..model import Finding
from ..priority import score_rule
from ..safety import (
    redact_line,
    register_secret,
    truncate_evidence,
)
from ..textfile import TextFile
from .base import Detector, HISTORY_NOTE, ScanContext, commands_fix, build_file_fix, make_location
from ..diffs import Edit

_DOTENV_RE = DOTENV_RE
_GENERIC_KV_RE = GENERIC_KV_RE
_NPMRC_RE = NPMRC_RE
_NETRC_RE = NETRC_RE

_CONFIG_EXTS = {".json", ".yaml", ".yml", ".ini", ".toml", ".cfg"}


def _is_env_file(relpath: str) -> bool:
    name = os.path.basename(relpath)
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _is_candidate(relpath: str) -> str | None:
    name = os.path.basename(relpath)
    lower = name.lower()
    ext = os.path.splitext(lower)[1]
    if _is_env_file(relpath):
        return "dotenv"
    if (relpath.startswith("config/") or "/config/" in relpath) and ext in _CONFIG_EXTS:
        return "config"
    if name == ".npmrc":
        return "npmrc"
    if name == ".pypirc":
        return "config"
    if name == ".netrc":
        return "netrc"
    if name == "credentials":
        return "config"
    if (lower.startswith("docker-compose") or lower.startswith("compose.")) and ext in {
        ".yml",
        ".yaml",
    }:
        return "compose"
    return None


def _strip_value(raw: str, quoted_style: bool) -> str:
    value = raw.strip()
    if quoted_style:
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            return value[1:-1]
        if " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        return value
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    elif value.endswith(","):
        value = value[:-1].rstrip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
    return value.strip()


def _dotenv_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value.strip()


def _parse_dotenv(tf: TextFile) -> list[tuple[int, str, str, str]]:
    entries: list[tuple[int, str, str, str]] = []
    for idx, line in enumerate(tf.lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        m = _DOTENV_RE.match(line)
        if not m:
            continue
        key = m.group("key")
        value = _dotenv_value(m.group("val"))
        if policy.env_value_is_real_looking(key, value):
            entries.append((idx, key, value, line))
    return entries


def _parse_line_kv(tf: TextFile, kind: str) -> list[tuple[int, str, str, str]]:
    entries: list[tuple[int, str, str, str]] = []
    for idx, line in enumerate(tf.lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "//")):
            continue
        key: str | None = None
        value: str | None = None
        if kind == "npmrc":
            m = _NPMRC_RE.search(line)
            if m:
                key = m.group("key")
                value = _strip_value(m.group("val"), False)
        elif kind == "netrc":
            m = _NETRC_RE.search(line)
            if m:
                key = "password"
                value = m.group("val").strip("\"'")
        else:
            candidate_line = re.sub(r"^(\s*)-\s+", r"\1", line)
            m = _GENERIC_KV_RE.match(candidate_line)
            if m:
                key = m.group("key")
                value = _strip_value(m.group("val"), True)
                if key.lower() in {"image", "name", "version", "ports", "volumes", "build"}:
                    continue
        if key is not None and value is not None:
            if policy.env_value_is_real_looking(key, value):
                entries.append((idx, key, value, line))
    return entries


def _parse_json_config(tf: TextFile) -> list[tuple[int, str, str, str]]:
    entries: list[tuple[int, str, str, str]] = []
    try:
        data, positions = parse_json_with_positions(tf.text())
    except JsonParseError:
        return entries

    def walk(node: object, pointer: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                child = pointer + "/" + str(key).replace("~", "~0").replace("/", "~1")
                if isinstance(value, str) and policy.env_value_is_real_looking(str(key), value):
                    line_no = positions.get(child, 1)
                    line = tf.lines[line_no - 1] if 1 <= line_no <= len(tf.lines) else value
                    entries.append((line_no, str(key), value, line))
                else:
                    walk(value, child)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, pointer + f"/{i}")

    walk(data, "")
    return entries


def _entry_spans(line: str, value: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    url_matches = list(URL_CRED_RE.finditer(line))
    if url_matches:
        for m in url_matches:
            pw = m.group("pw")
            spans.append((m.start("pw"), m.end("pw")))
            register_secret(pw)
        return spans
    start = line.find(value)
    if start >= 0 and value:
        spans.append((start, start + len(value)))
        register_secret(value)
    return spans


class CommittedCredsDetector(Detector):
    name = "committed_creds"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for tf in ctx.files:
            rel = tf.relpath
            if policy.is_env_template(rel):
                continue
            kind = _is_candidate(rel)
            if kind is None:
                continue
            if kind == "dotenv":
                entries = _parse_dotenv(tf)
            elif kind == "config" and rel.lower().endswith(".json"):
                entries = _parse_json_config(tf)
            else:
                entries = _parse_line_kv(tf, kind)
            if not entries:
                continue
            entries.sort(key=lambda e: e[0])
            # Deduplicate by line, first key per line.
            unique_entries: list[tuple[int, str, str, str]] = []
            seen_lines: set[int] = set()
            for entry in entries:
                if entry[0] in seen_lines:
                    continue
                seen_lines.add(entry[0])
                unique_entries.append(entry)
            entries = unique_entries
            for line_no, _key, _value, _line in entries:
                ctx.claimed_lines.add((rel, line_no))

            first_line_no, first_key, first_value, first_line_text = entries[0]
            spans = _entry_spans(first_line_text, first_value)
            # Register and mask every credential value in every entry line.
            # Register all values up front for the leak gate.
            for _ln, _k, val, _lt in entries:
                if URL_CRED_RE.search(val):
                    for m in URL_CRED_RE.finditer(val):
                        register_secret(m.group("pw"))
                else:
                    register_secret(val)
            evidence = truncate_evidence(redact_line(first_line_text, spans))
            more = len(entries) - 1
            if more > 0:
                evidence += f" (+{more} more credential lines)"

            tracked = gitinfo.is_tracked(ctx.root, rel)
            assumed = tracked is None
            committed = True if assumed else bool(tracked)
            ignored = ctx.gitignore.is_ignored(rel)
            if not committed and ignored:
                continue
            note = "no git metadata; assumed committed" if assumed else None

            keys_in_order: list[str] = []
            for _ln, key, _val, _lt in entries:
                if key not in keys_in_order:
                    keys_in_order.append(key)
            rotate_cmd = "Rotate: " + ", ".join(keys_in_order)
            commands = [f"git rm --cached {rel}", rotate_cmd, HISTORY_NOTE]

            if not ignored:
                gi_rel = ".gitignore"
                gi_tf = ctx.files_by_path.get(gi_rel)
                basename = PurePosixPath(rel).name
                if gi_tf is not None:
                    edits = [
                        Edit(
                            start=len(gi_tf.lines) + 1,
                            end=len(gi_tf.lines),
                            new_lines=[basename],
                        )
                    ]
                    create = False
                else:
                    edits = [Edit(start=1, end=0, new_lines=[basename])]
                    create = True
                fix = build_file_fix(
                    gi_rel,
                    gi_tf,
                    edits,
                    create=create,
                    kind="diff+commands",
                    apply_root="repo",
                    commands=commands,
                    note=note,
                )
            else:
                fix = commands_fix(commands, apply_root="repo", note=note)

            score = score_rule("CRED-ENV-COMMITTED")
            findings.append(
                Finding(
                    id="",
                    detector=self.name,
                    rule="CRED-ENV-COMMITTED",
                    title=f"Committed credentials in {rel}",
                    severity=score.severity,
                    exposure=score.exposure,
                    ease=score.ease,
                    score=score.score,
                    rank=None,
                    location=make_location(rel, first_line_no),
                    evidence=evidence,
                    why=(
                        "Credentials in a committed .env are readable by everyone "
                        "with the repo, forever (git history)."
                    ),
                    fix=fix,
                )
            )
        return findings
