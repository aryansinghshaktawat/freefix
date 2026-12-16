"""Detector 6: debug flags and stack traces exposed in production."""
from __future__ import annotations

import os
import re

from .. import policy
from ..config import DEBUG_ENV_RE, FLASK_RUN_RE, PY_DEBUG_RE, STACKTRACE_RE
from ..diffs import Edit
from ..model import Finding
from ..priority import score_rule
from ..safety import redact_text, truncate_evidence
from .base import (
    Detector,
    ScanContext,
    build_file_fix,
    make_location,
)

WHY = "Debug mode in production serves stack traces and settings to anyone who triggers an error."

ENV_RE = DEBUG_ENV_RE


def _is_env_candidate(relpath: str) -> bool:
    name = os.path.basename(relpath)
    if policy.is_env_template(relpath):
        return False
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        return True
    if name.startswith("Dockerfile") or name.endswith(".Dockerfile"):
        return True
    lower = name.lower()
    ext = os.path.splitext(lower)[1]
    if (lower.startswith("docker-compose") or lower.startswith("compose")) and ext in {
        ".yml",
        ".yaml",
    }:
        return True
    return False


class DebugInProdDetector(Detector):
    name = "debug_in_prod"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for tf in ctx.files:
            rel = tf.relpath
            lower = rel.lower()
            if not lower.endswith((".py", ".js", ".ts", ".env")) and not _is_env_candidate(rel):
                continue
            is_py = lower.endswith(".py")
            is_js_ts = lower.endswith((".js", ".ts"))
            full_text = tf.text()

            for idx, line in enumerate(tf.lines, start=1):
                if len(line) > 4000:
                    continue
                work = line[:4000]

                if is_py:
                    m = PY_DEBUG_RE.search(work)
                    if (
                        m
                        and policy.is_production_file(rel, full_text)
                        and not policy.is_test_fixture(rel, tf.lines, idx)
                    ):
                        new_line = re.sub(
                            r"(^\s{0,8}DEBUG\s{0,5}=\s{0,5})True\b",
                            r"\1False",
                            line,
                            count=1,
                        )
                        fix = build_file_fix(
                            rel,
                            tf,
                            [Edit(start=idx, end=idx, new_lines=[new_line])],
                            kind="diff",
                            apply_root="repo",
                        )
                        score = score_rule("DBG-PY-DEBUG")
                        findings.append(
                            Finding(
                                id="",
                                detector=self.name,
                                rule="DBG-PY-DEBUG",
                                title="DEBUG = True in production settings",
                                severity=score.severity,
                                exposure=score.exposure,
                                ease=score.ease,
                                score=score.score,
                                rank=None,
                                location=make_location(rel, idx),
                                evidence=truncate_evidence(redact_text(line.strip())),
                                why=WHY,
                                fix=fix,
                            )
                        )
                        continue
                    m2 = FLASK_RUN_RE.search(work)
                    if m2 and not policy.is_test_fixture(rel, tf.lines, idx):
                        new_line = re.sub(
                            r"\bdebug\s{0,3}=\s{0,3}True",
                            "debug=False",
                            line,
                            count=1,
                        )
                        fix = build_file_fix(
                            rel,
                            tf,
                            [Edit(start=idx, end=idx, new_lines=[new_line])],
                            kind="diff",
                            apply_root="repo",
                        )
                        score = score_rule("DBG-FLASK-RUN")
                        findings.append(
                            Finding(
                                id="",
                                detector=self.name,
                                rule="DBG-FLASK-RUN",
                                title="Flask debug mode enabled in app.run()",
                                severity=score.severity,
                                exposure=score.exposure,
                                ease=score.ease,
                                score=score.score,
                                rank=None,
                                location=make_location(rel, idx),
                                evidence=truncate_evidence(redact_text(line.strip())),
                                why=(
                                    "The Werkzeug debugger in a reachable production app "
                                    "can execute code and serves stack traces."
                                ),
                                fix=fix,
                            )
                        )
                        continue
                    m3 = STACKTRACE_RE.search(work)
                    if m3 and not policy.is_test_fixture(rel, tf.lines, idx):
                        indent = re.match(r"^(\s*)", line).group(1)
                        new_lines = [
                            indent + 'app.logger.exception("unhandled error")',
                            indent + 'return jsonify(error="internal error"), 500',
                        ]
                        fix = build_file_fix(
                            rel,
                            tf,
                            [Edit(start=idx, end=idx, new_lines=new_lines)],
                            kind="diff",
                            apply_root="repo",
                        )
                        score = score_rule("DBG-STACKTRACE")
                        findings.append(
                            Finding(
                                id="",
                                detector=self.name,
                                rule="DBG-STACKTRACE",
                                title="Stack trace returned to clients",
                                severity=score.severity,
                                exposure=score.exposure,
                                ease=score.ease,
                                score=score.score,
                                rank=None,
                                location=make_location(rel, idx),
                                evidence=truncate_evidence(redact_text(line.strip())),
                                why=WHY,
                                fix=fix,
                            )
                        )
                        continue

                if is_js_ts:
                    m = STACKTRACE_RE.search(work)
                    if m and not policy.is_test_fixture(rel, tf.lines, idx):
                        indent = re.match(r"^(\s*)", line).group(1)
                        new_line = (
                            indent
                            + 'console.error(err); res.status(500).json({ error: "internal error" })'
                        )
                        fix = build_file_fix(
                            rel,
                            tf,
                            [Edit(start=idx, end=idx, new_lines=[new_line])],
                            kind="diff",
                            apply_root="repo",
                        )
                        score = score_rule("DBG-STACKTRACE")
                        findings.append(
                            Finding(
                                id="",
                                detector=self.name,
                                rule="DBG-STACKTRACE",
                                title="Stack trace returned to clients",
                                severity=score.severity,
                                exposure=score.exposure,
                                ease=score.ease,
                                score=score.score,
                                rank=None,
                                location=make_location(rel, idx),
                                evidence=truncate_evidence(redact_text(line.strip())),
                                why=WHY,
                                fix=fix,
                            )
                        )
                        continue

                if _is_env_candidate(rel):
                    m = ENV_RE.match(work)
                    if m:
                        key = m.group("k")
                        value = m.group("v")
                        if key in {"NODE_ENV", "FLASK_ENV"}:
                            replacement = "production"
                        elif key == "FLASK_DEBUG":
                            replacement = "0"
                        else:
                            replacement = "False"
                        v_start, v_end = m.span("v")
                        new_line = line[:v_start] + replacement + line[v_end:]
                        fix = build_file_fix(
                            rel,
                            tf,
                            [Edit(start=idx, end=idx, new_lines=[new_line])],
                            kind="diff",
                            apply_root="repo",
                        )
                        score = score_rule("DBG-ENV")
                        findings.append(
                            Finding(
                                id="",
                                detector=self.name,
                                rule="DBG-ENV",
                                title=f"{key} set to {value}",
                                severity=score.severity,
                                exposure=score.exposure,
                                ease=score.ease,
                                score=score.score,
                                rank=None,
                                location=make_location(rel, idx),
                                evidence=truncate_evidence(redact_text(line.strip())),
                                why=WHY,
                                fix=fix,
                            )
                        )
        return findings
