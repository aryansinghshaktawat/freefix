"""Detector 1: hardcoded secrets in source files."""
from __future__ import annotations

import os
import re

from .. import policy
from ..config import (
    AWS_KEY_ID_RE,
    AWS_SECRET_RE,
    BEARER_RE,
    ENTROPY_ASSIGN_RE,
    GITHUB_TOKEN_RE,
    MAX_PARTIAL_BYTES,
    MAX_REGEX_LINE,
    PEM_END_RE,
    PEM_HEADER_RE,
    SLACK_TOKEN_RE,
    STRIPE_KEY_RE,
    URL_CRED_RE,
)
from ..diffs import Edit
from ..entropy import classify_charset, shannon
from ..model import Finding
from ..priority import score_rule
from ..safety import mask, redact_line, register_secret, truncate_evidence
from .base import (
    Detector,
    HISTORY_NOTE,
    ScanContext,
    build_file_fix,
    commands_fix,
    make_location,
)
from ..walker import iter_lines_capped

WHY = {
    "SEC-AWS-ID": "Anyone with read access to this repo or its history can act as this AWS identity.",
    "SEC-AWS-SECRET": "Anyone with read access to this repo or its history can act as this AWS identity.",
    "SEC-PEM": "Anyone with read access to this repo or its history can impersonate the service with this private key.",
    "SEC-BEARER": "Anyone with read access to this repo or its history can call the API as this service.",
    "SEC-URL-CRED": "Anyone with read access to this repo or its history can connect to this service with the embedded password.",
    "SEC-ENTROPY": "A high-entropy hardcoded value looks like a live credential anyone with the repo can read.",
    "SEC-GITHUB": "Anyone with read access to this repo or its history can use this GitHub token.",
    "SEC-SLACK": "Anyone with read access to this repo or its history can use this Slack token.",
    "SEC-STRIPE": "Anyone with read access to this repo or its history can make live charges with this Stripe key.",
}

TITLE = {
    "SEC-AWS-ID": "Hardcoded AWS access key ID",
    "SEC-AWS-SECRET": "Hardcoded AWS secret access key",
    "SEC-PEM": "Private key committed to the repository",
    "SEC-BEARER": "Hardcoded bearer token",
    "SEC-URL-CRED": "Password embedded in URL",
    "SEC-ENTROPY": "High-entropy hardcoded secret",
    "SEC-GITHUB": "Hardcoded GitHub token",
    "SEC-SLACK": "Hardcoded Slack token",
    "SEC-STRIPE": "Hardcoded Stripe live key",
}


def _derive_env_name(key: str | None, rule: str) -> str:
    if rule == "SEC-AWS-ID":
        return "AWS_ACCESS_KEY_ID"
    if rule == "SEC-AWS-SECRET":
        return "AWS_SECRET_ACCESS_KEY"
    if rule == "SEC-BEARER":
        return "PARTNER_API_TOKEN"
    if rule == "SEC-URL-CRED":
        return "DATABASE_URL"
    if rule == "SEC-GITHUB":
        return "GITHUB_TOKEN"
    if rule == "SEC-SLACK":
        return "SLACK_TOKEN"
    if rule == "SEC-STRIPE":
        return "STRIPE_API_KEY"
    raw = key or "SECRET"
    raw = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    raw = re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").upper()
    if not raw or raw[0].isdigit():
        raw = "SECRET_" + raw if raw else "SECRET"
    return raw


def _quoted_literal_span(line: str, start: int, end: int) -> tuple[int, int, str | None]:
    if start > 0 and end < len(line) and line[start - 1] in "\"'" and line[end] == line[start - 1]:
        return start - 1, end + 1, line[start - 1]
    return start, end, None


def _enclosing_quote_span(line: str, start: int, end: int) -> tuple[int, int, str] | None:
    q_start = -1
    q_char = ""
    for i in range(start - 1, -1, -1):
        if line[i] in "\"'":
            # Count preceding backslashes to ignore escaped quotes.
            bs = 0
            j = i - 1
            while j >= 0 and line[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2 == 1:
                continue
            q_start = i
            q_char = line[i]
            break
    if q_start < 0:
        return None
    q_end = line.find(q_char, end)
    if q_end < 0:
        return None
    return q_start, q_end + 1, q_char


def _python_import_insert_after(lines: list[str]) -> int:
    """Return 1-based line number after docstring and __future__ imports."""
    n = len(lines)
    cursor = 0
    idx = 0
    # Find first meaningful line (skip shebang, encoding comments, blanks).
    while idx < n:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        break
    if idx < n:
        stripped = lines[idx].strip()
        if stripped.startswith(('"""', "'''", 'r"""', "r'''", 'R"""', "R'''")):
            quote = '"""' if '"""' in stripped[:4] else "'''"
            # Strip optional r/R prefix.
            first_q_pos = stripped.find(quote)
            rest = stripped[first_q_pos + 3:]
            if quote in rest:
                cursor = idx + 1
            else:
                j = idx + 1
                while j < n:
                    if quote in lines[j]:
                        cursor = j + 1
                        break
                    j += 1
                else:
                    cursor = n
            idx = cursor
    # Scan future imports after docstring.
    j = cursor
    while j < n:
        stripped = lines[j].strip()
        if not stripped or stripped.startswith("#"):
            j += 1
            continue
        if stripped.startswith("from __future__ import"):
            cursor = j + 1
            if "(" in stripped and ")" not in stripped:
                k = j + 1
                while k < n:
                    cursor = k + 1
                    if ")" in lines[k]:
                        break
                    k += 1
                j = cursor
                continue
            j += 1
            continue
        break
    return cursor


def _has_os_import(lines: list[str]) -> bool:
    for line in lines:
        if re.match(r"^\s*(?:import\s+os\b|from\s+os\s+import\b)", line):
            return True
    return False


def _rotate_commands(rule: str, value: str) -> list[str]:
    if rule in {"SEC-AWS-ID", "SEC-AWS-SECRET"}:
        masked = mask(value)
        return [
            "aws iam create-access-key --user-name <user>",
            "Update consumers to use the new access key",
            f"aws iam update-access-key --access-key-id {masked} --status Inactive",
            f"aws iam delete-access-key --access-key-id {masked}",
            HISTORY_NOTE,
        ]
    if rule == "SEC-PEM":
        return [
            "Move the private key into a secrets manager or environment variable",
            "Revoke the key pair and issue a replacement",
            HISTORY_NOTE,
        ]
    if rule == "SEC-GITHUB":
        return [
            "Revoke the token in GitHub and issue a replacement",
            "Move the new token into an environment variable or secret manager",
            HISTORY_NOTE,
        ]
    if rule == "SEC-SLACK":
        return [
            "Revoke the token in the Slack app and issue a replacement",
            "Move the new token into an environment variable or secret manager",
            HISTORY_NOTE,
        ]
    if rule == "SEC-STRIPE":
        return [
            "Roll the live key in the Stripe dashboard and update consumers",
            "Move the new key into an environment variable or secret manager",
            HISTORY_NOTE,
        ]
    return [
        "Move the value into an environment variable or secret manager",
        "Rotate the exposed credential with its provider; deleting the line does not un-leak it",
        HISTORY_NOTE,
    ]


class HardcodedSecretsDetector(Detector):
    name = "hardcoded_secrets"

    def _make_finding(
        self,
        ctx: ScanContext,
        tf,
        line_no: int,
        rule: str,
        key: str | None,
        value: str,
        span: tuple[int, int],
        literal_span: tuple[int, int, str | None] | None,
        evidence: str,
        commands: list[str],
    ) -> Finding:
        score = score_rule(rule)
        rel = tf.relpath
        lower = rel.lower()
        is_py = lower.endswith(".py")
        is_js = lower.endswith((".js", ".ts", ".jsx", ".tsx"))
        line = tf.lines[line_no - 1]
        env_name = _derive_env_name(key, rule)

        if is_py or is_js:
            edits: list[Edit] = []
            can_patch = True
            if literal_span is not None:
                lit_start, lit_end, quote = literal_span
            else:
                lit_start, lit_end, quote = _quoted_literal_span(line, span[0], span[1])

            if is_py:
                if rule == "SEC-BEARER":
                    qspan = _enclosing_quote_span(line, span[0], span[1])
                    if qspan is not None and "bearer" in line[qspan[0]:qspan[1]].lower():
                        lit_start, lit_end, quote = qspan
                        replacement = f'f"Bearer {{os.environ[\'{env_name}\']}}"'
                    else:
                        replacement = f'os.environ["{env_name}"]'
                        lit_start, lit_end, quote = _quoted_literal_span(line, span[0], span[1])
                elif rule == "SEC-URL-CRED":
                    qspan = _enclosing_quote_span(line, span[0], span[1])
                    if qspan is not None:
                        lit_start, lit_end, quote = qspan
                    else:
                        lit_start, lit_end, quote = _quoted_literal_span(line, span[0], span[1])
                    replacement = f'os.environ["{env_name}"]'
                else:
                    replacement = f'os.environ["{env_name}"]'
            else:
                if rule == "SEC-BEARER":
                    qspan = _enclosing_quote_span(line, span[0], span[1])
                    if qspan is not None and "bearer" in line[qspan[0]:qspan[1]].lower():
                        lit_start, lit_end, quote = qspan
                        replacement = f"`Bearer ${{process.env.{env_name}}}`"
                    else:
                        replacement = f"process.env.{env_name}"
                        lit_start, lit_end, quote = _quoted_literal_span(line, span[0], span[1])
                elif rule == "SEC-URL-CRED":
                    qspan = _enclosing_quote_span(line, span[0], span[1])
                    if qspan is not None:
                        lit_start, lit_end, quote = qspan
                    else:
                        lit_start, lit_end, quote = _quoted_literal_span(line, span[0], span[1])
                    replacement = f"process.env.{env_name}"
                else:
                    replacement = f"process.env.{env_name}"

            new_line = line[:lit_start] + replacement + line[lit_end:]
            edits.append(Edit(start=line_no, end=line_no, new_lines=[new_line]))
            if is_py and not _has_os_import(tf.lines):
                after = _python_import_insert_after(tf.lines)
                edits.append(
                    Edit(start=after + 1, end=after, new_lines=["import os"])
                )
            if can_patch:
                fix = build_file_fix(
                    rel,
                    tf,
                    edits,
                    kind="diff+commands",
                    apply_root="repo",
                    commands=commands,
                )
            else:
                fix = commands_fix(commands, apply_root="repo")
        else:
            fix = commands_fix(commands, apply_root="repo")

        finding = Finding(
            id="",
            detector=self.name,
            rule=rule,
            title=TITLE[rule],
            severity=score.severity,
            exposure=score.exposure,
            ease=score.ease,
            score=score.score,
            rank=None,
            location=make_location(rel, line_no),
            evidence=evidence,
            why=WHY[rule],
            fix=fix,
        )
        finding._secret_span = span  # type: ignore[attr-defined]
        return finding

    def _partial_findings(self, ctx: ScanContext) -> list[Finding]:
        """Linear-time checks over files in the partial-scan size tier."""
        findings: list[Finding] = []
        linear = (
            ("SEC-AWS-ID", AWS_KEY_ID_RE),
            ("SEC-GITHUB", GITHUB_TOKEN_RE),
            ("SEC-SLACK", SLACK_TOKEN_RE),
            ("SEC-STRIPE", STRIPE_KEY_RE),
        )
        for rel in ctx.stats.partially_scanned:
            path = ctx.root / rel
            in_pem = False
            pem_header_line = 0
            pem_header_text = ""
            material_lines = 0

            def emit_pem() -> None:
                nonlocal in_pem, material_lines
                # A header string alone (for example code stripping PEM
                # armour) is not a private key; require actual key material
                # between the header and the END line.
                if material_lines > 0:
                    evidence = truncate_evidence(
                        redact_line(pem_header_text, [])
                        + f"\n[{material_lines} lines of key material masked]"
                    )
                    score = score_rule("SEC-PEM")
                    findings.append(
                        Finding(
                            id="",
                            detector=self.name,
                            rule="SEC-PEM",
                            title=TITLE["SEC-PEM"],
                            severity=score.severity,
                            exposure=score.exposure,
                            ease=score.ease,
                            score=score.score,
                            rank=None,
                            location=make_location(rel, pem_header_line),
                            evidence=evidence,
                            why=WHY["SEC-PEM"],
                            fix=commands_fix(_rotate_commands("SEC-PEM", ""), apply_root="repo"),
                        )
                    )
                in_pem = False
                material_lines = 0

            try:
                for line_no, line in iter_lines_capped(
                    path, max_bytes=MAX_PARTIAL_BYTES + 1, max_line=MAX_REGEX_LINE
                ):
                    if in_pem:
                        if PEM_END_RE.search(line):
                            emit_pem()
                        elif line.strip():
                            material_lines += 1
                        continue
                    if PEM_HEADER_RE.search(line):
                        in_pem = True
                        pem_header_line = line_no
                        pem_header_text = line
                        material_lines = 0
                        continue
                    for rule, rx in linear:
                        for m in rx.finditer(line):
                            value = m.group(0)
                            key_hint = "aws" if rule == "SEC-AWS-ID" else "token"
                            if policy.is_placeholder(key_hint, value) or policy.is_known_example_value(value):
                                continue
                            register_secret(value)
                            span = (m.start(), m.end())
                            evidence = truncate_evidence(redact_line(line, [span]))
                            score = score_rule(rule)
                            findings.append(
                                Finding(
                                    id="",
                                    detector=self.name,
                                    rule=rule,
                                    title=TITLE[rule],
                                    severity=score.severity,
                                    exposure=score.exposure,
                                    ease=score.ease,
                                    score=score.score,
                                    rank=None,
                                    location=make_location(rel, line_no),
                                    evidence=evidence,
                                    why=WHY[rule],
                                    fix=commands_fix(
                                        _rotate_commands(rule, value), apply_root="repo"
                                    ),
                                )
                            )
                if in_pem:
                    # Do not flush an unclosed header-only string at EOF.
                    in_pem = False
                    material_lines = 0
            except OSError as exc:
                ctx.stats.read_errors.append(
                    {"path": rel, "error": type(exc).__name__}
                )
        return findings

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for tf in ctx.files:
            rel = tf.relpath
            if policy.skip_secret_scan(rel):
                continue
            lines = tf.lines
            consumed_until = 0
            for idx, line in enumerate(lines, start=1):
                if idx <= consumed_until:
                    continue
                if (rel, idx) in ctx.claimed_lines:
                    continue
                if policy.is_test_fixture(rel, lines, idx):
                    continue

                # PEM blocks first (one finding per block).
                if PEM_HEADER_RE.search(line):
                    end_idx = idx
                    material_lines = 0
                    found_end = False
                    for j in range(idx, len(lines)):
                        # j is the 0-based index of line number j + 1, so for
                        # the header at 1-based idx this starts on line idx+1.
                        if PEM_END_RE.search(lines[j]):
                            end_idx = j + 1
                            found_end = True
                            break
                        if lines[j].strip():
                            material_lines += 1
                        end_idx = j + 1
                    consumed_until = end_idx if found_end else idx
                    # A header string alone (for example code stripping PEM
                    # armour) is not a private key; require actual key material
                    # between the header and the END line.
                    if not found_end or material_lines == 0:
                        continue
                    evidence = truncate_evidence(
                        redact_line(line, []) + f"\n[{material_lines} lines of key material masked]"
                    )
                    commands = _rotate_commands("SEC-PEM", "")
                    score = score_rule("SEC-PEM")
                    findings.append(
                        Finding(
                            id="",
                            detector=self.name,
                            rule="SEC-PEM",
                            title=TITLE["SEC-PEM"],
                            severity=score.severity,
                            exposure=score.exposure,
                            ease=score.ease,
                            score=score.score,
                            rank=None,
                            location=make_location(rel, idx),
                            evidence=evidence,
                            why=WHY["SEC-PEM"],
                            fix=commands_fix(commands, apply_root="repo"),
                        )
                    )
                    continue

                is_long = len(line) > MAX_REGEX_LINE
                work = line

                if is_long:
                    # Only linear-time AWS key ID checks are allowed on huge lines.
                    for m in AWS_KEY_ID_RE.finditer(work):
                        value = m.group(0)
                        if policy.is_placeholder("aws", value) or policy.is_known_example_value(value):
                            continue
                        register_secret(value)
                        span = (m.start(), m.end())
                        evidence = truncate_evidence(redact_line(line, [span]))
                        commands = _rotate_commands("SEC-AWS-ID", value)
                        findings.append(
                            self._make_finding(
                                ctx, tf, idx, "SEC-AWS-ID", "aws", value, span, None, evidence, commands
                            )
                        )
                    continue

                # SEC-AWS-ID
                for m in AWS_KEY_ID_RE.finditer(work):
                    value = m.group(0)
                    if policy.is_placeholder("aws", value) or policy.is_known_example_value(value):
                        continue
                    register_secret(value)
                    span = (m.start(), m.end())
                    lit = _quoted_literal_span(work, span[0], span[1])
                    evidence = truncate_evidence(redact_line(line, [span]))
                    commands = _rotate_commands("SEC-AWS-ID", value)
                    findings.append(
                        self._make_finding(
                            ctx, tf, idx, "SEC-AWS-ID", "aws", value, span, lit, evidence, commands
                        )
                    )

                # SEC-AWS-SECRET
                for m in AWS_SECRET_RE.finditer(work):
                    key = m.group("key")
                    value = m.group("val")
                    if policy.is_placeholder(key, value) or policy.is_known_example_value(value):
                        continue
                    register_secret(value)
                    span = (m.start("val"), m.end("val"))
                    lit = _quoted_literal_span(work, span[0], span[1])
                    evidence = truncate_evidence(redact_line(line, [span]))
                    commands = _rotate_commands("SEC-AWS-SECRET", value)
                    findings.append(
                        self._make_finding(
                            ctx, tf, idx, "SEC-AWS-SECRET", key, value, span, lit, evidence, commands
                        )
                    )

                # SEC-BEARER
                for m in BEARER_RE.finditer(work):
                    value = m.group("tok")
                    if policy.is_placeholder("token", value) or policy.is_known_example_value(value):
                        continue
                    register_secret(value)
                    span = (m.start("tok"), m.end("tok"))
                    lit = _quoted_literal_span(work, span[0], span[1])
                    evidence = truncate_evidence(redact_line(line, [span]))
                    commands = _rotate_commands("SEC-BEARER", value)
                    findings.append(
                        self._make_finding(
                            ctx, tf, idx, "SEC-BEARER", "token", value, span, lit, evidence, commands
                        )
                    )

                # SEC-GITHUB / SEC-SLACK / SEC-STRIPE token shapes
                for rule, rx in (
                    ("SEC-GITHUB", GITHUB_TOKEN_RE),
                    ("SEC-SLACK", SLACK_TOKEN_RE),
                    ("SEC-STRIPE", STRIPE_KEY_RE),
                ):
                    for m in rx.finditer(work):
                        value = m.group(0)
                        if policy.is_placeholder("token", value) or policy.is_known_example_value(value):
                            continue
                        register_secret(value)
                        span = (m.start(), m.end())
                        lit = _quoted_literal_span(work, span[0], span[1])
                        evidence = truncate_evidence(redact_line(line, [span]))
                        commands = _rotate_commands(rule, value)
                        findings.append(
                            self._make_finding(
                                ctx, tf, idx, rule, "token", value, span, lit, evidence, commands
                            )
                        )

                # SEC-URL-CRED
                for m in URL_CRED_RE.finditer(work):
                    pw = m.group("pw")
                    if policy.is_placeholder("password", pw) or policy.is_known_example_value(pw):
                        continue
                    register_secret(pw)
                    span = (m.start("pw"), m.end("pw"))
                    lit = None
                    evidence = truncate_evidence(redact_line(line, [span]))
                    # Replace the whole enclosing quoted URL literal, if any.
                    qspan = _enclosing_quote_span(work, m.start(), m.end())
                    if qspan is not None:
                        lit = (qspan[0], qspan[1], qspan[2])
                    commands = _rotate_commands("SEC-URL-CRED", pw)
                    findings.append(
                        self._make_finding(
                            ctx, tf, idx, "SEC-URL-CRED", "database_url", pw, span, lit, evidence, commands
                        )
                    )

                # SEC-ENTROPY
                for m in ENTROPY_ASSIGN_RE.finditer(work):
                    key = m.group("key")
                    value = m.group("val")
                    if policy.is_placeholder(key, value) or policy.is_known_example_value(value):
                        continue
                    ent = shannon(value)
                    charset = classify_charset(value)
                    if not policy.entropy_should_report(key, value, ent, charset):
                        continue
                    register_secret(value)
                    span = (m.start("val"), m.end("val"))
                    lit = _quoted_literal_span(work, span[0], span[1])
                    evidence = truncate_evidence(redact_line(line, [span]))
                    commands = _rotate_commands("SEC-ENTROPY", value)
                    findings.append(
                        self._make_finding(
                            ctx, tf, idx, "SEC-ENTROPY", key, value, span, lit, evidence, commands
                        )
                    )
        findings.extend(self._partial_findings(ctx))
        return findings
