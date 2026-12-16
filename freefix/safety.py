"""Secret wrapper, masking, redaction, registry, leak gate and logging safety."""
from __future__ import annotations

import logging
import os
import re
import sys
import traceback
from pathlib import Path
from typing import Any, Iterable

from .config import (
    AWS_KEY_ID_RE,
    AWS_SECRET_RE,
    BEARER_RE,
    EVIDENCE_MAX,
    GITHUB_TOKEN_RE,
    PEM_HEADER_RE,
    SLACK_TOKEN_RE,
    STRIPE_KEY_RE,
    URL_CRED_RE,
)

# --------------------------------------------------------------------------- #
# Masking
# --------------------------------------------------------------------------- #


def mask(value: str) -> str:
    """Return a safe display form: at most first 4 chars and length."""
    n = len(value)
    if n < 12:
        return f"****[len={n}]"
    return f"{value[:4]}****[len={n}]"


class Secret:
    """Wrapper that refuses to give up its value accidentally."""

    __slots__ = ("_v",)

    def __init__(self, value: str) -> None:
        self._v = value

    def reveal(self) -> str:
        return self._v

    def __str__(self) -> str:
        return mask(self._v)

    def __repr__(self) -> str:
        return mask(self._v)

    def __format__(self, format_spec: str) -> str:
        return format(mask(self._v), format_spec)

    def __reduce__(self):
        raise TypeError("Secret objects cannot be pickled")


class SecretRegistry(set):
    """Process-global set of raw secret values found during a scan."""

    def add(self, value: str) -> None:  # type: ignore[override]
        if isinstance(value, Secret):
            value = value.reveal()
        if value:
            super().add(value)

    def register(self, value: str) -> None:
        self.add(value)


REGISTRY = SecretRegistry()
# Friendly aliases for callers.
registry = REGISTRY


def register_secret(value: str) -> None:
    REGISTRY.add(value)


def clear_registry() -> None:
    REGISTRY.clear()


def secret_values() -> list[str]:
    return sorted(REGISTRY, key=len, reverse=True)


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #


def _mask_pem_block_lines(lines: list[str]) -> list[str]:
    """Mask the body of a PEM block while keeping header/end lines."""
    out: list[str] = []
    in_block = False
    for raw in lines:
        stripped = raw.strip()
        if PEM_HEADER_RE.search(raw):
            in_block = True
            out.append(raw)
            continue
        if in_block:
            if "-----END " in raw and "PRIVATE KEY" in raw:
                in_block = False
                out.append(raw)
                continue
            if not stripped:
                out.append(raw)
            elif (
                (stripped.startswith("[") and stripped.endswith("]"))
                or "****[len=" in stripped
            ):
                # Already masked evidence marker or masked key line.
                out.append(raw)
            else:
                ending = raw[len(raw.rstrip("\r\n")):]
                out.append(mask(stripped) + ending)
            continue
        out.append(raw)
    return out


def redact_text(text: str) -> str:
    """Mask secret patterns and every registered value in text."""
    if not text:
        return text
    result = text

    # AWS access key IDs.
    result = AWS_KEY_ID_RE.sub(lambda m: mask(m.group(0)), result)

    # PEM blocks (line based).
    lines = result.splitlines(keepends=True)
    if any(PEM_HEADER_RE.search(line) for line in lines):
        result = "".join(_mask_pem_block_lines(lines))

    # URL credentials: only the password is masked.
    def _url_repl(m: re.Match[str]) -> str:
        whole = m.group(0)
        pw = m.group("pw")
        if "****[len=" in pw:
            return whole
        rel_start = m.start("pw") - m.start(0)
        rel_end = m.end("pw") - m.start(0)
        return whole[:rel_start] + mask(pw) + whole[rel_end:]

    result = URL_CRED_RE.sub(_url_repl, result)

    # Bearer tokens.
    result = BEARER_RE.sub(
        lambda m: m.group(0)[: m.start("tok") - m.start(0)]
        + mask(m.group("tok"))
        + m.group(0)[m.end("tok") - m.start(0):],
        result,
    )

    # GitHub, Slack and Stripe tokens.
    result = GITHUB_TOKEN_RE.sub(lambda m: mask(m.group(0)), result)
    result = SLACK_TOKEN_RE.sub(lambda m: mask(m.group(0)), result)
    result = STRIPE_KEY_RE.sub(lambda m: mask(m.group(0)), result)

    # Registry values of 6 or more characters, longest first.
    for value in secret_values():
        if len(value) >= 6 and value in result:
            result = result.replace(value, mask(value))
    return result


def redact_line(line: str, spans: list[tuple[int, int]]) -> str:
    """Replace given spans with masks (right to left), then redact_text."""
    result = line
    for start, end in sorted(spans, key=lambda s: s[0], reverse=True):
        if start < 0 or end > len(result) or end < start:
            continue
        result = result[:start] + mask(result[start:end]) + result[end:]
    return redact_text(result)


def truncate_evidence(text: str, limit: int = EVIDENCE_MAX) -> str:
    if len(text) > limit:
        return text[: max(limit - 1, 0)] + "…"
    return text


def contains_secret_text(text: str) -> bool:
    """True if text contains a raw secret according to registry or SEC regexes."""
    if not text:
        return False
    for value in REGISTRY:
        if len(value) >= 6 and value in text:
            return True
    if AWS_KEY_ID_RE.search(text):
        return True
    if AWS_SECRET_RE.search(text):
        return True
    if BEARER_RE.search(text):
        return True
    if GITHUB_TOKEN_RE.search(text):
        return True
    if SLACK_TOKEN_RE.search(text):
        return True
    if STRIPE_KEY_RE.search(text):
        return True
    for m in URL_CRED_RE.finditer(text):
        if m.group("pw") and "****" not in m.group("pw"):
            return True
    return False


# --------------------------------------------------------------------------- #
# Leak gate
# --------------------------------------------------------------------------- #


class LeakGateError(RuntimeError):
    pass


def _has_unmasked_pem_material(text: str) -> bool:
    lines = text.splitlines()
    in_block = False
    for line in lines:
        if PEM_HEADER_RE.search(line):
            in_block = True
            continue
        if in_block:
            if "-----END " in line and "PRIVATE KEY" in line:
                in_block = False
                continue
            stripped = line.strip()
            if not stripped:
                continue
            # Masked lines contain '*' or '[len=' or the marker text.
            if re.fullmatch(r"[A-Za-z0-9+/]{8,}={0,2}", stripped):
                return True
    return False


def _text_has_leak(text: str) -> bool:
    for value in REGISTRY:
        if len(value) >= 6 and value in text:
            return True
    if AWS_KEY_ID_RE.search(text):
        return True
    if GITHUB_TOKEN_RE.search(text):
        return True
    if SLACK_TOKEN_RE.search(text):
        return True
    if STRIPE_KEY_RE.search(text):
        return True
    if _has_unmasked_pem_material(text):
        return True
    return False


def leak_gate(paths: Iterable[Path], console_text: str = "") -> None:
    """Exit 3 if a raw secret is found; remove all outputs first."""
    path_list = [Path(p) for p in paths]
    leaked_name: str | None = None
    for path in path_list:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _text_has_leak(text):
            leaked_name = path.name
            break
    if leaked_name is None and console_text and _text_has_leak(console_text):
        leaked_name = "<console>"
    if leaked_name is not None:
        for p in path_list:
            try:
                p.unlink()
            except OSError:
                pass
        print(
            f"LEAK GATE: unmasked secret in {leaked_name}; outputs removed",
            file=sys.stderr,
        )
        raise SystemExit(3)
    return None


# --------------------------------------------------------------------------- #
# Logging and exception redaction
# --------------------------------------------------------------------------- #


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_text(str(record.msg))
            if isinstance(record.args, tuple):
                record.args = tuple(redact_text(str(a)) for a in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: redact_text(str(v)) for k, v in record.args.items()}
            elif record.args:
                record.args = redact_text(str(record.args))
        except Exception:
            record.msg = "freefix log message redacted"
            record.args = ()
        return True


def install_redacting_logging() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, RedactingFilter) for f in root.filters):
        root.addFilter(RedactingFilter())
    for handler in root.handlers:
        if not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())


def install_excepthook(debug: bool = False) -> None:
    """Install a sys.excepthook that redacts exceptions and exits 4."""

    def _hook(exc_type, exc_value, exc_tb):
        try:
            if debug:
                tb = "".join(
                    traceback.format_exception(exc_type, exc_value, exc_tb)
                )
                print(redact_text(tb), file=sys.stderr, end="")
            else:
                print(
                    f"freefix: internal error {exc_type.__name__}: "
                    f"{redact_text(str(exc_value))}",
                    file=sys.stderr,
                )
        finally:
            try:
                sys.stderr.flush()
            finally:
                os._exit(4)

    sys.excepthook = _hook


def safe_json_default(obj: Any) -> Any:
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")
