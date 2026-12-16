"""False-positive policy. This module implements POLICY.md line by line."""
from __future__ import annotations

import os
import re

from .config import AWS_KEY_ID_RE, URL_CRED_RE
from .entropy import classify_charset, shannon  # noqa: F401

# Values that are stored password hashes, not plaintext credentials. Recognise
# the common modular-crypt prefixes so bcrypt/argon2 values are not reported as
# hardcoded passwords. Blind spot: a weak hash can still be cracked offline.
_PASSWORD_HASH_RE = re.compile(
    r"^\$(?:2[abxy]|argon2(?:id|i|d)?|scrypt|pbkdf2(?:_sha\d+)?)\$"
)

# P1 ------------------------------------------------------------------------ #
_FIXTURE_PATH_PARTS = (
    "tests/fixtures/",
    "test/fixtures/",
    "tests/fixture/",
    "test/fixture/",
    "__fixtures__/",
)
_TEST_PATH_SEGMENTS = {"test", "tests", "testing", "__tests__", "spec", "specs"}
_MARKER_RE = re.compile(
    r"(?i)(test\s+fixture|not\s+a\s+real|fake\s+(?:key|token|secret|credential)|"
    r"dummy\s+(?:key|token|secret|credential))"
)


def _is_test_location(relpath: str) -> bool:
    rel = relpath.replace("\\", "/").lower()
    parts = rel.split("/")
    if any(part in _TEST_PATH_SEGMENTS for part in parts[:-1]):
        return True
    base = parts[-1] if parts else ""
    return base.startswith("test_") or base.endswith(("_test.py", "_test.js", "_test.ts"))


def is_test_fixture(relpath: str, lines: list[str], line_no: int) -> bool:
    rel = relpath.replace("\\", "/").lower()
    if rel.startswith("fixtures/") or any(part in rel for part in _FIXTURE_PATH_PARTS):
        return True
    if not _is_test_location(rel):
        return False
    # A marker comment is only honoured inside a test location; a marker in a
    # production path can never silence a finding.
    idx = line_no - 1
    for candidate in range(max(0, idx - 2), min(len(lines), idx + 1)):
        line = lines[candidate]
        if "#" not in line and "//" not in line and "--" not in line:
            continue
        if _MARKER_RE.search(line):
            return True
    return False


# P2 ------------------------------------------------------------------------ #
_PLACEHOLDER_WORDS = {
    "change", "changeme", "password", "passwd", "pass", "pwd", "secret",
    "token", "key", "apikey", "api", "example", "sample", "demo", "dummy",
    "fake", "test", "testing", "placeholder", "your", "yours", "insert",
    "replace", "todo", "none", "null", "nil", "undefined", "empty",
    "username", "user", "admin", "root", "localhost", "host", "me", "value",
    "xxx", "xxxx", "foo", "bar", "baz", "abc", "abc123", "here",
}
_PLACEHOLDER_EXACT = {
    "", "change-me", "change_me", "changeme", "replace-me", "replace_me",
    "your-key-here", "your_key_here", "todo", "tbd", "none", "null", "...",
}


def is_placeholder(key: str | None, value: str) -> bool:
    if value is None:
        return True
    v = value.strip()
    if not v:
        return True
    if len(v) >= 2 and (
        (v.startswith("<") and v.endswith(">"))
        or (v.startswith("{{") and v.endswith("}}"))
        or (v.startswith("${") and v.endswith("}"))
    ):
        return True
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", v):
        return True
    low = v.lower()
    if low in _PLACEHOLDER_EXACT or low in _PLACEHOLDER_WORDS:
        return True
    if low.startswith(("your-", "your_", "your ")):
        return True
    if re.fullmatch(r"[xX*]{3,}", v):
        return True
    words = [w for w in re.split(r"[^A-Za-z0-9]+", low) if w]
    if words and all(w in _PLACEHOLDER_WORDS for w in words):
        return True
    # Values like "{{ var }}" or "<your value>" already handled above.
    return False


# P3 ------------------------------------------------------------------------ #
_TEMPLATE_NAMES = {
    "example.env", "sample.env", "template.env", "env.example",
    "env.sample", "env.template", ".env.example", ".env.sample",
    ".env.template", ".env.dist", ".env.defaults", ".env.example.local",
}


def is_env_template(relpath: str) -> bool:
    name = os.path.basename(relpath.replace("\\", "/")).lower()
    if name in _TEMPLATE_NAMES:
        return True
    if name.endswith((".env.example", ".env.sample", ".env.template", ".env.dist")):
        return True
    if name.startswith(("example.", "sample.", "template.")) and name.endswith(".env"):
        return True
    if name.endswith(".env.example") or name.endswith(".env.sample") or name.endswith(".env.template"):
        return True
    return False


# P7 ------------------------------------------------------------------------ #
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(secret|password|passwd|pwd|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|auth|database_url|db_url|dsn|connection_string)"
)


def _looks_like_real_url_credential(value: str) -> bool:
    for m in URL_CRED_RE.finditer(value):
        user = m.group("user")
        pw = m.group("pw")
        if len(pw) < 8:
            continue
        if is_placeholder("password", pw) or is_placeholder("user", user):
            continue
        return True
    return False


def env_value_is_real_looking(key: str, value: str) -> bool:
    v = value.strip()
    if not v:
        return False
    k = key.strip()
    if is_placeholder(k, v):
        return False
    if _looks_like_real_url_credential(v):
        return True
    if not _SENSITIVE_KEY_RE.search(k):
        return False
    if len(v) < 8:
        return False
    if len(set(v)) <= 1:
        return False
    return True


# P4 ------------------------------------------------------------------------ #
_ENTROPY_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(secret|token|password|passwd|pwd|credential|auth|apikey|api[_-]?key|"
    r"[_\-.](?:key|secret|token)$|^key$)"
)


def is_password_hash(value: str) -> bool:
    return bool(_PASSWORD_HASH_RE.match(value.strip()))


def entropy_should_report(
    key: str | None, value: str, entropy: float, charset: str
) -> bool:
    if key is None:
        return False
    if len(value) < 20:
        return False
    if is_placeholder(key, value) or is_known_example_value(value):
        return False
    if is_password_hash(value):
        return False
    lowered_key = key.lower()
    # Public keys, fingerprints, hashes and checksums are high-entropy by
    # design but are not credentials.
    if any(
        token in lowered_key
        for token in (
            "public",
            "pubkey",
            "fingerprint",
            "checksum",
            "digest",
            "hash",
            "revision",
        )
    ):
        return False
    if not _ENTROPY_SENSITIVE_KEY_RE.search(key):
        return False
    if charset == "hex":
        threshold = 3.5
    elif charset == "base64":
        threshold = 4.2
    else:
        threshold = 4.5
    return entropy >= threshold


# P5 ------------------------------------------------------------------------ #
_SKIP_SECRET_BASENAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "poetry.lock", "pipfile.lock", "pdm.lock", "uv.lock", "cargo.lock",
    "composer.lock", "gemfile.lock", "go.sum", ".package-lock.json",
}


def skip_secret_scan(relpath: str) -> bool:
    norm = relpath.replace("\\", "/")
    name = os.path.basename(norm).lower()
    if is_env_template(norm):
        return True
    if name in _SKIP_SECRET_BASENAMES:
        return True
    if name.endswith((".lock", ".lock.json")) and name not in {"package.json"}:
        return True
    if name.endswith((".min.js", ".min.css", ".map", ".svg")):
        return True
    return False


# P6 ------------------------------------------------------------------------ #
_NON_PROD_SEGMENTS = {
    "test", "tests", "testing", "__tests__", "spec", "specs", "fixture",
    "fixtures", "example", "examples", "docs", "doc", "demo",
}
_NON_PROD_STEM_WORDS = {
    "dev", "development", "local", "localhost", "test", "testing", "example",
    "sample", "demo", "mock", "stub", "fake", "playground", "scratch",
}


def is_production_file(relpath: str, text: str) -> bool:
    rel = relpath.replace("\\", "/").lower()
    parts = rel.split("/")
    if any(part in _NON_PROD_SEGMENTS for part in parts[:-1]):
        return False
    base = parts[-1] if parts else ""
    stem = os.path.splitext(base)[0]
    words = [w for w in re.split(r"[._\-]+", stem) if w]
    if any(w in _NON_PROD_STEM_WORDS for w in words):
        return False
    return True


# P8 ------------------------------------------------------------------------ #
def is_known_example_value(value: str) -> bool:
    v = value.strip()
    if not v:
        return False
    up = v.upper()
    if up in {
        "AKIAIOSFODNN7EXAMPLE",
        "WJALRXUTNFEMI/K7MDENG/BPXR FICYEXAMPLEKEY".replace(" ", ""),
    }:
        return True
    return up.endswith("EXAMPLE") or up.endswith("EXAMPLEKEY")


# P9 ------------------------------------------------------------------------ #
def _truthy_tag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "yes", "1", "public"}


def bucket_intentionally_public(bucket: dict) -> bool:
    tags = bucket.get("tags") or {}
    if not isinstance(tags, dict):
        return False
    for raw_key, raw_value in tags.items():
        key = str(raw_key).strip().lower()
        value = str(raw_value).strip().lower() if raw_value is not None else ""
        if key in {"public", "intentionally_public", "intentionally-public"}:
            if _truthy_tag(raw_value):
                return True
        if key in {"purpose", "visibility", "access"}:
            if "public" in value or value in {"website", "public-website"}:
                return True
        if value in {"public-website", "public", "public-assets"}:
            return True
    return False
