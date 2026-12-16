"""Masking, Secret wrapper and redaction tests."""
from __future__ import annotations

import json

import pytest

from freefix.safety import (
    Secret,
    clear_registry,
    mask,
    redact_line,
    redact_text,
    register_secret,
)


def test_mask_edge_cases():
    assert mask("") == "****[len=0]"
    assert mask("abcde") == "****[len=5]"
    assert mask("abcdefghijkl") == "abcd****[len=12]"
    assert mask("a" * 40) == "aaaa****[len=40]"


def test_secret_wrapper():
    secret = Secret("super-secret-value-12345")
    expected = mask("super-secret-value-12345")
    assert str(secret) == expected
    assert repr(secret) == expected
    assert f"{secret}" == expected
    assert "{}".format(secret) == expected
    assert secret.reveal() == "super-secret-value-12345"
    with pytest.raises(TypeError):
        json.dumps({"value": secret})
    with pytest.raises(TypeError):
        secret.__reduce__()


def test_redact_text_patterns():
    key = "AKIA" + "A" * 16
    out = redact_text(f"aws_key: {key}")
    assert key not in out
    assert "AKIA****[len=20]" in out

    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890abcdef\n"
        "-----END RSA PRIVATE KEY-----"
    )
    out = redact_text(pem)
    assert "MIIEowIBAAKCAQEA1234567890abcdef" not in out
    assert "-----BEGIN RSA PRIVATE KEY-----" in out
    assert "****[len=" in out

    url = "postgres://orders_app:S3cretPassw0rd@db.internal:5432/orders"
    out = redact_text(url)
    assert "S3cretPassw0rd" not in out
    assert "postgres://orders_app:" in out
    assert "@db.internal:5432/orders" in out

    bearer = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345"
    out = redact_text(bearer)
    assert "abcdefghijklmnopqrstuvwxyz012345" not in out
    assert "Bearer" in out

    github = "ghp_" + "A" * 36
    slack = "xoxb-" + "1" * 24
    stripe = "sk_live_" + "9" * 32
    for token in (github, slack, stripe):
        out = redact_text(f"token = {token}")
        assert token not in out
        assert "****[len=" in out


def test_registry_redaction_and_redact_line():
    clear_registry()
    try:
        register_secret("registry-secret-value")
        out = redact_text("here: registry-secret-value")
        assert "registry-secret-value" not in out
        assert "regi****[len=21]" in out

        line = "DB_PASSWORD=supersecret12345"
        out = redact_line(line, [(line.index("supersecret12345"), len(line))])
        assert "supersecret12345" not in out
        assert "supe****[len=16]" in out
    finally:
        clear_registry()
