"""Entropy and charset classification tests."""
from __future__ import annotations

import pytest

from freefix.entropy import classify_charset, shannon


def test_known_shannon_values():
    assert shannon("") == 0.0
    assert shannon("aaaa") == pytest.approx(0.0)
    assert shannon("abcd") == pytest.approx(2.0)


def test_hex_and_base64_entropy():
    hex_value = "0123456789abcdef0123456789abcdef"
    assert classify_charset(hex_value) == "hex"
    assert shannon(hex_value) == pytest.approx(4.0, abs=0.05)

    b64_value = "wJ8kQz3Rm/9TxVb2LpN7cYh4Fs1DgK6eUa0WqXo5"
    assert classify_charset(b64_value) == "base64"
    assert shannon(b64_value) > 4.2

    assert classify_charset("hello world!") == "text"


def test_public_key_is_not_an_entropy_secret():
    from freefix import policy

    value = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1234567890abcdef"
    assert not policy.entropy_should_report(
        "PUBLIC_KEY", value, shannon(value), classify_charset(value)
    )
    assert policy.entropy_should_report(
        "PARTNER_API_TOKEN", value, shannon(value), classify_charset(value)
    )


def test_password_hash_is_not_an_entropy_secret():
    from freefix import policy

    bcrypt = "$2a$10$8Zo/1e8KM8QzqOKqbDlYlONBOzukWXrM.IiyzqHRYDXqwB3gzDsba"
    assert not policy.entropy_should_report(
        "password", bcrypt, shannon(bcrypt), classify_charset(bcrypt)
    )
