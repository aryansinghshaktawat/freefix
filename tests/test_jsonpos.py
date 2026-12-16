"""Provided jsonpos contract tests."""
from __future__ import annotations

import pytest

from freefix.jsonpos import parse_with_lines
from tests.conftest import ACCOUNT, line_of


def test_jsonpos_lines_and_escaping():
    text = ACCOUNT.read_text(encoding="utf-8")
    data, lines = parse_with_lines(text)
    assert lines["/root/mfa_enabled"] == line_of(ACCOUNT, '"mfa_enabled"')
    assert lines["/buckets/0/policy/Statement/0"] == line_of(
        ACCOUNT, '"Sid": "PublicRead"'
    ) - 1
    data2, lines2 = parse_with_lines('{"a/b": 1}\n')
    assert data2 == {"a/b": 1}
    assert lines2["/a~1b"] == 1


def test_jsonpos_trailing_data_error_has_no_content():
    with pytest.raises(ValueError) as excinfo:
        parse_with_lines('{"ok": 1} SECRET_CONTENT')
    msg = str(excinfo.value)
    assert "line" in msg
    assert "SECRET_CONTENT" not in msg