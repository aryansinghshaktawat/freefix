"""Every *_RE pattern in config must compile."""
from __future__ import annotations

import re

import pytest

from freefix import config

PATTERNS = [
    (name, value)
    for name, value in vars(config).items()
    if name.endswith("_RE")
]


@pytest.mark.parametrize("name,pattern", PATTERNS)
def test_regex_compiles(name, pattern):
    re.compile(pattern)


def test_some_patterns_exist():
    assert len(PATTERNS) >= 3
