"""Shannon entropy and simple character-set classification."""
from __future__ import annotations

import math
from collections import Counter

HEX_CHARS = frozenset("0123456789abcdefABCDEF")
BASE64_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-"
)


def shannon(value: str) -> float:
    """Shannon entropy of value in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def classify_charset(value: str) -> str:
    """Classify a value as 'hex', 'base64', or 'text'."""
    if not value:
        return "text"
    if all(ch in HEX_CHARS for ch in value):
        return "hex"
    if all(ch in BASE64_CHARS for ch in value):
        return "base64"
    return "text"


# Common alternative spellings used in documentation.
charset = classify_charset
shannon_entropy = shannon
