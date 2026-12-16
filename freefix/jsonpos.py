"""A small JSON parser that records the 1-based line number of each JSON pointer."""
from __future__ import annotations

import json
import re
from typing import Any


class JsonParseError(ValueError):
    pass


_NUMBER_RE = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?")


def escape_pointer_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.i = 0
        self.line = 1
        self.length = len(text)
        self.positions: dict[str, int] = {}

    def error(self, message: str) -> None:
        raise JsonParseError(f"line {self.line}: {message}")

    def skip_ws(self) -> None:
        while self.i < self.length and self.text[self.i] in " \t\r\n":
            if self.text[self.i] == "\n":
                self.line += 1
            self.i += 1

    def parse(self) -> tuple[Any, dict[str, int]]:
        self.skip_ws()
        value = self.parse_value("")
        self.skip_ws()
        if self.i != self.length:
            self.error("unexpected trailing content")
        return value, self.positions

    def parse_value(self, pointer: str) -> Any:
        self.skip_ws()
        if self.i >= self.length:
            self.error("unexpected end of input")
        self.positions[pointer] = self.line
        ch = self.text[self.i]
        if ch == "{":
            return self.parse_object(pointer)
        if ch == "[":
            return self.parse_array(pointer)
        if ch == '"':
            return self.parse_string()
        if self.text.startswith("true", self.i):
            self.i += 4
            return True
        if self.text.startswith("false", self.i):
            self.i += 5
            return False
        if self.text.startswith("null", self.i):
            self.i += 4
            return None
        m = _NUMBER_RE.match(self.text, self.i)
        if not m or m.end() == self.i:
            self.error("invalid value")
        raw = m.group(0)
        self.i = m.end()
        try:
            if any(c in raw for c in ".eE"):
                return float(raw)
            return int(raw)
        except ValueError:
            self.error("invalid number")

    def parse_string(self) -> str:
        start = self.i
        self.i += 1
        while self.i < self.length:
            ch = self.text[self.i]
            if ch == "\\":
                self.i += 2
                continue
            if ch == '"':
                self.i += 1
                raw = self.text[start:self.i]
                try:
                    return json.loads(raw)
                except Exception:
                    self.error("invalid string")
            if ch == "\n":
                self.error("newline in string")
            self.i += 1
        self.error("unterminated string")

    def parse_object(self, pointer: str) -> dict:
        self.i += 1  # {
        result: dict[str, Any] = {}
        self.skip_ws()
        if self.i < self.length and self.text[self.i] == "}":
            self.i += 1
            return result
        while True:
            self.skip_ws()
            if self.i >= self.length or self.text[self.i] != '"':
                self.error("expected object key")
            key_line = self.line
            key = self.parse_string()
            self.skip_ws()
            if self.i >= self.length or self.text[self.i] != ":":
                self.error("expected ':'")
            self.i += 1
            child = pointer + "/" + escape_pointer_token(key)
            result[key] = self.parse_value(child)
            # Match the provided jsonpos contract: an object value's pointer
            # line is the line of its key.
            self.positions[child] = key_line
            self.skip_ws()
            if self.i >= self.length:
                self.error("unterminated object")
            ch = self.text[self.i]
            if ch == ",":
                self.i += 1
                continue
            if ch == "}":
                self.i += 1
                return result
            self.error("expected ',' or '}'")

    def parse_array(self, pointer: str) -> list:
        self.i += 1  # [
        result: list[Any] = []
        self.skip_ws()
        if self.i < self.length and self.text[self.i] == "]":
            self.i += 1
            return result
        index = 0
        while True:
            child = pointer + "/" + str(index)
            result.append(self.parse_value(child))
            index += 1
            self.skip_ws()
            if self.i >= self.length:
                self.error("unterminated array")
            ch = self.text[self.i]
            if ch == ",":
                self.i += 1
                continue
            if ch == "]":
                self.i += 1
                return result
            self.error("expected ',' or ']'")


def parse_json_with_positions(text: str) -> tuple[Any, dict[str, int]]:
    return _Parser(text).parse()


def parse_with_lines(text: str) -> tuple[Any, dict[str, int]]:
    """Compatibility alias matching the supplied jsonpos API."""
    return parse_json_with_positions(text)


def json_positions(text: str) -> dict[str, int]:
    return parse_json_with_positions(text)[1]
