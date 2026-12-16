"""Gitignore subset matcher tests (ten pattern cases)."""
from __future__ import annotations

import pytest

from freefix.gitignore import GitignoreMatcher


def _matcher(tmp_path, text, base=""):
    directory = tmp_path / base if base else tmp_path
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ".gitignore").write_text(text, encoding="utf-8")
    return GitignoreMatcher(tmp_path)


def test_simple_glob(tmp_path):
    m = _matcher(tmp_path, "*.log\n")
    assert m.is_ignored("app.log")
    assert m.is_ignored("sub/app.log")
    assert not m.is_ignored("app.txt")


def test_negation_last_match_wins(tmp_path):
    m = _matcher(tmp_path, "*.log\n!important.log\n")
    assert m.is_ignored("app.log")
    assert m.is_ignored("sub/app.log")
    assert not m.is_ignored("important.log")


def test_leading_slash_anchors_to_root(tmp_path):
    m = _matcher(tmp_path, "/build\n")
    assert m.is_ignored("build")
    assert not m.is_ignored("sub/build")


def test_trailing_slash_is_directory_only(tmp_path):
    m = _matcher(tmp_path, "build/\n")
    assert m.is_ignored("build", is_dir=True)
    assert m.is_ignored("build/out.txt")
    assert m.is_ignored("sub/build/out.txt")
    assert not m.is_ignored("build", is_dir=False)


def test_double_star_prefix(tmp_path):
    m = _matcher(tmp_path, "**/temp\n")
    assert m.is_ignored("temp")
    assert m.is_ignored("a/temp")
    assert m.is_ignored("a/b/temp")


def test_double_star_suffix(tmp_path):
    m = _matcher(tmp_path, "logs/**\n")
    assert m.is_ignored("logs/a.txt")
    assert m.is_ignored("logs/deep/a.txt")
    assert not m.is_ignored("other/logs/a.txt")


def test_question_mark(tmp_path):
    m = _matcher(tmp_path, "doc?\n")
    assert m.is_ignored("doc1")
    assert not m.is_ignored("doc10")


def test_character_class(tmp_path):
    m = _matcher(tmp_path, "[ab].txt\n")
    assert m.is_ignored("a.txt")
    assert m.is_ignored("b.txt")
    assert not m.is_ignored("c.txt")


def test_middle_slash_anchors_to_gitignore_dir(tmp_path):
    m = _matcher(tmp_path, "config/*.yml\n")
    assert m.is_ignored("config/app.yml")
    assert not m.is_ignored("x/config/app.yml")


def test_nested_gitignore(tmp_path):
    _matcher(tmp_path, "*.log\n")
    m = _matcher(tmp_path, "*.tmp\n!keep.tmp\n", base="sub")
    assert m.is_ignored("sub/x.tmp")
    assert not m.is_ignored("sub/keep.tmp")
    assert not m.is_ignored("x.tmp")
    assert m.is_ignored("root.log")


def test_provided_api_patterns():
    from freefix.gitignore import is_ignored, parse_gitignore

    rules = parse_gitignore(".env\n")
    assert is_ignored(".env", False, rules)
    assert is_ignored("app/.env", False, rules)
    assert not is_ignored("example.env", False, rules)
    rules = parse_gitignore("/.env\n")
    assert is_ignored(".env", False, rules)
    assert not is_ignored("app/.env", False, rules)
    rules = parse_gitignore("*.pyc\n")
    assert is_ignored("a/b/c.pyc", False, rules)
    rules = parse_gitignore("build/\n")
    assert is_ignored("build/x.js", False, rules)
    assert not is_ignored("build", False, rules)
    rules = parse_gitignore("docs/**/*.md\n")
    assert is_ignored("docs/a/b/c.md", False, rules)
    rules = parse_gitignore("*.env\n!keep.env\n")
    assert is_ignored("secret.env", False, rules)
    assert not is_ignored("keep.env", False, rules)
    rules = parse_gitignore("[Dd]ebug.log\n")
    assert is_ignored("Debug.log", False, rules)
    assert is_ignored("debug.log", False, rules)
    rules = parse_gitignore("foo?.txt\n")
    assert is_ignored("foo1.txt", False, rules)
    assert not is_ignored("foo12.txt", False, rules)
    rules = parse_gitignore(".env\n", base="frontend")
    assert is_ignored("frontend/.env", False, rules)
    assert not is_ignored(".env", False, rules)
