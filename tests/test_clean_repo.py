"""Clean repository test."""
from __future__ import annotations

import json

from freefix import cli


def test_clean_repo(tmp_path):
    repo = tmp_path / "clean-repo"
    repo.mkdir()
    (repo / "main.py").write_text(
        '"""A tiny clean module."""\n\n\ndef main():\n    print("hello")\n',
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("pytest==8.3.3\n", encoding="utf-8")
    (repo / "poetry.lock").write_text(
        '[[package]]\nname = "pytest"\nversion = "8.3.3"\n', encoding="utf-8"
    )
    out = tmp_path / "out"
    code = cli.main(["scan", str(repo), "--out", str(out)])
    assert code == 0
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert data["summary"]["active"] == 0
    assert data["findings"] == []
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "No findings" in html
