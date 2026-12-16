"""Regression tests from sampling deliberately vulnerable public repos."""
from __future__ import annotations

import json

from freefix import cli

PEM_HEADER = "-----BEGIN PRIVATE KEY-----"
PEM_END = "-----END PRIVATE KEY-----"


def test_header_only_pem_literal_is_not_flagged(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Armour.java").write_text(
        f'privateKey = privateKey.replace("{PEM_HEADER}", "");\n'
        f'privateKey = privateKey.replace("{PEM_END}", "");\n',
        encoding="utf-8",
    )
    out = tmp_path / "out"
    assert cli.main(["scan", str(repo), "--out", str(out)]) == 0
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert not [f for f in data["findings"] if f["rule"] == "SEC-PEM"]


def test_real_pem_block_is_still_flagged(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "key.pem").write_text(
        f"{PEM_HEADER}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDIO3ji\n{PEM_END}\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    assert cli.main(["scan", str(repo), "--out", str(out)]) == 0
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert any(f["rule"] == "SEC-PEM" for f in data["findings"])
