"""CLI acceptance test."""
from __future__ import annotations

import csv
import json

from freefix import cli
from tests.conftest import ACCOUNT, FIXTURE_REPO, IGNORE


def test_one_command_outputs(tmp_path):
    out = tmp_path / "out"
    code = cli.main(
        [
            "scan",
            str(FIXTURE_REPO),
            "--account",
            str(ACCOUNT),
            "--ignore",
            str(IGNORE),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    assert (out / "report.html").is_file()
    assert (out / "findings.json").is_file()
    assert (out / "findings.csv").is_file()
    assert (out / "fixes.patch").is_file()
    html = (out / "report.html").read_text(encoding="utf-8")
    assert html.count('class="card"') <= 10
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert data["tool"]["name"] == "freefix"
    with open(out / "findings.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    assert rows[0]["id"] == data["findings"][0]["id"]
