"""Leak gate test: a raw secret injected into an output deletes everything."""
from __future__ import annotations

from freefix import cli
from freefix.report import html_report
from tests.conftest import ACCOUNT, FIXTURE_REPO, FIXTURE_SECRETS, IGNORE


def test_leak_gate_deletes_outputs(monkeypatch, tmp_path, capsys):
    secret = FIXTURE_SECRETS[0]

    def leaky_write_html(result, path):
        path.write_text(f"<html>{secret}</html>", encoding="utf-8")
        return path

    monkeypatch.setattr(html_report, "write_html", leaky_write_html)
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
    captured = capsys.readouterr()
    assert code == 3
    assert "LEAK GATE" in captured.err
    assert "report.html" in captured.err
    assert secret not in captured.out
    assert secret not in captured.err
    assert not (out / "report.html").exists()
    assert not (out / "findings.json").exists()
    assert not (out / "findings.csv").exists()
    assert not (out / "fixes.patch").exists()
