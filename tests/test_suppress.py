"""Suppression parser, validation, expiry and stale handling."""
from __future__ import annotations

import json
from pathlib import Path

from freefix import cli
from tests.conftest import ACCOUNT, FIXTURE_REPO


def _run(tmp_path, ignore_path, name="out"):
    out = tmp_path / name
    code = cli.main(
        [
            "scan",
            str(FIXTURE_REPO),
            "--account",
            str(ACCOUNT),
            "--ignore",
            str(ignore_path),
            "--out",
            str(out),
        ]
    )
    data = (
        json.loads((out / "findings.json").read_text(encoding="utf-8"))
        if (out / "findings.json").exists()
        else {}
    )
    return code, data, out


def test_missing_reason_exits_2_with_line(tmp_path, capsys):
    ignore = tmp_path / "bad.yml"
    ignore.write_text(
        "ignore:\n  - id: FF-DEP-12345678\n    owner: aryan\n", encoding="utf-8"
    )
    out = tmp_path / "out"
    code = cli.main(
        [
            "scan",
            str(FIXTURE_REPO),
            "--account",
            str(ACCOUNT),
            "--ignore",
            str(ignore),
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "line 2" in captured.err
    assert not (out / "findings.json").exists()


def test_tab_indentation_exits_2(tmp_path, capsys):
    ignore = tmp_path / "tabs.yml"
    ignore.write_text(
        "ignore:\n\t- id: FF-DEP-12345678\n\t  reason: \"long enough reason\"\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    code = cli.main(
        [
            "scan",
            str(FIXTURE_REPO),
            "--account",
            str(ACCOUNT),
            "--ignore",
            str(ignore),
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "line 2" in captured.err


def _active_id(tmp_path):
    empty = tmp_path / "empty.yml"
    empty.write_text("ignore: []\n", encoding="utf-8")
    code, data, _ = _run(tmp_path, empty, "base")
    assert code == 0
    finding = next(f for f in data["findings"] if f["rule"] == "SEC-BEARER")
    return finding["id"]


def test_valid_suppression_appears_everywhere(tmp_path):
    fid = _active_id(tmp_path)
    reason = "token rotation is scheduled for the next deployment window"
    ignore = tmp_path / "ignore.yml"
    ignore.write_text(
        "ignore:\n"
        f"  - id: {fid}\n"
        f'    reason: "{reason}"\n'
        "    owner: aryan\n"
        "    expires: 2030-01-01\n",
        encoding="utf-8",
    )
    code, data, out = _run(tmp_path, ignore, "suppressed")
    assert code == 0
    assert any(f["id"] == fid for f in data["suppressed"])
    assert any(
        f["suppression"]["reason"] == reason for f in data["suppressed"]
    )
    for name in ("findings.json", "findings.csv", "report.html"):
        assert reason in (out / name).read_text(encoding="utf-8")


def test_expired_suppression_is_not_applied(tmp_path):
    fid = _active_id(tmp_path)
    ignore = tmp_path / "ignore.yml"
    ignore.write_text(
        "ignore:\n"
        f"  - id: {fid}\n"
        '    reason: "this suppression is past its expiry date"\n'
        "    expires: 2020-01-01\n",
        encoding="utf-8",
    )
    code, data, out = _run(tmp_path, ignore, "expired")
    assert code == 0
    assert any(f["id"] == fid for f in data["findings"])
    assert any(e["id"] == fid for e in data["expired_suppressions"])
    item = next(f for f in data["findings"] if f["id"] == fid)
    assert "suppression expired 2020-01-01" in item["fix"]["note"]
    for name in ("findings.json", "findings.csv", "report.html"):
        assert "2020-01-01" in (out / name).read_text(encoding="utf-8")


def test_stale_suppression(tmp_path):
    stale_id = "FF-DEP-00000000"
    ignore = tmp_path / "ignore.yml"
    ignore.write_text(
        "ignore:\n"
        f"  - id: {stale_id}\n"
        '    reason: "this id does not match any current finding"\n',
        encoding="utf-8",
    )
    code, data, out = _run(tmp_path, ignore, "stale")
    assert code == 0
    assert data["stale_suppressions"] == [stale_id]
    for name in ("findings.json", "findings.csv", "report.html"):
        assert stale_id in (out / name).read_text(encoding="utf-8")
