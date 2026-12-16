"""No-leak tests, including forced error paths."""
from __future__ import annotations

import json
import os
import stat

from freefix import cli
from freefix.detectors import DETECTOR_BY_NAME
from tests.conftest import (
    ACCOUNT,
    FIXTURE_REPO,
    FIXTURE_ROOT,
    FIXTURE_SECRETS,
    IGNORE,
)


def _assert_clean(text: str):
    for secret in FIXTURE_SECRETS:
        assert secret not in text


def test_no_leak_in_outputs_or_console(run_scan, capsys):
    data = run_scan()
    captured = capsys.readouterr()
    _assert_clean(captured.out)
    _assert_clean(captured.err)
    out_dir = data["_out_dir"]
    from pathlib import Path

    for path in Path(out_dir).iterdir():
        if path.is_file():
            _assert_clean(path.read_text(encoding="utf-8", errors="replace"))


def test_corrupt_export_does_not_leak(tmp_path, capsys):
    secret = FIXTURE_SECRETS[0]
    bad = tmp_path / "bad-export.json"
    bad.write_text('{"schema_version": 1, "leak": "' + secret, encoding="utf-8")
    out = tmp_path / "out"
    code = cli.main(
        [
            "scan",
            str(FIXTURE_REPO),
            "--account",
            str(bad),
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    _assert_clean(captured.out + captured.err)


def test_unreadable_file_does_not_leak(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = FIXTURE_SECRETS[0]
    target = repo / "locked.py"
    target.write_text(f'KEY = "{secret}"\n', encoding="utf-8")
    os.chmod(target, 0)
    try:
        out = tmp_path / "out"
        code = cli.main(["scan", str(repo), "--out", str(out)])
        captured = capsys.readouterr()
        assert code == 0
        _assert_clean(captured.out + captured.err)
        if (out / "findings.json").exists():
            _assert_clean((out / "findings.json").read_text(encoding="utf-8"))
    finally:
        os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)


def test_detector_exception_does_not_leak(monkeypatch, tmp_path, capsys):
    secret = FIXTURE_SECRETS[4]

    def exploding_run(self, ctx):
        raise ValueError(secret)

    detector = DETECTOR_BY_NAME["hardcoded_secrets"]
    monkeypatch.setattr(type(detector), "run", exploding_run)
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
    assert code == 0
    _assert_clean(captured.out + captured.err)
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert data["stats"]["detector_errors"].get("hardcoded_secrets") == "ValueError"
    for path in out.iterdir():
        if path.is_file():
            _assert_clean(path.read_text(encoding="utf-8", errors="replace"))
