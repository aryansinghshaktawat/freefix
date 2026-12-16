"""Diff application tests using git apply --check."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from freefix import cli
from tests.conftest import (
    ACCOUNT,
    FIXTURE_REPO,
    FIXTURE_ROOT,
    IGNORE,
    PROJECT_ROOT,
)


def _sha_tree(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            result[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="git is not installed"
)


def test_diffs_apply_and_fixture_unchanged(tmp_path):
    before = _sha_tree(FIXTURE_ROOT)
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE_REPO, repo)
    account_dir = tmp_path / "export"
    account_dir.mkdir()
    account = account_dir / "aws-account.json"
    shutil.copy(ACCOUNT, account)
    ignore = tmp_path / "ignore.yml"
    shutil.copy(IGNORE, ignore)
    for directory in (repo, account_dir):
        subprocess.run(["git", "init", "-q"], cwd=directory, check=True)

    out = tmp_path / "out"
    code = cli.main(
        [
            "scan",
            str(repo),
            "--account",
            str(account),
            "--ignore",
            str(ignore),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    checked = 0
    for finding in data["findings"]:
        fix = finding["fix"]
        if not fix["applies"]:
            continue
        assert fix["diff"]
        root = repo if fix["apply_root"] == "repo" else account_dir
        patch = tmp_path / f"patch-{checked}.diff"
        patch.write_text(fix["diff"], encoding="utf-8")
        result = subprocess.run(
            ["git", "apply", "--check", str(patch)],
            cwd=root,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, (finding["rule"], result.stderr)
        checked += 1
    assert checked >= 5

    # fixes.patch applies where both repo files and the export are present.
    combined = tmp_path / "combined"
    shutil.copytree(FIXTURE_REPO, combined)
    shutil.copy(ACCOUNT, combined / "aws-account.json")
    subprocess.run(["git", "init", "-q"], cwd=combined, check=True)
    combined_check = subprocess.run(
        ["git", "apply", "--check", str(out / "fixes.patch")],
        cwd=combined,
        capture_output=True,
        text=True,
    )
    assert combined_check.returncode == 0, combined_check.stderr

    # A secret-bearing patch revealed on stdout applies cleanly.
    secret_finding = next(
        f for f in data["findings"] if f["rule"] == "SEC-AWS-ID"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "freefix",
            "patch",
            secret_finding["id"],
            str(repo),
            "--account",
            str(account),
            "--ignore",
            str(ignore),
            "--reveal",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr.decode()
    assert b"WARNING" in proc.stderr
    apply_check = subprocess.run(
        ["git", "apply", "--check", "-"],
        cwd=repo,
        input=proc.stdout,
        capture_output=True,
    )
    assert apply_check.returncode == 0, apply_check.stderr.decode()

    after = _sha_tree(FIXTURE_ROOT)
    assert before == after
