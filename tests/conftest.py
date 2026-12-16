"""Shared pytest fixtures and fixture constants."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from freefix import cli

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_ROOT = PROJECT_ROOT / "fixture"
FIXTURE_REPO = FIXTURE_ROOT / "broken-repo"
ACCOUNT = FIXTURE_ROOT / "aws-account.json"
IGNORE = FIXTURE_ROOT / "ignore.yml"

# Every raw credential-looking value invented for the fixture.
FIXTURE_SECRETS = [
    "AKIAQ7X2M4R9TZ3LBN6P",
    "wJ8kQz3Rm/9TxVb2LpN7cYh4Fs1DgK6eUa0WqXo5",
    "Xr7pLq92vNs4TbW8",
    "k3Jx9QmW2vRt7LpZ8nBc4Yh6Fd1Gs5Ae",
    "9fK2xQ7LmZ4tR8vN1bW6yH3cJ5sD0gPq",
    "AKIAR4N8W2KD5TQ7MXB3",
    "AKIAM6P3J9VX2HC8LQT4",
    "AKIAZ3FAKE0TEST1EXMP",
    "postgres://orders_app:Xr7pLq92vNs4TbW8@db.internal:5432/orders",
]
_pem_fixture = FIXTURE_REPO / "deploy" / "legacy_deploy_key.pem"
if _pem_fixture.is_file():
    for _line in _pem_fixture.read_text(encoding="utf-8").splitlines():
        if _line.strip() and not _line.startswith("-----"):
            FIXTURE_SECRETS.append(_line.strip())


def line_of(path: Path | str, substring: str) -> int:
    p = Path(path)
    if not p.is_absolute():
        for base in (FIXTURE_REPO, FIXTURE_ROOT, PROJECT_ROOT):
            candidate = base / p
            if candidate.exists():
                p = candidate
                break
    for index, line in enumerate(
        p.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
    ):
        if substring in line:
            return index
    raise AssertionError(f"substring {substring!r} not found in {p}")


@pytest.fixture
def run_scan(tmp_path):
    def _run(
        out_dir: Path | str | None = None,
        *,
        repo: Path | str = FIXTURE_REPO,
        account: Path | str | None = ACCOUNT,
        ignore: Path | str | None = IGNORE,
        extra_args: list[str] | None = None,
    ) -> dict:
        out = Path(out_dir) if out_dir is not None else tmp_path / "out"
        args = ["scan", str(repo)]
        if account is not None:
            args += ["--account", str(account)]
        if ignore is not None:
            args += ["--ignore", str(ignore)]
        args += ["--out", str(out)]
        if extra_args:
            args += list(extra_args)
        code = cli.main(args)
        json_path = out / "findings.json"
        data = json.loads(json_path.read_text(encoding="utf-8")) if json_path.exists() else {}
        data["_exit_code"] = code
        data["_out_dir"] = str(out)
        return data

    return _run
