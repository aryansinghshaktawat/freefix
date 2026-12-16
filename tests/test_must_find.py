"""Must-find cases for the fixture."""
from __future__ import annotations

import pytest

from tests.conftest import ACCOUNT, FIXTURE_REPO, line_of


def _find(data, rule):
    matches = [
        f
        for f in data["findings"] + data["suppressed"]
        if f["rule"] == rule
    ]
    assert matches, f"missing finding with rule {rule}"
    return matches


def test_aws_key_id(run_scan):
    data = run_scan()
    finding = _find(data, "SEC-AWS-ID")[0]
    assert finding["location"]["path"] == "config/settings.py"
    assert finding["location"]["line"] == line_of(
        FIXTURE_REPO / "config/settings.py", '"access_key_id": "AKIA'
    )


def test_aws_secret(run_scan):
    data = run_scan()
    finding = _find(data, "SEC-AWS-SECRET")[0]
    assert finding["location"]["path"] == "config/settings.py"
    assert finding["location"]["line"] == line_of(
        FIXTURE_REPO / "config/settings.py", "secret_access_key"
    )


def test_env_database_url(run_scan):
    data = run_scan()
    finding = _find(data, "CRED-ENV-COMMITTED")[0]
    assert finding["location"]["path"] == ".env"
    assert finding["location"]["line"] == line_of(
        FIXTURE_REPO / ".env", "DATABASE_URL=postgres"
    )


def test_unpinned_requirements(run_scan):
    data = run_scan()
    finding = _find(data, "DEP-PY-UNPINNED")[0]
    assert finding["location"]["path"] == "requirements.txt"
    assert finding["location"]["line"] == line_of(
        FIXTURE_REPO / "requirements.txt", "flask>="
    )


def test_public_bucket_and_root_mfa(run_scan):
    data = run_scan()
    policy_finding = _find(data, "STO-POLICY-WILDCARD")[0]
    assert policy_finding["location"]["path"] == "aws-account.json"
    assert policy_finding["location"]["field"] == "/buckets/0/policy/Statement/0"
    assert policy_finding["location"]["line"] == line_of(
        ACCOUNT, '"Sid": "PublicRead"'
    ) - 1
    mfa = _find(data, "ACC-ROOT-MFA")[0]
    assert mfa["location"]["path"] == "aws-account.json"
    assert mfa["location"]["field"] == "/root/mfa_enabled"
    assert mfa["location"]["line"] == line_of(ACCOUNT, '"mfa_enabled": false')


def test_old_key(run_scan):
    data = run_scan()
    finding = _find(data, "ACC-KEY-OLD")[0]
    assert finding["location"]["path"] == "aws-account.json"
    assert finding["location"]["field"] == "/access_keys/0"
    assert "deploy-bot" in finding["evidence"]
    assert "400 days old" in finding["evidence"]


def test_debug_true_in_production(run_scan):
    data = run_scan()
    finding = _find(data, "DBG-PY-DEBUG")[0]
    assert finding["location"]["path"] == "config/production.py"
    assert finding["location"]["line"] == line_of(
        FIXTURE_REPO / "config/production.py", "DEBUG = True"
    )
