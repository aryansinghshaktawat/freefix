"""Must-not-flag cases for the fixture."""
from __future__ import annotations

MUST_NOT_FLAG = {
    "tests/fixtures/fake_key.py",
    "example.env",
    "requirements-dev.txt",
}


def test_must_not_flag(run_scan):
    data = run_scan()
    for finding in data["findings"] + data["suppressed"]:
        assert finding["location"]["path"] not in MUST_NOT_FLAG
        assert finding["rule"] != "DBG-FLASK-RUN"
        if finding["rule"] == "DBG-ENV":
            assert "APP_ENV" not in finding["title"]
        if finding["location"]["path"] == "aws-account.json":
            assert "logs-internal" not in finding["evidence"]
            assert "logs-internal" not in finding["title"]
