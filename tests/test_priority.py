"""Prioritisation and ordering tests."""
from __future__ import annotations


def test_top_three_and_stability(run_scan, tmp_path):
    first = run_scan(out_dir=tmp_path / "one")
    second = run_scan(out_dir=tmp_path / "two")
    findings = first["findings"]
    assert findings[0]["rule"] == "STO-POLICY-WILDCARD"
    assert findings[0]["score"] == 48
    top_three_rules = [f["rule"] for f in findings[:3]]
    assert "DBG-PY-DEBUG" in top_three_rules
    assert "DBG-STACKTRACE" in top_three_rules
    assert [f["id"] for f in findings] == [f["id"] for f in second["findings"]]
    scores = [f["score"] for f in findings]
    assert scores == sorted(scores, reverse=True)
