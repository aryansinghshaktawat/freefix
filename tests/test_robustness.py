"""Robustness: huge files, partial scan, binaries, symlink loops, non-UTF-8, long lines."""
from __future__ import annotations

import json
import os
import time

from freefix import cli


def test_robustness(tmp_path):
    repo = tmp_path / "robust"
    repo.mkdir()
    key_line = 'KEY = "AKIA' + "Z" * 16 + '"\n'
    fill = "x" * 99 + "\n"
    target_size = 5 * 1024 * 1024
    content = key_line
    while len(content) < target_size:
        content += fill
    (repo / "big.txt").write_text(content, encoding="utf-8")
    (repo / "huge.txt").write_bytes(b"a\n" * 13_000_000)  # 26 MB, skipped
    (repo / "binary.dat").write_bytes(b"\x01\x02\x00\x03" * 1000)
    (repo / "weird.txt").write_bytes(b"\xff\xfehello world\n")
    (repo / "longline.txt").write_text("a" * 100_000 + "\n", encoding="utf-8")
    loop = repo / "loop"
    try:
        os.symlink(str(repo), str(loop))
    except (OSError, NotImplementedError):
        pass
    out = tmp_path / "out"
    started = time.monotonic()
    code = cli.main(["scan", str(repo), "--out", str(out)])
    elapsed = time.monotonic() - started
    assert code == 0
    assert elapsed < 10.0
    assert (out / "findings.json").is_file()
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert "big.txt" in data["stats"]["partially_scanned"]
    assert "huge.txt" in data["stats"]["skipped_large"]
    assert "binary.dat" in data["stats"]["skipped_binary"]
    assert any(
        f["rule"] == "SEC-AWS-ID" and f["location"]["path"] == "big.txt"
        for f in data["findings"]
    )
    if loop.exists() or loop.is_symlink():
        assert any("loop" in item for item in data["stats"]["skipped_symlink"])
