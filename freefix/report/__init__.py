"""Report writers."""
from __future__ import annotations

from pathlib import Path

from ..engine import ScanResult
from . import csv_report, html_report, json_report


def write_all(result: ScanResult, out_dir: Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    paths.append(json_report.write_json(result, out / "findings.json"))
    paths.append(csv_report.write_csv(result, out / "findings.csv"))
    paths.append(html_report.write_html(result, out / "report.html"))
    patch_path = out / "fixes.patch"
    with open(patch_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(result.fixes_patch)
    paths.append(patch_path)
    return paths
