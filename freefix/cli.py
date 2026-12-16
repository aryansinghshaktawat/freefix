"""Command-line entry point for freefix."""
from __future__ import annotations

import argparse
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, engine, report
from .account import ExportError, parse_iso_datetime
from .config import MAX_FILE_BYTES, SEVERITY_WEIGHT
from .safety import (
    install_redacting_logging,
    leak_gate,
    redact_text,
)
from .suppress import SuppressError

SEVERITY_COLORS = {
    "critical": "\033[31m",
    "high": "\033[33m",
    "medium": "\033[35m",
    "low": "\033[36m",
}
RESET = "\033[0m"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="freefix",
        description="Find free security fixes in a repository and an AWS account export.",
    )
    parser.add_argument("--version", action="version", version=f"freefix {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a repository")
    scan.add_argument("repo", help="repository directory to scan")
    scan.add_argument("--account", default=None, help="AWS account export JSON")
    scan.add_argument("--ignore", default=None, help="suppression file (ignore.yml)")
    scan.add_argument("--out", default="./freefix-out", help="output directory")
    scan.add_argument(
        "--exclude",
        action="append",
        nargs="+",
        default=None,
        metavar="GLOB",
        help="git-ignore-style glob of repo-relative paths to exclude",
    )
    scan.add_argument("--now", default=None, help="ISO 8601 timestamp for deterministic scans")
    scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="exit 1 when an active finding is at or above this severity",
    )
    scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=MAX_FILE_BYTES,
        help="skip files larger than this many bytes",
    )
    scan.add_argument("--debug", action="store_true", help="show a redacted traceback on internal error")

    patch = sub.add_parser("patch", help="print a finding's real patch (requires --reveal)")
    patch.add_argument("finding_id", help="finding id, e.g. FF-SEC-1a2b3c4d")
    patch.add_argument("repo", nargs="?", default=".", help="repository directory")
    patch.add_argument("--account", default=None, help="AWS account export JSON")
    patch.add_argument("--ignore", default=None, help="suppression file (ignore.yml)")
    patch.add_argument("--exclude", action="append", nargs="+", default=None, metavar="GLOB")
    patch.add_argument("--now", default=None)
    patch.add_argument("--max-file-bytes", type=int, default=MAX_FILE_BYTES)
    patch.add_argument("--reveal", action="store_true", help="required: reveal secret-bearing patch")
    patch.add_argument("--debug", action="store_true")
    return parser


def _flatten_excludes(raw: list[list[str]] | None) -> list[str]:
    if not raw:
        return []
    return [item for group in raw for item in group]


def _validate_common(
    repo: str,
    account: str | None,
    ignore: str | None,
    max_file_bytes: int,
) -> str | None:
    repo_path = Path(repo)
    if not repo_path.exists() or not repo_path.is_dir():
        return f"repo path is not a directory: {repo}"
    if account is not None:
        account_path = Path(account)
        if not account_path.exists() or not account_path.is_file():
            return f"account export not found: {account}"
    if ignore is not None:
        ignore_path = Path(ignore)
        if not ignore_path.exists() or not ignore_path.is_file():
            return f"ignore file not found: {ignore}"
    if max_file_bytes <= 0:
        return "--max-file-bytes must be positive"
    return None


def _format_summary(result: engine.ScanResult, paths: list[Path]) -> str:
    use_color = bool(getattr(sys.stdout, "isatty", lambda: False)())
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in result.active:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    lines: list[str] = []
    lines.append(f"freefix scan complete: repo={redact_text(result.repo_name)}")
    lines.append(
        "Active findings: "
        f"{len(result.active)} "
        f"(critical: {counts['critical']}, high: {counts['high']}, "
        f"medium: {counts['medium']}, low: {counts['low']})"
    )
    lines.append(
        f"Suppressed: {len(result.suppressed)} | "
        f"stale suppressions: {len(result.stale)} | "
        f"expired suppressions: {len(result.expired)}"
    )
    lines.append("Top findings:")
    if not result.active:
        lines.append("  (none)")
    else:
        for finding in result.active[:3]:
            sev = finding.severity
            label = sev
            if use_color:
                label = f"{SEVERITY_COLORS.get(sev, '')}{sev}{RESET}"
            loc = finding.location
            where = (
                f"{loc.path}:{loc.line}"
                if loc.kind == "file" and loc.line is not None
                else f"{loc.path} {loc.field or ''}".strip()
            )
            lines.append(
                f"  {finding.rank}. [{label}] {redact_text(finding.title)} "
                f"({finding.id}) [{redact_text(where)}]"
            )
    lines.append("Outputs:")
    for path in paths:
        lines.append(f"  {path}")
    return "\n".join(lines) + "\n"


def _run_scan(args: argparse.Namespace) -> int:
    error = _validate_common(args.repo, args.account, args.ignore, args.max_file_bytes)
    if error:
        print(f"freefix: error: {error}", file=sys.stderr)
        return 2
    out = Path(args.out)
    if out.exists() and not out.is_dir():
        print(f"freefix: error: output path is not a directory: {args.out}", file=sys.stderr)
        return 2
    provided_now: datetime | None = None
    if args.now is not None:
        try:
            provided_now = parse_iso_datetime(args.now)
        except Exception:
            print(
                "freefix: error: --now must be an ISO 8601 timestamp",
                file=sys.stderr,
            )
            return 2
    scanned_at = provided_now or datetime.now(timezone.utc)
    result = engine.run_scan(
        Path(args.repo),
        account_path=Path(args.account) if args.account else None,
        ignore_path=Path(args.ignore) if args.ignore else None,
        excludes=_flatten_excludes(args.exclude),
        now=provided_now,
        scanned_at=scanned_at,
        max_file_bytes=args.max_file_bytes,
    )
    paths = report.write_all(result, out)
    summary_text = _format_summary(result, paths)
    try:
        leak_gate(paths, summary_text)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 3
    sys.stdout.write(summary_text)
    if args.fail_on is not None:
        threshold = SEVERITY_WEIGHT[args.fail_on]
        for finding in result.active:
            if SEVERITY_WEIGHT.get(finding.severity, 0) >= threshold:
                return 1
    return 0


def _run_patch(args: argparse.Namespace) -> int:
    if not args.reveal:
        print("freefix: error: patch requires --reveal", file=sys.stderr)
        return 2
    error = _validate_common(args.repo, args.account, args.ignore, args.max_file_bytes)
    if error:
        print(f"freefix: error: {error}", file=sys.stderr)
        return 2
    provided_now: datetime | None = None
    if args.now is not None:
        try:
            provided_now = parse_iso_datetime(args.now)
        except Exception:
            print("freefix: error: --now must be an ISO 8601 timestamp", file=sys.stderr)
            return 2
    result = engine.run_scan(
        Path(args.repo),
        account_path=Path(args.account) if args.account else None,
        ignore_path=Path(args.ignore) if args.ignore else None,
        excludes=_flatten_excludes(args.exclude),
        now=provided_now,
        scanned_at=provided_now or datetime.now(timezone.utc),
        max_file_bytes=args.max_file_bytes,
    )
    target = None
    for finding in result.active + result.suppressed:
        if finding.id == args.finding_id:
            target = finding
            break
    if target is None:
        print(f"freefix: finding not found: {args.finding_id}", file=sys.stderr)
        return 2
    fix = target.fix
    raw_diff = getattr(fix, "_raw_diff", None)
    if not raw_diff:
        raw_diff = fix.diff
    if not raw_diff:
        print(
            f"freefix: finding {args.finding_id} has no diff patch (use its commands)",
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(raw_diff)
    if not raw_diff.endswith("\n"):
        sys.stdout.write("\n")
    print(
        "WARNING: output contains a live secret; pipe straight into git apply.",
        file=sys.stderr,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    install_redacting_logging()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 2
    debug = bool(getattr(args, "debug", False))
    if argv is None:
        from .safety import install_excepthook

        install_excepthook(debug)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "patch":
            return _run_patch(args)
        print("freefix: error: no command", file=sys.stderr)
        return 2
    except ExportError as exc:
        print(f"freefix: invalid export: {redact_text(str(exc))}", file=sys.stderr)
        return 2
    except SuppressError as exc:
        print(f"freefix: invalid ignore file: {redact_text(str(exc))}", file=sys.stderr)
        return 2
    except Exception as exc:
        if debug:
            sys.stderr.write(redact_text(traceback.format_exc()))
        print(
            f"freefix: internal error {type(exc).__name__}: {redact_text(str(exc))}",
            file=sys.stderr,
        )
        return 4
