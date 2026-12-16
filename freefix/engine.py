"""Scan engine: walk, detect, deduplicate, score, suppress, build combined patch."""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .account import AccountExport, ExportError, load_export, parse_iso_datetime
from .config import MAX_FILE_BYTES
from .detectors import DETECTOR_BY_NAME
from .detectors.base import ScanContext
from .diffs import build_diff
from .gitignore import GitignoreMatcher
from .ids import make_finding_id
from .model import Finding, ScanStats
from .priority import ORDERING_RULE, rank_findings
from .safety import clear_registry
from .suppress import SuppressionRule, apply_suppressions, load_suppressions
from .textfile import from_text
from .walker import walk_repo

DETECTOR_RUN_ORDER = [
    "committed_creds",
    "hardcoded_secrets",
    "unpinned_deps",
    "public_storage",
    "account_basics",
    "debug_in_prod",
]


@dataclass
class ScanResult:
    repo_name: str
    account_export: str | None
    ignore_file: str | None
    scanned_at: str
    ordering_rule: str
    active: list[Finding]
    suppressed: list[Finding]
    stale: list[SuppressionRule]
    expired: list[SuppressionRule]
    stats: ScanStats
    fixes_patch: str


def _format_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dedup(findings: list[Finding]) -> list[Finding]:
    groups: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    for finding in findings:
        loc = finding.location
        key: tuple = (loc.path, loc.line, loc.field)
        # NOLOCK findings are repo-level findings that intentionally sit at the
        # top of the requirements/package file; keep them distinct from a
        # same-line unpinned-dependency finding.
        if finding.rule.endswith("-NOLOCK"):
            key = key + (finding.rule,)
        if key not in groups:
            groups[key] = [finding]
            order.append(key)
        else:
            groups[key].append(finding)
    result: list[Finding] = []
    for key in order:
        group = groups[key]
        if len(group) == 1:
            result.append(group[0])
            continue
        best = group[0]
        for candidate in group[1:]:
            if candidate.score > best.score:
                best = candidate
        rules: list[str] = []
        for candidate in group:
            if candidate.rule == best.rule:
                continue
            if candidate.rule not in rules:
                rules.append(candidate.rule)
        best.also_matched = rules
        result.append(best)
    return result


def _build_combined_patch(ctx: ScanContext, active: list[Finding]) -> str:
    groups: dict[tuple[str, str, bool], list] = {}
    for finding in active:
        fix = finding.fix
        if not fix.applies or fix.diff is None:
            continue
        edits = getattr(fix, "_edits", None)
        relpath = getattr(fix, "_edit_relpath", None)
        if not edits or not relpath:
            continue
        create = bool(getattr(fix, "_create", False))
        key = (fix.apply_root, relpath, create)
        groups.setdefault(key, []).extend(edits)

    pieces: list[str] = []
    for (apply_root, relpath, create), edits in sorted(
        groups.items(), key=lambda kv: (kv[0][0], kv[0][1])
    ):
        # Remove exact duplicate edits and keep deterministic order.
        unique = []
        seen = set()
        for e in edits:
            marker = (e.start, e.end, tuple(e.new_lines))
            if marker in seen:
                continue
            seen.add(marker)
            unique.append(e)
        if apply_root == "export_dir":
            tf = ctx.account_tf
        else:
            tf = ctx.files_by_path.get(relpath)
        result = build_diff(relpath, tf, unique, create=create)
        if result.contains_secret or not result.text:
            continue
        pieces.append(result.text)
    return "".join(pieces)


def run_scan(
    repo: Path,
    *,
    account_path: Path | None = None,
    ignore_path: Path | None = None,
    excludes: list[str] | tuple[str, ...] = (),
    now: datetime | None = None,
    scanned_at: datetime | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> ScanResult:
    started = time.perf_counter()
    clear_registry()
    repo = Path(repo)
    stats = ScanStats()
    files = walk_repo(repo, stats, max_file_bytes=max_file_bytes, excludes=excludes)

    account: AccountExport | None = None
    if account_path is not None:
        account = load_export(Path(account_path))

    if now is None:
        if account is not None:
            now = parse_iso_datetime(account.data["exported_at"])
        else:
            now = datetime.now(timezone.utc)
    if scanned_at is None:
        scanned_at = now
    rules = load_suppressions(Path(ignore_path) if ignore_path is not None else None)

    account_tf = (
        from_text(account.name, account.text) if account is not None else None
    )
    ctx = ScanContext(
        root=repo,
        files=files,
        files_by_path={tf.relpath: tf for tf in files},
        account=account,
        account_tf=account_tf,
        account_lines=dict(account.positions) if account is not None else {},
        gitignore=GitignoreMatcher(repo),
        now=now,
        stats=stats,
    )

    raw_findings: list[Finding] = []
    for name in DETECTOR_RUN_ORDER:
        detector = DETECTOR_BY_NAME.get(name)
        if detector is None:
            continue
        try:
            produced = detector.run(ctx)
            if produced:
                raw_findings.extend(produced)
        except Exception as exc:  # never put str(exc) anywhere
            stats.detector_errors[name] = type(exc).__name__
            continue

    deduped = _dedup(raw_findings)
    existing_ids: set[str] = set()
    for finding in deduped:
        fid = make_finding_id(
            finding.rule,
            finding.location.path,
            finding.location.field,
            finding.evidence,
            existing_ids,
        )
        existing_ids.add(fid)
        finding.id = fid
        if getattr(finding.fix, "_contains_secret", False):
            finding.fix.apply_hint = f"freefix patch {fid} --reveal | git apply"

    outcome = apply_suppressions(deduped, rules, now.date())
    active = rank_findings(outcome.active)
    suppressed = outcome.suppressed
    for finding in suppressed:
        finding.rank = None

    fixes_patch = _build_combined_patch(ctx, active)
    stats.duration_ms = int((time.perf_counter() - started) * 1000)

    return ScanResult(
        repo_name=repo.name,
        account_export=account.name if account is not None else None,
        ignore_file=Path(ignore_path).name if ignore_path is not None else None,
        scanned_at=_format_utc(scanned_at),
        ordering_rule=ORDERING_RULE,
        active=active,
        suppressed=suppressed,
        stale=outcome.stale,
        expired=outcome.expired,
        stats=stats,
        fixes_patch=fixes_patch,
    )
