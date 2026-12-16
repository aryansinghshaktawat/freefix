"""Self-contained HTML report writer (inline CSS, no JavaScript)."""
from __future__ import annotations

import html
from pathlib import Path

from ..config import NOT_CHECKED
from ..engine import ScanResult
from ..model import Finding
from ..safety import redact_text

CSS = """
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; background: #f4f6f8; color: #17212b;
       font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       line-height: 1.45; }
main { max-width: 1050px; margin: 0 auto; }
h1 { margin: 0 0 4px 0; font-size: 28px; }
h2 { margin: 28px 0 10px; font-size: 19px; }
h3 { margin: 0; font-size: 17px; }
h4 { margin: 10px 0 4px; font-size: 13px; text-transform: uppercase; letter-spacing: .04em; color: #55606d; }
.sub { color: #55606d; margin: 0 0 12px; }
.pills { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 4px; }
.pill { display: inline-block; border-radius: 999px; padding: 4px 11px; font-size: 13px; font-weight: 600; color: #fff; }
.sev-critical { background: #b42318; }
.sev-high { background: #d97706; }
.sev-medium { background: #6d28d9; }
.sev-low { background: #0369a1; }
.note-box { background: #e8eff7; border-left: 4px solid #356fa8; padding: 10px 14px; margin: 14px 0; border-radius: 4px; }
.clean { background: #e7f6ec; border: 1px solid #48a868; color: #14532d; padding: 18px; border-radius: 8px; font-size: 18px; font-weight: 600; margin: 18px 0; }
.card { background: #fff; border: 1px solid #d8dee6; border-radius: 8px; padding: 16px 18px; margin: 14px 0; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
.card-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.rank { background: #17212b; color: #fff; border-radius: 5px; padding: 2px 8px; font-weight: 700; font-size: 13px; }
.fid { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #55606d; }
.loc { color: #44515f; font-size: 13px; margin: 4px 0 8px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
pre { background: #0f1720; color: #e6edf3; padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; line-height: 1.45; white-space: pre; margin: 8px 0; }
pre.evidence { background: #18222d; }
pre.diff span { display: block; white-space: pre; }
pre.diff .add { color: #7ee787; }
pre.diff .del { color: #ffa198; }
pre.diff .hunk { color: #79c0ff; }
pre.diff .meta { color: #c9d1d9; font-weight: 600; }
pre.commands { background: #17212b; }
.why { margin: 8px 0; }
.badge { display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; margin: 4px 0; }
.badge-ok { background: #e7f6ec; color: #14532d; border: 1px solid #48a868; }
.badge-warn { background: #fff4e5; color: #7a3e00; border: 1px solid #d97706; }
.badge-cmd { background: #eef2f6; color: #334155; border: 1px solid #94a3b8; }
.muted { color: #55606d; font-size: 13px; }
table { border-collapse: collapse; width: 100%; background: #fff; }
th, td { border: 1px solid #d8dee6; padding: 7px 9px; text-align: left; vertical-align: top; font-size: 13px; }
th { background: #e9eef4; }
ul { margin: 8px 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
"""


def esc(value: object) -> str:
    return html.escape(redact_text(str(value)), quote=True)


def _diff_html(diff: str) -> str:
    lines = diff.splitlines()
    pieces: list[str] = []
    for line in lines:
        if line.startswith(("diff --git ", "--- ", "+++ ")):
            cls = "meta"
        elif line.startswith("@@"):
            cls = "hunk"
        elif line.startswith("+"):
            cls = "add"
        elif line.startswith("-"):
            cls = "del"
        else:
            cls = ""
        pieces.append(f'<span class="{cls}">{esc(line)}</span>')
    return "".join(pieces)


def _location_text(finding: Finding) -> str:
    loc = finding.location
    if loc.kind == "export":
        line_part = f" (line {loc.line})" if loc.line is not None else ""
        return f"export {loc.field or loc.path}{line_part}"
    if loc.line is not None:
        return f"{loc.path}:{loc.line}"
    return loc.path


def _card(finding: Finding) -> str:
    fix = finding.fix
    loc = esc(_location_text(finding))
    parts: list[str] = []
    parts.append('<article class="card">')
    parts.append('<div class="card-head">')
    if finding.rank is not None:
        parts.append(f'<span class="rank">#{finding.rank}</span>')
    parts.append(f'<span class="pill sev-{esc(finding.severity)}">{esc(finding.severity)}</span>')
    parts.append(f"<h3>{esc(finding.title)}</h3>")
    parts.append(f'<span class="fid">{esc(finding.id)}</span>')
    parts.append("</div>")
    parts.append(f'<div class="loc">{loc}</div>')
    parts.append(f'<pre class="evidence">{esc(finding.evidence)}</pre>')
    parts.append(f'<p class="why">{esc(finding.why)}</p>')
    if fix.diff:
        parts.append("<h4>Diff</h4>")
        parts.append(f'<pre class="diff">{_diff_html(fix.diff)}</pre>')
    if fix.applies:
        where = " in the export directory" if fix.apply_root == "export_dir" else ""
        parts.append(
            f'<span class="badge badge-ok">applies with git apply{where}</span>'
        )
    elif fix.apply_hint:
        parts.append(
            '<span class="badge badge-warn">masked diff; apply with: '
            f"<code>{esc(fix.apply_hint)}</code></span>"
        )
    elif fix.diff:
        parts.append('<span class="badge badge-warn">diff does not apply as written</span>')
    else:
        parts.append('<span class="badge badge-cmd">commands only</span>')
    if fix.note:
        parts.append(f'<p class="muted">Note: {esc(fix.note)}</p>')
    if fix.commands:
        parts.append("<h4>Follow-up commands</h4>")
        parts.append(f'<pre class="commands">{esc(chr(10).join(fix.commands))}</pre>')
    if finding.also_matched:
        parts.append(
            f'<p class="muted">Also matched: {esc(", ".join(finding.also_matched))}</p>'
        )
    parts.append("</article>")
    return "\n".join(parts)


def render_html(result: ScanResult) -> str:
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in result.active:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

    parts: list[str] = []
    parts.append("<!doctype html>")
    parts.append('<html lang="en">')
    parts.append("<head>")
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f"<title>freefix report — {esc(result.repo_name)}</title>")
    parts.append(f"<style>{CSS}</style>")
    parts.append("</head>")
    parts.append("<body><main>")
    parts.append("<h1>freefix report</h1>")
    parts.append(
        f'<p class="sub">Repository: <strong>{esc(result.repo_name)}</strong> '
        f'&middot; scanned {esc(result.scanned_at)}</p>'
    )
    parts.append('<div class="pills">')
    for sev in ("critical", "high", "medium", "low"):
        parts.append(
            f'<span class="pill sev-{sev}">{sev}: {by_severity.get(sev, 0)}</span>'
        )
    parts.append(
        f'<span class="pill" style="background:#475569">suppressed: {len(result.suppressed)}</span>'
    )
    parts.append("</div>")
    apply_count = sum(1 for f in result.active if f.fix.applies)
    masked_count = sum(
        1
        for f in result.active
        if (not f.fix.applies and f.fix.apply_hint and f.fix.diff)
    )
    commands_count = len(result.active) - apply_count - masked_count
    parts.append('<div class="pills fix-status">')
    parts.append(
        f'<span class="badge badge-ok">{apply_count} apply with git apply</span>'
    )
    parts.append(
        f'<span class="badge badge-warn">{masked_count} masked diff'
        f'{"" if masked_count == 1 else "s"} (use freefix patch --reveal)</span>'
    )
    parts.append(
        f'<span class="badge badge-cmd">{commands_count} commands only</span>'
    )
    parts.append("</div>")

    parts.append("<h2>How this list is ordered</h2>")
    parts.append(
        f'<div class="note-box">{esc(result.ordering_rule)}</div>'
    )

    parts.append("<h2>Findings</h2>")
    if not result.active:
        parts.append(
            '<div class="clean">No findings — the scan found no active issues.</div>'
        )
    else:
        for finding in result.active[:10]:
            parts.append(_card(finding))
        more = len(result.active) - 10
        if more > 0:
            parts.append(
                f"<p><strong>{more} more findings</strong> in findings.json / findings.csv.</p>"
            )
        else:
            parts.append(
                f"<p>All {len(result.active)} active findings are shown above; "
                "the full machine-readable list is in findings.json / findings.csv.</p>"
            )

    parts.append("<h2>Suppressed findings</h2>")
    if result.suppressed:
        parts.append(
            "<table><thead><tr><th>ID</th><th>Title</th><th>Reason</th>"
            "<th>Owner</th><th>Expires</th></tr></thead><tbody>"
        )
        for finding in result.suppressed:
            sup = finding.suppression
            parts.append(
                "<tr>"
                f"<td><code>{esc(finding.id)}</code></td>"
                f"<td>{esc(finding.title)}</td>"
                f"<td>{esc(sup.reason if sup else '')}</td>"
                f"<td>{esc(sup.owner if sup and sup.owner else '')}</td>"
                f"<td>{esc(sup.expires.isoformat() if sup and sup.expires else '')}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
    else:
        parts.append('<p class="muted">No suppressed findings.</p>')

    parts.append("<h2>Stale and expired suppressions</h2>")
    if not result.stale and not result.expired:
        parts.append('<p class="muted">None.</p>')
    else:
        parts.append("<ul>")
        for rule in result.stale:
            parts.append(
                f"<li><strong>Stale</strong> <code>{esc(rule.id)}</code> "
                f"(line {esc(rule.line)}): {esc(rule.reason)}</li>"
            )
        for rule in result.expired:
            exp = rule.expires.isoformat() if rule.expires else "unknown"
            parts.append(
                f"<li><strong>Expired</strong> <code>{esc(rule.id)}</code> "
                f"on {esc(exp)}: {esc(rule.reason)}</li>"
            )
        parts.append("</ul>")

    parts.append("<h2>Scan stats</h2>")
    stats = result.stats
    parts.append("<ul>")
    parts.append(f"<li>Files scanned: {stats.files_scanned}</li>")
    parts.append(f"<li>Duration: {stats.duration_ms} ms</li>")
    for label, items in (
        ("Partially scanned", stats.partially_scanned),
        ("Skipped binary", stats.skipped_binary),
        ("Skipped large", stats.skipped_large),
        ("Skipped symlink", stats.skipped_symlink),
    ):
        if items:
            parts.append(
                f"<li>{label}: {esc(', '.join(items))}</li>"
            )
        else:
            parts.append(f"<li>{label}: none</li>")
    if stats.read_errors:
        rendered = ", ".join(
            f"{err.get('path', '')} ({err.get('error', '')})"
            for err in stats.read_errors
        )
        parts.append(f"<li>Read errors: {esc(rendered)}</li>")
    else:
        parts.append("<li>Read errors: none</li>")
    if stats.detector_errors:
        rendered = ", ".join(
            f"{name}: {err}" for name, err in stats.detector_errors.items()
        )
        parts.append(f"<li>Detector errors: {esc(rendered)}</li>")
    else:
        parts.append("<li>Detector errors: none</li>")
    parts.append("</ul>")

    parts.append("<h2>What this scanner does not check</h2>")
    parts.append("<ul>")
    for item in NOT_CHECKED:
        parts.append(f"<li>{esc(item)}</li>")
    parts.append("</ul>")

    parts.append(
        '<p class="muted">Suppression entries: ignore.yml. '
        "Export diffs are desired-state snapshots; run the AWS CLI commands to change the live account.</p>"
    )
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"


def write_html(result: ScanResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_html(result))
    return path
