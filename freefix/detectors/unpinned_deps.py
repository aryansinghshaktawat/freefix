"""Detector 3: unpinned Python and Node dependencies, missing lockfiles, lock drift."""
from __future__ import annotations

import json
import os
import re
from pathlib import PurePosixPath

from ..diffs import Edit
from ..config import (
    NPM_EXACT_RE,
    NPM_GIT_COMMIT_RE,
    PY_COMMIT_RE,
    PY_NAME_RE,
    PY_PINNED_RE,
)
from ..jsonpos import JsonParseError, parse_json_with_positions
from ..model import Finding
from ..priority import score_rule
from ..safety import truncate_evidence
from ..textfile import TextFile
from .base import (
    Detector,
    ScanContext,
    build_file_fix,
    commands_fix,
    make_location,
)

WHY_SUPPLY_CHAIN = (
    "An unpinned dependency means the next install can pull a different, "
    "possibly compromised, version without anyone reviewing it."
)

NPM_UNRESOLVED = {"", "*", "latest", "x", "X"}
GIT_COMMIT_RE = NPM_GIT_COMMIT_RE


def _npm_spec_is_pinned(spec: str) -> bool:
    stripped = spec.strip()
    if NPM_EXACT_RE.match(stripped):
        return True
    # A git URL pinned to a full 40-hex commit is acceptable too.
    if GIT_COMMIT_RE.search(stripped) and (
        "git" in stripped
        or "#" in stripped
        or ":" in stripped
        or stripped.startswith(("github", "gitlab", "bitbucket"))
    ):
        return True
    return False


def _is_requirement_file(relpath: str) -> bool:
    name = os.path.basename(relpath)
    return name.startswith("requirements") and name.endswith(".txt")


def _logical_lines(tf: TextFile) -> list[tuple[int, int, str]]:
    result: list[tuple[int, int, str]] = []
    i = 0
    lines = tf.lines
    while i < len(lines):
        start = i + 1
        text = lines[i]
        end = start
        while text.rstrip().endswith("\\") and i + 1 < len(lines):
            text = text.rstrip()[:-1] + " " + lines[i + 1].strip()
            i += 1
            end = i + 1
        result.append((start, end, text))
        i += 1
    return result


def _strip_inline_comment(text: str) -> str:
    if " #" in text:
        return text.split(" #", 1)[0].rstrip()
    return text.rstrip()


def _py_parse_unpinned(tf: TextFile) -> list[dict]:
    entries: list[dict] = []
    for start, end, raw in _logical_lines(tf):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        line = _strip_inline_comment(stripped).strip()
        if not line:
            continue
        if line.startswith("--hash"):
            continue
        if "--hash=" in line:
            line = line.split("--hash=", 1)[0].strip()
            if not line:
                continue
        if line.startswith("-e ") or line.startswith("--editable"):
            if not PY_COMMIT_RE.search(line):
                entries.append(
                    {
                        "start": start,
                        "end": end,
                        "name": line,
                        "extras": "",
                        "spec": "",
                        "marker": "",
                        "original": line,
                        "vcs": True,
                    }
                )
            continue
        if "git+" in line or line.startswith(("http://", "https://")):
            if not PY_COMMIT_RE.search(line):
                entries.append(
                    {
                        "start": start,
                        "end": end,
                        "name": line,
                        "extras": "",
                        "spec": "",
                        "marker": "",
                        "original": line,
                        "vcs": True,
                    }
                )
            continue
        if line.startswith("-"):
            continue
        m = PY_NAME_RE.match(line)
        if not m:
            continue
        name = m.group("name")
        extras = m.group("extras") or ""
        spec = (m.group("spec") or "").strip()
        marker = m.group("marker") or ""
        if PY_PINNED_RE.match(spec):
            continue
        entries.append(
            {
                "start": start,
                "end": end,
                "name": name,
                "extras": extras,
                "spec": spec,
                "marker": marker,
                "original": line,
                "vcs": False,
            }
        )
    return entries


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _python_lock_versions(ctx: ScanContext) -> dict[str, str]:
    versions: dict[str, str] = {}
    lock_names = {"poetry.lock", "Pipfile.lock", "pdm.lock", "uv.lock"}
    for rel, tf in ctx.files_by_path.items():
        base = os.path.basename(rel)
        if base not in lock_names:
            continue
        if base == "Pipfile.lock":
            try:
                data = json.loads(tf.text())
            except Exception:
                continue
            if isinstance(data, dict):
                for section in ("default", "develop"):
                    deps = data.get(section)
                    if isinstance(deps, dict):
                        for pkg, info in deps.items():
                            if isinstance(info, dict):
                                ver = str(info.get("version", "")).lstrip("=")
                                if ver:
                                    versions.setdefault(_norm_pkg(str(pkg)), ver)
            continue
        # poetry.lock / pdm.lock / uv.lock: light TOML-ish scan.
        pending_name: str | None = None
        for line in tf.lines:
            m_name = re.match(r'^\s*name\s*=\s*"([^"]{1,128})"', line)
            if m_name:
                pending_name = m_name.group(1)
                continue
            m_ver = re.match(r'^\s*version\s*=\s*"([^"]{1,64})"', line)
            if m_ver and pending_name:
                versions.setdefault(_norm_pkg(pending_name), m_ver.group(1))
                pending_name = None
    return versions


def _py_target_version(entry: dict, lock_versions: dict[str, str]) -> str | None:
    if entry.get("vcs"):
        return None
    locked = lock_versions.get(_norm_pkg(entry["name"]))
    if locked:
        return locked
    spec = entry["spec"].strip()
    if not spec:
        return None
    if spec.startswith(">="):
        candidate = spec[2:].split(",", 1)[0].strip()
    elif spec.startswith("~="):
        candidate = spec[2:].split(",", 1)[0].strip()
    elif spec.startswith("==") and spec.endswith(".*"):
        candidate = spec[2:-2].strip()
    else:
        return None
    if candidate and re.match(r"^[A-Za-z0-9][A-Za-z0-9._+!\-]*$", candidate):
        return candidate
    return None


def _requirements_is_fully_pinned_with_hash(tf: TextFile) -> bool:
    has_requirement = False
    for _start, _end, raw in _logical_lines(tf):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line_no_comment = _strip_inline_comment(line).strip()
        if not line_no_comment:
            continue
        if line_no_comment.startswith("-") and not line_no_comment.startswith(("-e ", "--editable")):
            continue
        has_requirement = True
        if "--hash=" not in line_no_comment:
            return False
        head = line_no_comment.split("--hash=", 1)[0].strip()
        m = PY_NAME_RE.match(head)
        if not m:
            return False
        spec = (m.group("spec") or "").strip()
        if not PY_PINNED_RE.match(spec):
            return False
    return has_requirement


class UnpinnedDepsDetector(Detector):
    name = "unpinned_deps"

    def _python_findings(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        req_files = [
            tf
            for tf in ctx.files
            if _is_requirement_file(tf.relpath) and not tf.relpath.endswith(".in")
        ]
        if not req_files:
            return findings
        lock_versions = _python_lock_versions(ctx)
        for tf in req_files:
            unpinned = _py_parse_unpinned(tf)
            if unpinned:
                first = unpinned[0]
                line_text = first["original"] or (
                    tf.lines[first["start"] - 1].strip()
                    if 1 <= first["start"] <= len(tf.lines)
                    else ""
                )
                evidence = truncate_evidence(line_text)
                if len(unpinned) > 1:
                    more = ", ".join(e["original"] for e in unpinned[1:])
                    evidence += f" (+{len(unpinned) - 1} more: {more})"
                edits: list[Edit] = []
                unresolved: list[str] = []
                for entry in unpinned:
                    version = _py_target_version(entry, lock_versions)
                    if version is None:
                        unresolved.append(entry["name"])
                        continue
                    marker = entry["marker"].strip()
                    marker_part = ""
                    if marker:
                        marker_part = "; " + marker.lstrip(";").strip()
                    newline = (
                        f"{entry['name']}{entry['extras']}=={version}{marker_part}"
                    )
                    edits.append(
                        Edit(start=entry["start"], end=entry["end"], new_lines=[newline])
                    )
                if edits:
                    commands: list[str] = []
                    note = None
                    kind = "diff"
                    if unresolved:
                        commands = [
                            "pip install pip-tools && pip-compile --generate-hashes -o requirements.txt requirements.in"
                        ]
                        kind = "diff+commands"
                        note = (
                            "No lower bound to pin automatically for: "
                            + ", ".join(unresolved)
                            + ". Run pip-compile to resolve them."
                        )
                    fix = build_file_fix(
                        tf.relpath,
                        tf,
                        edits,
                        kind=kind,
                        apply_root="repo",
                        commands=commands,
                        note=note,
                    )
                else:
                    note = (
                        "No lower bound to pin automatically for: "
                        + ", ".join(unresolved)
                    )
                    fix = commands_fix(
                        [
                            "pip install pip-tools && pip-compile --generate-hashes -o requirements.txt requirements.in"
                        ],
                        apply_root="repo",
                        note=note,
                    )
                score = score_rule("DEP-PY-UNPINNED")
                findings.append(
                    Finding(
                        id="",
                        detector=self.name,
                        rule="DEP-PY-UNPINNED",
                        title="Unpinned Python dependencies",
                        severity=score.severity,
                        exposure=score.exposure,
                        ease=score.ease,
                        score=score.score,
                        rank=None,
                        location=make_location(tf.relpath, first["start"]),
                        evidence=evidence,
                        why=WHY_SUPPLY_CHAIN,
                        fix=fix,
                    )
                )

        # Missing lockfile finding, one per repo.
        lock_names = {"poetry.lock", "Pipfile.lock", "pdm.lock", "uv.lock"}
        has_lock = any(
            os.path.basename(rel) in lock_names for rel in ctx.files_by_path
        )
        fully_hashed = any(
            _requirements_is_fully_pinned_with_hash(tf) for tf in req_files
        )
        if not has_lock and not fully_hashed:
            preferred = [
                tf for tf in req_files if os.path.basename(tf.relpath) == "requirements.txt"
            ]
            candidates = preferred or req_files
            chosen = sorted(
                candidates,
                key=lambda tf: (tf.relpath.count("/"), tf.relpath),
            )[0]
            score = score_rule("DEP-PY-NOLOCK")
            findings.append(
                Finding(
                    id="",
                    detector=self.name,
                    rule="DEP-PY-NOLOCK",
                    title="No Python dependency lockfile",
                    severity=score.severity,
                    exposure=score.exposure,
                    ease=score.ease,
                    score=score.score,
                    rank=None,
                    location=make_location(chosen.relpath, 1),
                    evidence=f"No Python lockfile (poetry.lock, Pipfile.lock, pdm.lock, uv.lock or hashed requirements) found for {chosen.relpath}.",
                    why=WHY_SUPPLY_CHAIN,
                    fix=commands_fix(
                        [
                            "pip install pip-tools && pip-compile --generate-hashes -o requirements.txt requirements.in"
                        ],
                        apply_root="repo",
                        note="pip-compile needs network access to resolve versions and cannot be generated offline.",
                    ),
                )
            )
        return findings

    def _npm_findings(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        package_files = [
            tf
            for tf in ctx.files
            if os.path.basename(tf.relpath) == "package.json"
            and "node_modules/" not in tf.relpath
        ]
        for tf in package_files:
            rel = tf.relpath
            try:
                data, positions = parse_json_with_positions(tf.text())
            except JsonParseError:
                continue
            if not isinstance(data, dict):
                continue
            deps: list[dict] = []
            for section in ("dependencies", "devDependencies"):
                section_data = data.get(section)
                if not isinstance(section_data, dict):
                    continue
                for name, spec in section_data.items():
                    if not isinstance(spec, str):
                        continue
                    if _npm_spec_is_pinned(spec):
                        continue
                    pointer = (
                        f"/{section}/"
                        + str(name).replace("~", "~0").replace("/", "~1")
                    )
                    line_no = positions.get(pointer, 1)
                    deps.append(
                        {
                            "section": section,
                            "name": str(name),
                            "spec": spec,
                            "line": line_no,
                            "pointer": pointer,
                        }
                    )
            deps.sort(key=lambda d: (d["line"], d["name"]))
            directory = str(PurePosixPath(rel).parent)
            directory = "" if directory == "." else directory
            lock_rel = f"{directory}/package-lock.json" if directory else "package-lock.json"
            lock_tf = ctx.files_by_path.get(lock_rel)
            lock_data: dict | None = None
            if lock_tf is not None:
                try:
                    parsed_lock = parse_json_with_positions(lock_tf.text())[0]
                    if isinstance(parsed_lock, dict):
                        lock_data = parsed_lock
                except JsonParseError:
                    lock_data = None
            else:
                # The lockfile might have been excluded from walking; try disk.
                disk_lock = ctx.root / lock_rel
                if disk_lock.is_file():
                    try:
                        parsed_lock = json.loads(
                            disk_lock.read_text(encoding="utf-8", errors="replace")
                        )
                        if isinstance(parsed_lock, dict):
                            lock_data = parsed_lock
                    except Exception:
                        lock_data = None

            if deps:
                first = deps[0]
                first_line = (
                    tf.lines[first["line"] - 1].strip()
                    if 1 <= first["line"] <= len(tf.lines)
                    else f"{first['name']}: {first['spec']}"
                )
                evidence = truncate_evidence(first_line)
                if len(deps) > 1:
                    more = ", ".join(f"{d['name']}@{d['spec']}" for d in deps[1:])
                    evidence += f" (+{len(deps) - 1} more: {more})"
                edits: list[Edit] = []
                unresolved: list[str] = []
                lock_packages = (
                    lock_data.get("packages", {})
                    if isinstance(lock_data, dict)
                    else {}
                )
                if not isinstance(lock_packages, dict):
                    lock_packages = {}
                for dep in deps:
                    name = dep["name"]
                    spec = dep["spec"]
                    locked_ver = None
                    entry = lock_packages.get(f"node_modules/{name}")
                    if isinstance(entry, dict) and isinstance(entry.get("version"), str):
                        if NPM_EXACT_RE.match(entry["version"].strip()):
                            locked_ver = entry["version"].strip()
                    target: str | None = locked_ver
                    if target is None:
                        stripped_spec = spec.strip()
                        if stripped_spec.startswith(("^", "~")):
                            rest = stripped_spec[1:]
                            if NPM_EXACT_RE.match(rest):
                                target = rest
                        elif NPM_EXACT_RE.match(stripped_spec):
                            target = stripped_spec
                    if target is None or target in NPM_UNRESOLVED:
                        unresolved.append(name)
                        continue
                    idx = dep["line"]
                    if not (1 <= idx <= len(tf.lines)):
                        unresolved.append(name)
                        continue
                    raw_line = tf.lines[idx - 1]
                    pat = re.compile(
                        r'(?P<prefix>"'
                        + re.escape(name)
                        + r'"\s*:\s*")(?P<val>[^"]*)(?P<suffix>")'
                    )
                    m = pat.search(raw_line)
                    if not m:
                        unresolved.append(name)
                        continue
                    new_line = (
                        raw_line[: m.start("val")] + target + raw_line[m.end("val"):]
                    )
                    edits.append(Edit(start=idx, end=idx, new_lines=[new_line]))
                if edits:
                    note = None
                    commands: list[str] = []
                    kind = "diff"
                    if unresolved:
                        note = (
                            "Could not pin automatically: "
                            + ", ".join(unresolved)
                            + ". Run npm install to update the lockfile."
                        )
                        commands = ["npm install --package-lock-only"]
                        kind = "diff+commands"
                    fix = build_file_fix(
                        rel,
                        tf,
                        edits,
                        kind=kind,
                        apply_root="repo",
                        commands=commands,
                        note=note,
                    )
                else:
                    fix = commands_fix(
                        ["npm install --package-lock-only"],
                        apply_root="repo",
                        note="Could not pin automatically: " + ", ".join(unresolved),
                    )
                score = score_rule("DEP-NPM-UNPINNED")
                findings.append(
                    Finding(
                        id="",
                        detector=self.name,
                        rule="DEP-NPM-UNPINNED",
                        title="Unpinned npm dependencies",
                        severity=score.severity,
                        exposure=score.exposure,
                        ease=score.ease,
                        score=score.score,
                        rank=None,
                        location=make_location(rel, first["line"]),
                        evidence=evidence,
                        why=WHY_SUPPLY_CHAIN,
                        fix=fix,
                    )
                )

            # Missing npm lockfile.
            lock_candidates = {
                "package-lock.json",
                "yarn.lock",
                "pnpm-lock.yaml",
                "npm-shrinkwrap.json",
            }
            has_npm_lock = any(
                (ctx.root / (f"{directory}/{name}" if directory else name)).exists()
                for name in lock_candidates
            )
            if not has_npm_lock:
                score = score_rule("DEP-NPM-NOLOCK")
                findings.append(
                    Finding(
                        id="",
                        detector=self.name,
                        rule="DEP-NPM-NOLOCK",
                        title="No npm dependency lockfile",
                        severity=score.severity,
                        exposure=score.exposure,
                        ease=score.ease,
                        score=score.score,
                        rank=None,
                        location=make_location(rel, 1),
                        evidence=f"No npm lockfile next to {rel}.",
                        why=WHY_SUPPLY_CHAIN,
                        fix=commands_fix(
                            ["npm install --package-lock-only"],
                            apply_root="repo",
                            note="Creates a lockfile from package.json; needs registry access.",
                        ),
                    )
                )

            # Lockfile drift against package-lock.json.
            if isinstance(lock_data, dict):
                packages = lock_data.get("packages")
                if isinstance(packages, dict):
                    root = packages.get("")
                    if isinstance(root, dict):
                        drifting: list[tuple[str, str, dict]] = []
                        for section in ("dependencies", "devDependencies"):
                            pkg_deps = data.get(section)
                            if not isinstance(pkg_deps, dict):
                                pkg_deps = {}
                            lock_deps = root.get(section)
                            if not isinstance(lock_deps, dict):
                                lock_deps = {}
                            for name, spec in pkg_deps.items():
                                if name not in lock_deps:
                                    drifting.append(
                                        (
                                            str(name),
                                            f"missing from package-lock.json root {section}",
                                            {"section": section, "name": str(name)},
                                        )
                                    )
                                elif lock_deps.get(name) != spec:
                                    drifting.append(
                                        (
                                            str(name),
                                            f"spec differs from package-lock.json root {section}",
                                            {"section": section, "name": str(name)},
                                        )
                                    )
                            for name in lock_deps:
                                if name not in pkg_deps:
                                    drifting.append(
                                        (
                                            str(name),
                                            f"extra in package-lock.json root {section}",
                                            {"section": section, "name": str(name)},
                                        )
                                    )
                        if drifting:
                            first_name, first_reason, first_ref = drifting[0]
                            pointer = (
                                f"/{first_ref['section']}/"
                                + first_name.replace("~", "~0").replace("/", "~1")
                            )
                            line_no = positions.get(pointer, 1)
                            evidence = "Lockfile out of sync: " + ", ".join(
                                f"{name} ({reason})" for name, reason, _ in drifting
                            )
                            score = score_rule("DEP-NPM-LOCK-DRIFT")
                            findings.append(
                                Finding(
                                    id="",
                                    detector=self.name,
                                    rule="DEP-NPM-LOCK-DRIFT",
                                    title="npm lockfile out of sync with package.json",
                                    severity=score.severity,
                                    exposure=score.exposure,
                                    ease=score.ease,
                                    score=score.score,
                                    rank=None,
                                    location=make_location(rel, line_no),
                                    evidence=truncate_evidence(evidence),
                                    why=WHY_SUPPLY_CHAIN,
                                    fix=commands_fix(
                                        ["npm install --package-lock-only"],
                                        apply_root="repo",
                                        note="Updates package-lock.json to match package.json; review the diff before committing.",
                                    ),
                                )
                            )
        return findings

    def run(self, ctx: ScanContext) -> list[Finding]:
        return self._python_findings(ctx) + self._npm_findings(ctx)
