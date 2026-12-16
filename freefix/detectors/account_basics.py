"""Detector 5: root MFA and access-key hygiene in the AWS account export."""
from __future__ import annotations

from ..account import parse_iso_datetime
from ..diffs import Edit
from ..model import Finding
from ..priority import score_rule
from ..safety import mask, redact_text, register_secret, truncate_evidence
from .base import (
    Detector,
    ScanContext,
    build_file_fix,
    commands_fix,
    make_location,
    replace_json_value,
)


def _date_only(value: object) -> str:
    if not value:
        return "never"
    try:
        return parse_iso_datetime(str(value)).date().isoformat()
    except Exception:
        return "never"


class AccountBasicsDetector(Detector):
    name = "account_basics"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.account is None or ctx.account_tf is None:
            return []
        account = ctx.account
        data = account.data
        export_name = account.name
        account_tf = ctx.account_tf
        positions = ctx.account_lines
        findings: list[Finding] = []

        root = data.get("root")
        if isinstance(root, dict) and root.get("mfa_enabled") is False:
            pointer = "/root/mfa_enabled"
            line = positions.get(pointer, 1)
            old_line = (
                account_tf.lines[line - 1]
                if 1 <= line <= len(account_tf.lines)
                else '"mfa_enabled": false'
            )
            evidence = truncate_evidence(redact_text(old_line.strip()))
            new_line = replace_json_value(old_line, "mfa_enabled", "true")
            if new_line == old_line:
                new_line = old_line.replace("false", "true", 1)
            score = score_rule("ACC-ROOT-MFA")
            commands = [
                "Sign in as root → Security credentials → Assign MFA device (hardware or passkey); store recovery in the company vault; stop using root for daily work."
            ]
            fix = build_file_fix(
                export_name,
                account_tf,
                [Edit(start=line, end=line, new_lines=[new_line])],
                kind="diff+commands",
                apply_root="export_dir",
                commands=commands,
                note="The export is a desired-state snapshot; apply the AWS CLI or console change to the live account.",
            )
            findings.append(
                Finding(
                    id="",
                    detector=self.name,
                    rule="ACC-ROOT-MFA",
                    title="Root account has no MFA",
                    severity=score.severity,
                    exposure=score.exposure,
                    ease=score.ease,
                    score=score.score,
                    rank=None,
                    location=make_location(export_name, line, kind="export", field=pointer),
                    evidence=evidence,
                    why="Without MFA, a leaked root password gives an attacker full control of the AWS account.",
                    fix=fix,
                )
            )

        now = ctx.now
        keys = data.get("access_keys", [])
        if isinstance(keys, list):
            for i, key in enumerate(keys):
                if not isinstance(key, dict):
                    continue
                key_id = str(key.get("access_key_id", ""))
                if key_id:
                    register_secret(key_id)
            for i, key in enumerate(keys):
                if not isinstance(key, dict):
                    continue
                user = str(key.get("user", "unknown"))
                status = str(key.get("status", ""))
                key_id = str(key.get("access_key_id", ""))
                try:
                    created = parse_iso_datetime(key.get("created"))
                except Exception:
                    continue
                days = (now - created).days
                if days <= 180:
                    continue
                if status not in {"Active", "Inactive"}:
                    continue
                masked_id = mask(key_id)
                last_used = _date_only(key.get("last_used"))
                evidence = truncate_evidence(
                    f"{user} {masked_id} {status}, created {created.date().isoformat()}, "
                    f"{days} days old, last used {last_used}"
                )
                pointer = f"/access_keys/{i}"
                line = positions.get(pointer, positions.get(f"{pointer}/user", 1))
                if status == "Active":
                    score = score_rule("ACC-KEY-OLD")
                    commands = [
                        f"aws iam create-access-key --user-name {user}",
                        "Update consumers with the new access key",
                        f"aws iam update-access-key --access-key-id {masked_id} --status Inactive",
                        "Wait one week and confirm nothing still uses the old key",
                        f"aws iam delete-access-key --access-key-id {masked_id}",
                    ]
                    status_pointer = f"{pointer}/status"
                    status_line_no = positions.get(status_pointer, line)
                    old_line = (
                        account_tf.lines[status_line_no - 1]
                        if 1 <= status_line_no <= len(account_tf.lines)
                        else ""
                    )
                    new_line = replace_json_value(old_line, "status", '"Inactive"')
                    edits: list[Edit] = []
                    if new_line != old_line:
                        edits.append(
                            Edit(
                                start=status_line_no,
                                end=status_line_no,
                                new_lines=[new_line],
                            )
                        )
                    if edits:
                        fix = build_file_fix(
                            export_name,
                            account_tf,
                            edits,
                            kind="diff+commands",
                            apply_root="export_dir",
                            commands=commands,
                            note="The export is a desired-state snapshot; apply the AWS CLI commands to the live account.",
                        )
                    else:
                        fix = commands_fix(
                            commands,
                            apply_root="export_dir",
                            note="The export is a desired-state snapshot; apply the AWS CLI commands to the live account.",
                        )
                    findings.append(
                        Finding(
                            id="",
                            detector=self.name,
                            rule="ACC-KEY-OLD",
                            title=f"Access key older than 180 days for {user}",
                            severity=score.severity,
                            exposure=score.exposure,
                            ease=score.ease,
                            score=score.score,
                            rank=None,
                            location=make_location(
                                export_name, line, kind="export", field=pointer
                            ),
                            evidence=evidence,
                            why="An access key older than 180 days should be rotated; a leaked key still works until it is deactivated.",
                            fix=fix,
                        )
                    )
                else:
                    score = score_rule("ACC-KEY-STALE")
                    fix = commands_fix(
                        [
                            f"aws iam delete-access-key --access-key-id {masked_id} --user-name {user}",
                            "Confirm nothing has used this key since it was deactivated.",
                        ],
                        apply_root="export_dir",
                        note="Stale inactive keys are a liability; delete them.",
                    )
                    findings.append(
                        Finding(
                            id="",
                            detector=self.name,
                            rule="ACC-KEY-STALE",
                            title=f"Stale inactive access key for {user}",
                            severity=score.severity,
                            exposure=score.exposure,
                            ease=score.ease,
                            score=score.score,
                            rank=None,
                            location=make_location(
                                export_name, line, kind="export", field=pointer
                            ),
                            evidence=evidence,
                            why="An inactive key older than 180 days is no longer needed and remains a liability if found.",
                            fix=fix,
                        )
                    )
        return findings
