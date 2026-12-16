"""Detector 4: public S3 storage in the AWS account export."""
from __future__ import annotations

import json

from .. import policy
from ..diffs import Edit
from ..model import Finding
from ..priority import score_rule
from ..safety import redact_text, truncate_evidence
from .base import (
    Detector,
    ScanContext,
    build_file_fix,
    commands_fix,
    make_location,
    replace_json_value,
)

PUBLIC_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    "https://acs.amazonaws.com/groups/global/AllUsers",
    "https://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _principal_is_wildcard(principal: object) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, list):
        return any(
            item == "*" or _principal_is_wildcard(item) for item in principal
        )
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*":
            return True
        if isinstance(aws, list) and "*" in aws:
            return True
    return False


def _statement_public(stmt: object) -> bool:
    if not isinstance(stmt, dict):
        return False
    if stmt.get("Effect") != "Allow":
        return False
    if not _principal_is_wildcard(stmt.get("Principal")):
        return False
    condition = stmt.get("Condition")
    if condition:
        return False
    return True


def _grant_is_public(grant: dict) -> bool:
    uri = grant.get("uri")
    if isinstance(uri, str):
        if uri in PUBLIC_URIS or uri.endswith(
            ("/groups/global/AllUsers", "/groups/global/AuthenticatedUsers")
        ):
            return True
    return False


class PublicStorageDetector(Detector):
    name = "public_storage"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.account is None or ctx.account_tf is None:
            return []
        account = ctx.account
        data = account.data
        export_name = account.name
        account_id = data.get("account_id", "111122223333")
        account_tf = ctx.account_tf
        positions = ctx.account_lines
        findings: list[Finding] = []

        for i, bucket in enumerate(data.get("buckets", [])):
            if not isinstance(bucket, dict):
                continue
            name = str(bucket.get("name", "bucket"))
            pab = bucket.get("public_access_block") or {}
            if not isinstance(pab, dict):
                pab = {}
            restrict_policy = bool(pab.get("RestrictPublicBuckets", False))
            ignore_acls = bool(pab.get("IgnorePublicAcls", False))
            intentional = policy.bucket_intentionally_public(bucket)

            policy_doc = bucket.get("policy")
            if isinstance(policy_doc, dict):
                statements = policy_doc.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                if not isinstance(statements, list):
                    statements = []
                for j, stmt in enumerate(statements):
                    if not _statement_public(stmt):
                        continue
                    pointer = f"/buckets/{i}/policy/Statement/{j}"
                    line = positions.get(pointer)
                    if line is None:
                        line = positions.get(f"{pointer}/Principal")
                    evidence = truncate_evidence(
                        redact_text(
                            json.dumps(stmt, separators=(",", ":"), ensure_ascii=False)
                        )
                    )
                    mitigated = restrict_policy
                    score = score_rule(
                        "STO-POLICY-WILDCARD",
                        exposure_override=1 if (mitigated or intentional) else None,
                    )
                    notes: list[str] = [
                        "The export is a desired-state snapshot; apply the AWS CLI commands to the live account."
                    ]
                    if mitigated:
                        notes.append("mitigated by Block Public Access")
                    if intentional:
                        notes.append(
                            "bucket tagged as intentionally public; reported at low severity for review"
                        )
                    principal_pointer = f"{pointer}/Principal"
                    principal_line_no = positions.get(principal_pointer, line or 1)
                    new_json = (
                        '{"AWS": "arn:aws:iam::'
                        + str(account_id)
                        + ':root"}'
                    )
                    edits: list[Edit] = []
                    if account_tf is not None and 1 <= principal_line_no <= len(account_tf.lines):
                        old_line = account_tf.lines[principal_line_no - 1]
                        new_line = replace_json_value(old_line, "Principal", new_json)
                        if new_line != old_line:
                            edits.append(
                                Edit(
                                    start=principal_line_no,
                                    end=principal_line_no,
                                    new_lines=[new_line],
                                )
                            )
                    commands = [
                        f"aws s3api put-public-access-block --bucket {name} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                        f"aws s3api put-bucket-policy --bucket {name} --policy file://policy.json",
                        "If files must be public, serve them through CloudFront with Origin Access Control instead.",
                    ]
                    if edits:
                        fix = build_file_fix(
                            export_name,
                            account_tf,
                            edits,
                            kind="diff+commands",
                            apply_root="export_dir",
                            commands=commands,
                            note="; ".join(notes),
                        )
                    else:
                        fix = commands_fix(
                            commands,
                            apply_root="export_dir",
                            note="; ".join(notes),
                        )
                    findings.append(
                        Finding(
                            id="",
                            detector=self.name,
                            rule="STO-POLICY-WILDCARD",
                            title=f"Public wildcard bucket policy on {name}",
                            severity=score.severity,
                            exposure=score.exposure,
                            ease=score.ease,
                            score=score.score,
                            rank=None,
                            location=make_location(
                                export_name, line, kind="export", field=pointer
                            ),
                            evidence=evidence,
                            why="Anyone on the internet can read every object in this bucket without credentials.",
                            fix=fix,
                        )
                    )

            acl = bucket.get("acl")
            if isinstance(acl, dict):
                canned = acl.get("canned")
                grants = acl.get("grants")
                if not isinstance(grants, list):
                    grants = []
                public_canned = canned in {"public-read", "public-read-write"}
                public_grant_index: int | None = None
                public_grant: dict | None = None
                for k, grant in enumerate(grants):
                    if isinstance(grant, dict) and _grant_is_public(grant):
                        public_grant_index = k
                        public_grant = grant
                        break
                if public_canned or public_grant is not None:
                    if public_canned:
                        pointer = f"/buckets/{i}/acl/canned"
                        evidence_obj = {"canned": canned}
                    else:
                        pointer = f"/buckets/{i}/acl/grants/{public_grant_index}"
                        evidence_obj = public_grant
                    line = positions.get(pointer)
                    if line is None:
                        line = positions.get(f"/buckets/{i}/acl")
                    evidence = truncate_evidence(
                        redact_text(
                            json.dumps(evidence_obj, separators=(",", ":"), ensure_ascii=False)
                        )
                    )
                    mitigated = ignore_acls
                    score = score_rule(
                        "STO-ACL-PUBLIC",
                        exposure_override=1 if (mitigated or intentional) else None,
                    )
                    notes = [
                        "The export is a desired-state snapshot; apply the AWS CLI commands to the live account."
                    ]
                    if mitigated:
                        notes.append("mitigated by Block Public Access")
                    if intentional:
                        notes.append(
                            "bucket tagged as intentionally public; reported at low severity for review"
                        )
                    commands = [
                        f"aws s3api put-bucket-acl --bucket {name} --acl private",
                        "If files must be public, serve them through CloudFront with Origin Access Control instead.",
                    ]
                    if public_canned and account_tf is not None and line is not None and 1 <= line <= len(account_tf.lines):
                        old_line = account_tf.lines[line - 1]
                        new_line = replace_json_value(old_line, "canned", '"private"')
                        if new_line != old_line:
                            fix = build_file_fix(
                                export_name,
                                account_tf,
                                [Edit(start=line, end=line, new_lines=[new_line])],
                                kind="diff+commands",
                                apply_root="export_dir",
                                commands=commands,
                                note="; ".join(notes),
                            )
                        else:
                            fix = commands_fix(
                                commands, apply_root="export_dir", note="; ".join(notes)
                            )
                    else:
                        fix = commands_fix(
                            commands, apply_root="export_dir", note="; ".join(notes)
                        )
                    findings.append(
                        Finding(
                            id="",
                            detector=self.name,
                            rule="STO-ACL-PUBLIC",
                            title=f"Public ACL on {name}",
                            severity=score.severity,
                            exposure=score.exposure,
                            ease=score.ease,
                            score=score.score,
                            rank=None,
                            location=make_location(
                                export_name, line, kind="export", field=pointer
                            ),
                            evidence=evidence,
                            why="Anyone on the internet can read every object in this bucket without credentials.",
                            fix=fix,
                        )
                    )
        return findings
