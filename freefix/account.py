"""AWS account export loading and schema validation."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .jsonpos import JsonParseError, parse_json_with_positions

_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")


class ExportError(ValueError):
    pass


@dataclass
class AccountExport:
    path: Path
    data: dict
    text: str
    positions: dict[str, int]

    @property
    def name(self) -> str:
        return self.path.name


def parse_iso_datetime(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("not a string")
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class _Validator:
    def __init__(self, data: object, positions: dict[str, int]) -> None:
        self.data = data
        self.positions = positions

    def fail(self, pointer: str, message: str) -> None:
        line = self.positions.get(pointer)
        where = f"{pointer or '/'}"
        if line is not None:
            where += f" (line {line})"
        raise ExportError(f"{where}: {message}")

    def require(self, obj: dict, key: str, pointer: str) -> object:
        if key not in obj:
            self.fail(pointer + "/" + key, "required field is missing")
        return obj[key]

    def validate(self) -> None:
        data = self.data
        if not isinstance(data, dict):
            self.fail("", "top level must be an object")
        version = self.require(data, "schema_version", "")
        if isinstance(version, bool) or not isinstance(version, int) or version != 1:
            self.fail("/schema_version", "expected integer 1")
        account_id = self.require(data, "account_id", "")
        if not isinstance(account_id, str) or not _ACCOUNT_ID_RE.match(account_id):
            self.fail("/account_id", "expected 12 digits")
        exported_at = self.require(data, "exported_at", "")
        try:
            parse_iso_datetime(exported_at)  # type: ignore[arg-type]
        except Exception:
            self.fail("/exported_at", "expected ISO 8601 timestamp")
        root = self.require(data, "root", "")
        if not isinstance(root, dict):
            self.fail("/root", "expected object")
        mfa = self.require(root, "mfa_enabled", "/root")
        if not isinstance(mfa, bool):
            self.fail("/root/mfa_enabled", "expected boolean")

        keys = self.require(data, "access_keys", "")
        if not isinstance(keys, list):
            self.fail("/access_keys", "expected array")
        for i, key in enumerate(keys):
            base = f"/access_keys/{i}"
            if not isinstance(key, dict):
                self.fail(base, "expected object")
            user = self.require(key, "user", base)
            if not isinstance(user, str):
                self.fail(base + "/user", "expected string")
            status = self.require(key, "status", base)
            if not isinstance(status, str) or status not in {"Active", "Inactive"}:
                self.fail(base + "/status", "expected 'Active' or 'Inactive'")
            created = self.require(key, "created", base)
            try:
                parse_iso_datetime(created)  # type: ignore[arg-type]
            except Exception:
                self.fail(base + "/created", "expected ISO 8601 timestamp")
            key_id = self.require(key, "access_key_id", base)
            if not isinstance(key_id, str) or not key_id:
                self.fail(base + "/access_key_id", "expected non-empty string")
            if "last_used" in key and key["last_used"] is not None:
                try:
                    parse_iso_datetime(key["last_used"])
                except Exception:
                    self.fail(base + "/last_used", "expected ISO 8601 timestamp or null")

        buckets = self.require(data, "buckets", "")
        if not isinstance(buckets, list):
            self.fail("/buckets", "expected array")
        for i, bucket in enumerate(buckets):
            base = f"/buckets/{i}"
            if not isinstance(bucket, dict):
                self.fail(base, "expected object")
            name = self.require(bucket, "name", base)
            if not isinstance(name, str):
                self.fail(base + "/name", "expected string")
            acl = self.require(bucket, "acl", base)
            if not isinstance(acl, dict):
                self.fail(base + "/acl", "expected object")
            canned = self.require(acl, "canned", base + "/acl")
            if not isinstance(canned, str):
                self.fail(base + "/acl/canned", "expected string")
            grants = self.require(acl, "grants", base + "/acl")
            if not isinstance(grants, list):
                self.fail(base + "/acl/grants", "expected array")
            for k, grant in enumerate(grants):
                gbase = f"{base}/acl/grants/{k}"
                if not isinstance(grant, dict):
                    self.fail(gbase, "expected object")
                gt = self.require(grant, "grantee_type", gbase)
                if not isinstance(gt, str):
                    self.fail(gbase + "/grantee_type", "expected string")
                perm = self.require(grant, "permission", gbase)
                if not isinstance(perm, str):
                    self.fail(gbase + "/permission", "expected string")
                for opt in ("uri", "id"):
                    if opt in grant and grant[opt] is not None and not isinstance(grant[opt], str):
                        self.fail(gbase + "/" + opt, "expected string")
            policy = self.require(bucket, "policy", base)
            if policy is not None and not isinstance(policy, dict):
                self.fail(base + "/policy", "expected object or null")
            if "public_access_block" in bucket and bucket["public_access_block"] is not None:
                pab = bucket["public_access_block"]
                pbase = base + "/public_access_block"
                if not isinstance(pab, dict):
                    self.fail(pbase, "expected object")
                for field in (
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                ):
                    val = self.require(pab, field, pbase)
                    if not isinstance(val, bool):
                        self.fail(pbase + "/" + field, "expected boolean")
            if "tags" in bucket and bucket["tags"] is not None and not isinstance(bucket["tags"], dict):
                self.fail(base + "/tags", "expected object")


def load_export(path: Path) -> AccountExport:
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ExportError(f"cannot read export ({type(exc).__name__})") from None
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    text = raw.decode("utf-8", errors="replace")
    try:
        data, positions = parse_json_with_positions(text)
    except JsonParseError as exc:
        raise ExportError(f"invalid JSON: {exc}") from None
    _Validator(data, positions).validate()
    return AccountExport(path=path, data=data, text=text, positions=positions)
