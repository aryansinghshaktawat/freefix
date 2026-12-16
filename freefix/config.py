"""Shared constants for freefix. No third-party imports."""
from __future__ import annotations

import re

MAX_FILE_BYTES = 2_000_000
MAX_PARTIAL_BYTES = 20_000_000
MAX_REGEX_LINE = 4000
EVIDENCE_MAX = 240

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    "dist",
    "build",
    ".next",
    "target",
    "vendor",
    ".idea",
    ".gradle",
    "coverage",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".zip",
    ".gz", ".tgz", ".tar", ".jar", ".war", ".class", ".woff", ".woff2",
    ".ttf", ".otf", ".so", ".dylib", ".dll", ".exe", ".pyc", ".db",
    ".sqlite", ".mp3", ".mp4", ".mov",
}

# Regexes shared by masking / leak detection / detectors. Every regex constant
# ends in _RE so tests can compile all of them uniformly.
AWS_KEY_ID_RE = re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")
PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
)
PEM_END_RE = re.compile(
    r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
)
URL_CRED_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://(?P<user>[^:/@\s]{1,64}):(?P<pw>[^@/\s]{1,128})@"
)
BEARER_RE = re.compile(r"(?i)\bbearer\s{1,3}(?P<tok>[A-Za-z0-9\-._~+/]{20,512}=*)")
AWS_SECRET_RE = re.compile(
    r"(?i)(?P<key>[a-z0-9_]{0,30}secret[a-z0-9_]{0,30})[\"']?\s{0,5}[:=]\s{0,5}[\"'](?P<val>[A-Za-z0-9/+]{40})[\"']"
)
GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])"
)
SLACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9\-]{10,72}"
)
STRIPE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{24,99}(?![A-Za-z0-9])"
)
ENTROPY_ASSIGN_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?\s{0,5}(?:=|:|:=|=>)\s{0,5}"
    r"[\"'](?P<val>[^\"'\s]{16,256})[\"']"
)
DOTENV_RE = re.compile(
    r"^\s{0,10}(?:export\s{1,5})?(?P<key>[A-Za-z_][A-Za-z0-9_]{0,127})\s{0,5}=\s{0,5}(?P<val>.{0,4000})$"
)
GENERIC_KV_RE = re.compile(
    r"^\s*(?:export\s+)?[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,127})[\"']?\s*[:=]\s*(?P<val>.{1,4000})$"
)
NPMRC_RE = re.compile(
    r"(?i)(?P<key>_authToken|_auth|password|token)\s*=\s*(?P<val>.+?)\s*$"
)
NETRC_RE = re.compile(r"(?i)\bpassword\s+(?P<val>\S+)")
PY_NAME_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._\-]{0,100})"
    r"(?P<extras>\[[A-Za-z0-9,._\- ]{0,200}\])?\s{0,5}"
    r"(?P<spec>[^;]{0,200})(?P<marker>;.{0,300})?$"
)
PY_PINNED_RE = re.compile(r"^(?:==[^*=,;\s]+|===[^\s,;]+)$")
PY_COMMIT_RE = re.compile(r"@[0-9a-f]{40}")
NPM_EXACT_RE = re.compile(
    r"^\d{1,9}\.\d{1,9}\.\d{1,9}(?:-[0-9A-Za-z.\-]{1,64})?(?:\+[0-9A-Za-z.\-]{1,64})?$"
)
NPM_GIT_COMMIT_RE = re.compile(r"(?:@|#)[0-9a-fA-F]{40}(?![0-9a-fA-F])")
PY_DEBUG_RE = re.compile(r"^\s{0,8}DEBUG\s{0,5}=\s{0,5}True\b")
FLASK_RUN_RE = re.compile(r"\.run\([^)\n]{0,200}\bdebug\s{0,3}=\s{0,3}True")
DEBUG_ENV_RE = re.compile(
    r'^\s{0,10}(?:ENV\s{1,5})?-?\s{0,3}'
    r'(?P<k>NODE_ENV|FLASK_ENV|FLASK_DEBUG|DJANGO_DEBUG)\s{0,3}[=: ]\s{0,3}'
    r'["\']?(?P<v>development|1|true|True)\b'
)
STACKTRACE_RE = re.compile(
    r"(?:return|jsonify|Response|HttpResponse|res\.(?:send|json)|"
    r"\.status\(\d{3}\)\.(?:send|json))[^\n]{0,200}"
    r"(?:format_exc|format_exception|print_exc|err\.stack|error\.stack|e\.stack)"
)
SUPPRESSION_ID_RE = re.compile(r"^FF-[A-Z]{2,5}-[0-9a-f]{8}(-\d+)?$")

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
# For --fail-on comparisons: a higher rank number means more severe.
SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 3, "critical": 4}

DETECTOR_ORDER = {
    "hardcoded_secrets": 0,
    "committed_creds": 1,
    "unpinned_deps": 2,
    "public_storage": 3,
    "account_basics": 4,
    "debug_in_prod": 5,
}

ALL_OUTPUT_NAMES = ("findings.json", "findings.csv", "report.html", "fixes.patch")

NOT_CHECKED = [
    "git history (only the current working tree is scanned)",
    "files larger than 20 MB (only files up to 2 MB get a full scan)",
    "secrets that are split, concatenated, encoded, or otherwise obfuscated",
    "token formats beyond AWS, GitHub, Slack and Stripe",
    "cloud providers other than AWS",
    "infrastructure as code (Terraform, CloudFormation)",
    "secrets inside container images",
    "transitive dependency vulnerabilities",
    "IAM policies attached to users or roles (only the account export fields modelled here)",
    "pyproject.toml/Poetry dependency pins",
    "Yarn/pnpm lock drift",
    "live verification of keys (the scanner works offline and treats every hit as live)",
]
