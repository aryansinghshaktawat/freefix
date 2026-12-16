# freefix

`freefix` scans a repository and an optional AWS account export for the "free
fixes": low-risk changes that remove a security exposure immediately. It finds
hardcoded secrets, committed credentials, unpinned dependencies, public S3
storage, weak account basics and debug settings in production, then produces a
prioritised report with exact diffs and follow-up commands.

## One command

```sh
python -m freefix scan fixture/broken-repo \
  --account fixture/aws-account.json \
  --ignore fixture/ignore.yml \
  --out outputs
```

This writes `outputs/report.html`, `outputs/findings.json`,
`outputs/findings.csv` and `outputs/fixes.patch`.

## Install

No runtime dependencies: Python 3.11+ and the standard library only. For the
test suite:

```sh
pip install -r requirements-dev.txt
pytest
```

`requirements-dev.txt` pins `pytest==8.3.3` (practising what the scanner
recommends).

## Inputs

- **Repository path:** a directory to walk. Hidden directories, dependency
  directories, binaries (binary extensions or a NUL byte in the first 8192
  bytes), symlinks and files over the configured size limit are skipped and
  listed in the scan stats. Size tiers: up to `--max-file-bytes` (default 2 MB)
  a file gets the full scan; 2–20 MB files are streamed line by line for
  linear-time secret checks only and listed under `stats.partially_scanned`;
  files over 20 MB are skipped without reading and listed in
  `stats.skipped_large` (a known miss).
- **Account export (optional):** JSON with these required fields:
  - top level: `schema_version` (integer `1`), `account_id` (12 digits),
    `exported_at` (ISO 8601 UTC), `root.mfa_enabled` (boolean), `access_keys`
    (array), `buckets` (array);
  - each key: `user`, `status` (`Active` or `Inactive`), `created` (ISO
    8601), `access_key_id`; optional `last_used` (ISO or null);
  - each bucket: `name`, `acl.canned` (string), `acl.grants` (array of
    `{grantee_type, uri?, id?, permission}`), `policy` (IAM policy object or
    null); optional `public_access_block` with four booleans
    (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`,
    `RestrictPublicBuckets`) and optional `tags` object.
  Validation errors cite a JSON pointer and line number, never the value.
- **Suppressions (optional):** an `ignore.yml` (or plain JSON) file described
  below.

## Detectors

| Rule | What it catches | Fix shape |
|---|---|---|
| `SEC-AWS-ID` | Literal `AKIA` plus 16 uppercase letters/digits not adjacent to key-like characters | Replace quoted literal with env lookup; rotate via `aws iam` commands |
| `SEC-AWS-SECRET` | Key name containing `secret`, `:` or `=`, then a quoted 40-character base64 value | Replace quoted literal with env lookup; rotate |
| `SEC-PEM` | PEM private-key armour header with at least one key-material line and an END line; one finding per block | Commands: move to secret manager, revoke and replace |
| `SEC-BEARER` | `Bearer` plus a 20–512-character RFC 6750 token | Python/JS env lookup or commands; rotate token |
| `SEC-URL-CRED` | Scheme `://`, `user:password@`; only the password is masked | Replace the URL literal with env lookup or commands; rotate password |
| `SEC-ENTROPY` | Assignment of a quoted 16–256-char value that passes entropy policy | Replace quoted literal or commands; rotate |
| `SEC-GITHUB` | GitHub token (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` plus 36 alphanumerics) | Replace quoted literal with env lookup or commands; revoke at GitHub |
| `SEC-SLACK` | Slack token (`xoxb-`/`xoxp-` etc plus 10–72 body chars) | Replace quoted literal or commands; revoke in Slack |
| `SEC-STRIPE` | Stripe live key (`sk_live_`/`rk_live_` plus 24–99 alphanumerics; test keys ignored) | Replace quoted literal or commands; roll key in Stripe |
| `CRED-ENV-COMMITTED` | Credential-bearing lines in `.env`, config and compose files | Append to `.gitignore` (diff applies), `git rm --cached`, rotate |
| `DEP-PY-UNPINNED` | `requirements*.txt` entries not exactly `==X`, `===X`, or a 40-hex VCS commit | Pin to lockfile/lower-bound version in a diff |
| `DEP-PY-NOLOCK` | Requirements files with no Python lockfile and no hashed fully-pinned file | `pip-compile --generate-hashes` command |
| `DEP-NPM-UNPINNED` | `package.json` dependency ranges that are not exact `MAJOR.MINOR.PATCH` or a 40-hex git commit | Pin in a diff using lock version or stripping `^`/`~` |
| `DEP-NPM-NOLOCK` | `package.json` with no npm lockfile beside it | `npm install --package-lock-only` |
| `DEP-NPM-LOCK-DRIFT` | `package-lock.json` root dependencies differ from `package.json` | `npm install --package-lock-only` |
| `STO-POLICY-WILDCARD` | Bucket statement allows `*` principal with no condition | Export diff changes principal to account root; `aws s3api` commands |
| `STO-ACL-PUBLIC` | Public canned ACL or public group grant | Export diff makes canned ACL private; `aws s3api` commands |
| `ACC-ROOT-MFA` | `root.mfa_enabled` is false | Export diff flips to true; assign MFA |
| `ACC-KEY-OLD` | Active key older than 180 days | Export diff deactivates; create/update/deactivate/delete commands |
| `ACC-KEY-STALE` | Inactive key older than 180 days | Delete command |
| `DBG-PY-DEBUG` | `DEBUG = True` in production Python | Diff flips to `False` |
| `DBG-FLASK-RUN` | `app.run(..., debug=True)` | Diff flips to `debug=False` |
| `DBG-ENV` | `NODE_ENV`/`FLASK_ENV`/`FLASK_DEBUG`/`DJANGO_DEBUG` set to a dev value in env, Dockerfile or compose | Diff changes the value |
| `DBG-STACKTRACE` | Response call returning `format_exc`/stack trace | Diff returns a generic 500 after logging |

Regex explanations (all bounded, no nested quantifiers):

- **AWS ID:** `(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])` — literal `AKIA`, exactly 16 uppercase letters/digits; lookarounds stop matching inside a longer key-like run.
- **AWS secret:** `(?i)(?P<key>[a-z0-9_]{0,30}secret[a-z0-9_]{0,30})["']?\s{0,5}[:=]\s{0,5}["'](?P<val>[A-Za-z0-9/+]{40})["']` — a key containing `secret`, optional quote, separator, then a quoted 40-char base64 value.
- **PEM:** `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----` — armour header for common key kinds.
- **Bearer:** `(?i)\bbearer\s{1,3}(?P<tok>[A-Za-z0-9\-._~+/]{20,512}=*)` — `bearer`, 1–3 spaces, then a 20–512 character RFC 6750 token.
- **URL credentials:** `(?i)\b[a-z][a-z0-9+.\-]{1,20}://(?P<user>[^:/@\s]{1,64}):(?P<pw>[^@/\s]{1,128})@` — URL scheme, `user:password@`.
- **Entropy assignment:** `(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})["']?\s{0,5}(?:=|:|:=|=>)\s{0,5}["'](?P<val>[^"'\s]{16,256})["']` — `name = "quoted value"` assignment; reported only after policy checks.
- **GitHub token:** `(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])` — token prefix, 36 alphanumerics, not embedded in a longer identifier.
- **Slack token:** `(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9\-]{10,72}` — Slack prefix and token body.
- **Stripe live key:** `(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{24,99}(?![A-Za-z0-9])` — live secret/restricted key, not `sk_test_`.
- **Dotenv:** `^\s{0,10}(?:export\s{1,5})?(?P<key>[A-Za-z_][A-Za-z0-9_]{0,127})\s{0,5}=\s{0,5}(?P<val>.{0,4000})$`
- **Debug flag:** `^\s{0,8}DEBUG\s{0,5}=\s{0,5}True\b`; Flask run: `\.run\([^)\n]{0,200}\bdebug\s{0,3}=\s{0,3}True`; env flag: `^\s{0,10}(?:ENV\s{1,5})?-?\s{0,3}(?P<k>NODE_ENV|FLASK_ENV|FLASK_DEBUG|DJANGO_DEBUG)\s{0,3}[=: ]\s{0,3}["']?(?P<v>development|1|true|True)\b`; stack trace: response call followed within 200 chars by `format_exc`/`stack` etc.
- **Pinned version checks:** Python `==X` (no `*`) or `===X`; npm `^\d{1,9}\.\d{1,9}\.\d{1,9}(?:-[0-9A-Za-z.\-]{1,64})?(?:\+[0-9A-Za-z.\-]{1,64})?$` or a 40-hex git commit.

## False-positive policy

See [POLICY.md](POLICY.md) for the full answers to P1–P9. In short: fixtures
under test/fixture paths (or marker comments inside tests) are skipped;
placeholder values and template env files are skipped; entropy requires a
sensitive key, minimum length 20 and hex/base64/text thresholds 3.5/4.2/4.5
(and excludes public keys/hashes); lockfiles, minified files and SVGs are
never secret-scanned; production excludes dev/local/test paths; documented AWS
`EXAMPLE` values are allowlisted; intentionally public buckets are reported at
low severity.

## Ordering rule

`score = exposure × ease`. Ties break by severity (critical, high, medium,
low), detector order (1→6), path then line. The same rule text is printed at
the top of `report.html` and stored in `findings.json` under `ordering_rule`.

| Exposure | Meaning | Rules |
|---|---|---|
| 16 | Reachable from the internet now, no auth | `STO-POLICY-WILDCARD`, `STO-ACL-PUBLIC`, `DBG-FLASK-RUN` |
| 8 | Gives cloud/data access to anyone with the repo; account takeover | `SEC-AWS-ID`, `SEC-AWS-SECRET`, `SEC-PEM`, `CRED-ENV-COMMITTED`, `SEC-URL-CRED`, `SEC-BEARER`, `ACC-ROOT-MFA`, `DBG-PY-DEBUG`, `DBG-STACKTRACE` |
| 4 | Widens the blast radius | `ACC-KEY-OLD`, `SEC-ENTROPY`, `DBG-ENV` |
| 2 | Supply chain | `DEP-*-UNPINNED`, `DEP-*-NOLOCK`, `DEP-NPM-LOCK-DRIFT` |
| 1 | Hygiene or mitigated/intentionally public | `ACC-KEY-STALE`, Block Public Access mitigated findings, intentionally public buckets |

| Ease | Meaning |
|---|---|
| 3 | One-line diff, no coordination (debug flag, `.gitignore`, pins, bucket principal) |
| 2 | A diff plus one follow-up action (move a secret to env, then rotate) |
| 1 | Needs a person or change window (rotate a key used by deploys, root MFA held by a founder) |

Exposure doubles because reachable-now, no-auth issues dominate; ease is a
linear 1–3 tie-breaker, so a hard-to-fix critical still outranks an easy low.
The fixture ranks the public bucket first (48), then the stack trace and
`DEBUG = True` (24), the hardcoded/committed secrets (16), root MFA (8),
unpinned requirements (6), and old-key/lockfile issues (4).

## Secret handling

- Mask format: `first4****[len=N]`. Values shorter than 12 characters show
  no prefix at all: `****[len=N]`, so a short password does not reveal a third
  of its characters.
- `Secret` wrappers mask on `str`, `repr` and `format`, refuse pickling, and
  JSON serialisation raises `TypeError`. A process-global registry holds raw
  values in memory only.
- All evidence is masked before printing, and every output file and the console
  summary are checked by the leak gate after writing. If any registry value,
  unmasked `AKIA…` key, GitHub/Slack/Stripe token pattern or PEM body appears,
  all output files are deleted, the message
  `LEAK GATE: unmasked secret in <filename>; outputs removed` is printed (no
  value), and the process exits 3.
- Per-file read errors record only `{path, error: ClassName}`. Logging uses a
  redacting filter; internal errors print the exception class and redacted
  message and exit 4 (full redacted traceback only with `--debug`).

## The diff-versus-masking conflict

A unified diff that removes a secret line must contain that secret on its `-`
line so `git apply` can match it; masking that line makes the diff fail to
apply. The brief's two goals therefore cannot both hold for secret lines.
Masking wins here because a leak fails the assignment outright:

- Non-secret findings (debug flags, `.gitignore`, version pins, bucket policy,
  export edits) get exact `git apply`-able diffs.
- Secret-line findings get a masked display diff with `applies=false` and the
  hint `freefix patch <id> --reveal | git apply`. That subcommand rescans,
  prints the real patch to stdout only when explicitly asked, and warns on
  stderr.
- The `.env` finding's diff only appends `.env` to `.gitignore`, so it applies
  cleanly and the rotation commands do the rest.

## Suppression

```yaml
ignore:
  - id: FF-DEP-3a9c1e2b
    reason: "left-pad is vendored and frozen; removal tracked in ENG-142"
    owner: aryan
    expires: 2027-03-31
```

Every entry requires an `id`, a non-empty `reason` of at least 10 characters,
and optional `owner`/`expires` (ISO date). Unknown keys, malformed ids, tabs
in indentation or a missing/short reason exit 2 citing the line number. An active suppression
moves the finding to the suppressed list (rank `None`); an expired one is not
applied, the finding stays active with a `suppression expired <date>` note,
and the expiry appears in all outputs; an id matching no finding is reported
under `stale_suppressions`.

## Outputs and exit codes

- **`report.html`:** one self-contained file (inline CSS, no JS, no external
  assets), with severity pills and a fix-status summary (applyable, masked
  diff, commands-only counts across all active findings), the ordering
  explanation, the top 10 active finding cards with evidence, masked/exact diff, apply badge/hint and
  commands, a "N more findings" line, suppressed table with reasons,
  stale/expired suppressions, scan stats and the "does not check" list. A
  clean repo shows a green "No findings" box. Every dynamic string is masked
  and HTML-escaped.
- **`findings.json`:** full machine-readable report with tool metadata,
  inputs, ordering rule, summary, stats, all active and suppressed findings,
  stale ids and expired suppressions. A `Secret` cannot be serialised.
- **`findings.csv`:** all active and suppressed findings with the fixed
  columns listed in the spec, plus stale/expired marker rows. Diffs are
  multi-line quoted cells; commands are joined with ` && `. Formula-injection
  guard: any cell beginning with `=`, `+`, `-`, `@`, tab or carriage return is
  prefixed with `'` (so diffs and spreadsheet-active text stay inert).
- **`fixes.patch`:** all active findings with `applies=true`, merged per file
  by building one edit set per file (non-secret diff hunks only; secret-line
  changes remain available via `freefix patch <id> --reveal`).

Exit codes: `0` scan completed; `1` only with `--fail-on` when an active
finding is at or above the requested severity; `2` usage/config error (bad
path, invalid export, invalid `ignore.yml`, missing reason); `3` leak gate;
`4` internal error.

## When it finds a live secret

The scanner works offline and cannot check liveness, so treat every hit as
live.

- **Who is told:** the **repo owner** and **whoever holds cloud admin**,
  directly (call or DM, not a ticket), within 1 hour of the scan.
- **How fast:** revoke or deactivate within 4 hours; full rotation the same
  day.
- **What gets rotated:**
  - AWS keys: create new → update consumers → deactivate old → delete after a
    week. Review CloudTrail for the old key's use since the commit date.
  - Database passwords: rotate and update application secrets/connection
    strings.
  - Third-party API tokens: revoke at the issuer.
  - Framework secret keys: rotating invalidates sessions; plan for it.
- **After:** rewrite git history only once rotation is done. Rotation is the
  fix; history rewrite is cleanup.

## What it does not catch

- git history (only the current working tree is scanned; `--history` is not built in this version);
- files larger than 20 MB (2–20 MB files get only the linear-time checks);
- secrets split, concatenated, base64-encoded or otherwise obfuscated;
- token formats beyond AWS, GitHub, Slack and Stripe;
- non-AWS clouds;
- infrastructure as code (Terraform, CloudFormation);
- secrets inside container images;
- transitive dependency vulnerabilities;
- IAM policies attached to users or roles (only the export fields modelled
  here);
- Yarn/pnpm lock drift, and `pyproject.toml`/Poetry dependency pins;
- live verification of keys.

## Limitations of fixes

Export diffs edit the desired-state snapshot only; real changes go through the
listed AWS CLI/console commands. Secret-line diffs are masked as described
above; use `freefix patch <id> --reveal | git apply` when you are ready to
apply them, and rotate the credential regardless. Bare package names with no
lower bound get a pip-compile command, not a guessed pin.

## Windows

`.gitattributes` forces LF line endings for text files so line numbers and
diffs match on Windows; permission-based read-error tests are skipped on
Windows.
