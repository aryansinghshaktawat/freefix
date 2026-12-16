# Freefix: build plan for the "free fixes" scanner

Complete build plan for Intern Assignment 03 ("The free fixes"), written to be handed to DeepSeek one phase at a time. Every file, contract, rule, fixture, test and acceptance check is here. Appendix A is a script that builds the fixture and folder layout and zips it.

**Two warnings before you start:**

1. **Section 5 of the brief says the false-positive policy must be your own judgment.** This plan gives DeepSeek the *mechanics* (a `policy.py` module with function signatures). The *decisions* are listed as questions in §1.1 for you to answer in `POLICY.md`. DeepSeek should implement exactly what you write there. Answering those questions is the exercise, and it is what you will be quizzed on in the call.
2. **The brief contains a real conflict, explained in §1.2.** Read it before you code anything.

---

## 0. How to use this plan with DeepSeek

1. Paste **§0–§11** once as the "master spec". Tell DeepSeek: *"This is the spec. Don't write code yet. Confirm you understand and list any ambiguities."*
2. Write `POLICY.md` yourself (§1.1).
3. Paste the phase prompts in **§14** one at a time. After each phase, run that phase's acceptance check before moving on.
4. Rules to give DeepSeek every time:
   - Output complete files with no `...` and no `TODO`.
   - Python 3.11, standard library only at runtime.
   - Never put scanned content into an exception message, log line or print without passing it through `redact_text()`.

---

## 1. Decisions you make yourself (before coding)

### 1.1 False-positive policy: write this in `POLICY.md`, in your own words

Answer each question in one to three sentences. `policy.py` (§3.6) implements your answers.

| # | Question | Fixture case it must satisfy |
|---|---|---|
| P1 | How does a file or line declare itself a test fixture? Is it a comment marker, a path, or both? Can a marker in a production path silence a finding? | `tests/fixtures/fake_key.py` must not be flagged |
| P2 | What makes a value a placeholder? Think about `<...>`, `changeme`, `USER:PASSWORD`, `xxx`, `${VAR}`, and empty values. | `example.env` must not be flagged |
| P3 | Which file names are templates (`example.env`, `.env.example`, `.env.sample`, `.env.template`)? Are they skipped entirely, or still checked for real-looking values? | `example.env` |
| P4 | Entropy: minimum length, thresholds for hex and base64, and whether a high-entropy value needs a sensitive key name (`secret`, `token`, `password`, `key`) to be reported. | Doesn't drown the report in hashes |
| P5 | Which files are never secret-scanned (lockfiles with integrity hashes, `*.min.js`, SVGs)? | Keeps noise down |
| P6 | Which files count as "production" for the debug detector? Base settings? `production.py` only? Anything not named dev, local or test? | `config/production.py` must be flagged |
| P7 | What makes a `.env` value "real-looking" versus not worth reporting? | `.env` is flagged, `example.env` is not |
| P8 | AWS's own documented example key (`...EXAMPLE` suffix). Do you allowlist it? | Your call |
| P9 | A bucket that is deliberately public, such as a website. Do you still report it? At what severity? | `marketing-assets` in the export |

### 1.2 The conflict: "no secret in any output" vs "every diff applies with `git apply`"

A unified diff that removes a hardcoded secret must contain that secret on its `-` line, because `git apply` needs the removed lines to match exactly. So for the `config/settings.py` finding, a diff that applies cannot also be masked.

**Recommended default (state it in the README and raise it in the call):** masking wins, because a leak fails the assignment outright.

- **Non-secret findings** (debug flag, `.gitignore`, version pins, bucket policy, export edits) get exact diffs that apply. Most of the fixture falls here.
- **Secret-line findings** get a *masked display diff* in every output, with `fix.applies = false` and an apply hint: `freefix patch <id> --reveal | git apply`. That subcommand rebuilds the real patch in memory and prints it to stdout only when explicitly asked, with a warning on stderr.
- The `.env` finding avoids the problem entirely: its diff only adds `.env` to `.gitignore`, and the commands do the rest.

Consider sending the assigner a two-line email today asking which way they want it. Spotting the conflict counts in your favour.

---

## 2. Repository layout

```
freefix/                              # submission root
├── pyproject.toml
├── requirements-dev.txt              # pytest==8.3.3 (pinned: practise what you preach)
├── README.md
├── AI.md
├── POLICY.md                         # your false-positive policy (written by you)
├── PLAN.md                           # this document
├── ignore.example.yml
├── freefix/
│   ├── __init__.py                   # __version__ = "0.1.0"
│   ├── __main__.py                   # from freefix.cli import main; raise SystemExit(main())
│   ├── cli.py                        # argparse, orchestration, exit codes
│   ├── config.py                     # constants: size limits, skip dirs, binary extensions
│   ├── model.py                      # Finding, Location, Fix, Suppression, ScanStats dataclasses
│   ├── safety.py                     # Secret wrapper, mask(), redact_text(), registry, leak gate, excepthook
│   ├── walker.py                     # file discovery, binary/large detection
│   ├── textfile.py                   # safe read -> TextFile(lines, newline, has_final_newline)
│   ├── entropy.py                    # shannon(), charset classification
│   ├── gitignore.py                  # gitignore pattern matcher (subset)
│   ├── gitinfo.py                    # is_tracked() via `git ls-files` if git + .git exist
│   ├── jsonpos.py                    # JSON parser that records line numbers per JSON pointer
│   ├── policy.py                     # implements POLICY.md (signatures in §3.6)
│   ├── diffs.py                      # unified diff builder + secret guard
│   ├── account.py                    # export loader + schema validator
│   ├── priority.py                   # scoring, ordering, ranks
│   ├── suppress.py                   # ignore.yml subset parser + application
│   ├── ids.py                        # stable finding ids
│   ├── engine.py                     # runs detectors, dedup, priority, suppression
│   ├── detectors/
│   │   ├── __init__.py               # ALL_DETECTORS registry
│   │   ├── base.py                   # Detector protocol, ScanContext
│   │   ├── hardcoded_secrets.py      # detector 1
│   │   ├── committed_creds.py        # detector 2
│   │   ├── unpinned_deps.py          # detector 3
│   │   ├── public_storage.py         # detector 4
│   │   ├── account_basics.py         # detector 5
│   │   └── debug_in_prod.py          # detector 6
│   └── report/
│       ├── __init__.py               # write_all(result, out_dir) -> list[Path]
│       ├── json_report.py
│       ├── csv_report.py
│       └── html_report.py
├── fixture/
│   ├── aws-account.json              # OUTSIDE the repo dir so it isn't secret-scanned as code
│   ├── ignore.yml
│   └── broken-repo/                  # contents in §12
├── outputs/                          # generated, committed: report.html, findings.json, findings.csv
└── tests/                            # §13
```

**The one command:**
```
python -m freefix scan fixture/broken-repo --account fixture/aws-account.json --ignore fixture/ignore.yml --out outputs
```

---

## 3. Core contracts

### 3.1 Data model (`model.py`)

```python
Severity = Literal["critical", "high", "medium", "low"]

@dataclass(frozen=True)
class Location:
    kind: Literal["file", "export"]
    path: str            # repo-relative posix path, or export file basename
    line: int | None     # 1-based
    field: str | None    # JSON pointer for export findings, e.g. "/buckets/0/policy/Statement/0"

@dataclass
class Fix:
    kind: Literal["diff", "diff+commands", "commands"]
    diff: str | None             # the diff as written to outputs (masked if it had to be)
    applies: bool                # True iff the written diff applies with git apply
    apply_root: Literal["repo", "export_dir"]
    apply_hint: str | None       # e.g. "freefix patch FF-SEC-1a2b3c4d --reveal | git apply"
    commands: list[str]          # follow-up actions (rotate, git rm --cached, aws cli)
    note: str | None

@dataclass
class Suppression:
    reason: str
    owner: str | None
    expires: date | None

@dataclass
class Finding:
    id: str
    detector: str                # "hardcoded_secrets", ...
    rule: str                    # "SEC-AWS-ID", ...
    title: str
    severity: Severity
    exposure: int                # 16 / 8 / 4 / 2 / 1
    ease: int                    # 3 / 2 / 1
    score: int                   # exposure * ease
    rank: int | None
    location: Location
    evidence: str                # the actual line, secrets masked
    why: str                     # ONE line
    fix: Fix
    also_matched: list[str]      # rules merged in by dedup
    suppression: Suppression | None
```

A `Finding` **never holds a raw secret**. Detectors mask before they construct it.

### 3.2 Masking (`safety.py`)

```python
def mask(value: str) -> str:
    n = len(value)
    if n < 12:
        return f"****[len={n}]"            # don't give away a third of a short password
    return f"{value[:4]}****[len={n}]"
```

The brief allows *at most* the first four characters and the length, so showing less is fine. Write down the `< 12` rule in the README.

`class Secret`:
- `__slots__ = ("_v",)`
- `__str__`, `__repr__` and `__format__` all return `mask(self._v)`
- `reveal()` returns the raw value and is only called inside `diffs.py` and `freefix patch`
- `__reduce__` and JSON serialisation raise `TypeError`

`SecretRegistry` is a process-global `set[str]` of every raw value a detector found. It lives in memory only and is used by the leak gate.

`redact_line(line: str, spans: list[tuple[int, int]]) -> str` replaces each span with `mask(span_text)` (working right to left), then runs `redact_text()` over the result as a safety net.

`redact_text(text: str) -> str` masks anything still matching:
- the AWS key ID regex
- PEM bodies
- URL passwords
- bearer tokens
- any registry value of 6 or more characters

Truncate evidence lines to 240 characters after masking, adding `…`.

### 3.3 Leak gate

`leak_gate(paths: list[Path]) -> None` runs after the outputs are written. For each file:
- Fail if any registry value (6+ characters) appears verbatim.
- Fail if `AKIA[0-9A-Z]{16}` matches. Masked keys look like `AKIA****`, so a match is always a leak.
- Fail if `-----BEGIN [A-Z ]*PRIVATE KEY-----` is followed by a non-masked base64 line.

On failure: delete all output files, print `LEAK GATE: unmasked secret in <filename>; outputs removed` to stderr (no value), and exit 3.

### 3.4 Errors and logging

- No `logging` of scanned content. Use the `logging` module with a `Filter` that applies `redact_text` to `record.msg` and `args`.
- Per-file read errors are recorded as `{"path": rel, "error": type(e).__name__}`. **Never use `str(e)`**, because `UnicodeDecodeError` and JSON errors can carry content.
- `sys.excepthook` prints `freefix: internal error <ExceptionName>: <redact_text(str(e))>` and exits 4. A full traceback is shown only with `--debug`, and is redacted too.
- Validation errors in the export and the ignore file cite the JSON pointer or line number, never the value.

### 3.5 Finding IDs (`ids.py`)

```
id = f"FF-{rule_prefix}-{sha256(f'{rule}|{location.path}|{location.field or ''}|{normalized_masked_evidence}').hexdigest()[:8]}"
```

- `rule_prefix` is SEC, CRED, DEP, STO, ACC or DBG.
- `normalized_masked_evidence` is the masked evidence with whitespace collapsed and stripped.
- The id survives line-number shifts.
- On collision, append `-2`, `-3`, and so on.
- The raw secret is never hashed.

### 3.6 `policy.py`: signatures only (the bodies come from your POLICY.md)

```python
def is_test_fixture(relpath: str, lines: list[str], line_no: int) -> bool: ...
def is_placeholder(key: str | None, value: str) -> bool: ...
def is_env_template(relpath: str) -> bool: ...
def env_value_is_real_looking(key: str, value: str) -> bool: ...
def entropy_should_report(key: str | None, value: str, entropy: float, charset: str) -> bool: ...
def skip_secret_scan(relpath: str) -> bool: ...
def is_production_file(relpath: str, text: str) -> bool: ...
def is_known_example_value(value: str) -> bool: ...
def bucket_intentionally_public(bucket: dict) -> bool: ...
```

Every detector calls these and has no hard-coded allowlists of its own. That way your policy lives in one file you can defend line by line.

---

## 4. CLI (`cli.py`)

```
freefix scan REPO [--account PATH] [--ignore PATH] [--out DIR=./freefix-out]
                  [--exclude GLOB ...] [--now ISO8601] [--fail-on {critical,high,medium,low}]
                  [--max-file-bytes N=2000000] [--debug]
freefix patch FINDING_ID REPO [--account PATH] --reveal     # see §1.2; prints the real patch to stdout
```

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Scan completed, with or without findings |
| 1 | Only with `--fail-on`, when an active finding is at or above that severity |
| 2 | Usage or config error: bad path, invalid export, invalid `ignore.yml`, missing reason |
| 3 | Leak gate tripped |
| 4 | Internal error |

The console summary is 5 to 15 lines: counts by severity, the top 3 titles with ids, and the output paths. Use no colour when stdout is not a TTY.

`--now` defaults to the export's `exported_at` for account age checks, which keeps results deterministic. `scanned_at` uses the real clock unless `--now` is given.

---

## 5. Walker (`walker.py`, `textfile.py`)

- Use `os.walk(root, topdown=True, followlinks=False)`.
- Prune these directories: `.git node_modules .venv venv env __pycache__ .mypy_cache .pytest_cache .tox dist build .next target vendor .idea .gradle coverage`.
- Skip symlinked files and record them in `stats.skipped_symlink`.
- `--exclude` globs match against the posix relpath using `fnmatch`.
- Binary files are skipped and recorded in `stats.skipped_binary`. A file is binary if either:
  - its extension is in the denylist: `.png .jpg .jpeg .gif .ico .webp .pdf .zip .gz .tgz .tar .jar .war .class .woff .woff2 .ttf .otf .so .dylib .dll .exe .pyc .db .sqlite .mp3 .mp4 .mov`, or
  - `b"\x00"` appears in its first 8192 bytes.
- Large files: if `st_size > max_file_bytes` (default 2 MB), skip without reading and record in `stats.skipped_large`. The README lists this as a known miss.
- Reading:
  - Read bytes, strip a UTF-8 BOM, and decode with `errors="replace"`.
  - Use `splitlines(keepends=True)`.
  - Record the dominant newline style (`\r\n` or `\n`) and `has_final_newline`.
- For regex work, cap each line at 4000 characters. A longer line only gets the AWS key ID and PEM checks, which are linear-time.
- `PermissionError` and `OSError` go to `stats.read_errors` with the class name only.
- A 5 MB file and a binary file must each add less than 100 ms.

---

## 6. Detectors

Each detector is `class X(Detector)` with `name` and `run(ctx: ScanContext) -> list[Finding]`. `ScanContext` holds the repo root, the list of `TextFile`s, the parsed export (or `None`), git info, a gitignore matcher, `now`, and stats.

**Regex rule:** every regex uses bounded quantifiers and no nested quantifiers. Each regex below has its explanation, so you can answer "explain this regex" in the call.

### 6.1 Detector 1: hardcoded secrets (`hardcoded_secrets.py`)

Skip files where `policy.skip_secret_scan(relpath)` is true, files claimed by detector 2 (see §7 dedup), and lines where `policy.is_test_fixture(...)` is true.

| Rule | Regex | Explanation |
|---|---|---|
| SEC-AWS-ID | `(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])` | Literal `AKIA` (the long-term key prefix), then exactly 16 uppercase letters or digits. The lookarounds stop it matching inside a longer run of key-like characters. |
| SEC-AWS-SECRET | `(?i)(?P<key>[a-z0-9_]{0,30}secret[a-z0-9_]{0,30})["']?\s{0,5}[:=]\s{0,5}["'](?P<val>[A-Za-z0-9/+]{40})["']` | A key name containing "secret", an optional closing quote, `:` or `=`, then a quoted value of exactly 40 base64 characters, which is the shape of an AWS secret access key. |
| SEC-PEM | `-----BEGIN (?:RSA \|EC \|DSA \|OPENSSH \|ENCRYPTED \|PGP )?PRIVATE KEY(?: BLOCK)?-----` | The armour header of a private key block. Report one finding per block. Location is the header line. Evidence is the header line plus `[N lines of key material masked]`. |
| SEC-BEARER | `(?i)\bbearer\s{1,3}(?P<tok>[A-Za-z0-9\-._~+/]{20,512}=*)` | The word "bearer", whitespace, then a token of 20 or more characters from the RFC 6750 token alphabet. |
| SEC-URL-CRED | `(?i)\b[a-z][a-z0-9+.\-]{1,20}://(?P<user>[^:/@\s]{1,64}):(?P<pw>[^@/\s]{1,128})@` | A scheme, `://`, then `user:password@`. Only the password is masked. Example: postgres URLs in source code. |
| SEC-ENTROPY | `(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})["']?\s{0,5}(?:=\|:\|:=\|=>)\s{0,5}["'](?P<val>[^"'\s]{16,256})["']` | Any `name = "value"` style assignment with a quoted value of 16 to 256 characters. Report it only if `policy.entropy_should_report(...)` is true. |

**Per match:**
- Skip if `policy.is_placeholder` or `policy.is_known_example_value` is true.
- Wrap the value in `Secret` and add it to the registry.
- Evidence is `redact_line(line, [span])`.

**Fix (smallest change):** replace only the quoted literal span, leaving the rest of the line byte-identical.
- **Python:** use `os.environ["ENV_NAME"]`.
  - `ENV_NAME` is the upper-snake form of the dict key or variable. Special cases: an AWS ID becomes `AWS_ACCESS_KEY_ID`, and an AWS secret becomes `AWS_SECRET_ACCESS_KEY`.
  - Inside an f-string or a `"Bearer ..."` string, rewrite as `f"Bearer {os.environ['PARTNER_API_TOKEN']}"`.
  - If `import os` is missing, add it after the module docstring and `__future__` imports as a second hunk.
- **JS/TS:** use `process.env.ENV_NAME`.
- **JSON, YAML or other:** `kind="commands"` with "move to secret manager / env var" plus the rotate command.
- **Commands for every secret** (rotation is the real fix; deleting the line doesn't un-leak it):
  - For an AWS key:
    - `aws iam create-access-key --user-name <user>`
    - update the consumers
    - `aws iam update-access-key --access-key-id <masked> --status Inactive`
    - `aws iam delete-access-key ...`
  - Also: "If this repo was ever pushed or shared, the value is in git history; rotate first, then optionally rewrite history with git filter-repo."

**Why lines** (one line each, e.g. SEC-AWS-ID): "Anyone with read access to this repo or its history can act as this AWS identity."

### 6.2 Detector 2: committed credentials (`committed_creds.py`)

**Candidate files:**
- names: `.env`, `.env.*`, `*.env`
- `config/**/*.{json,yaml,yml,ini,toml,cfg}`
- `.npmrc` (`_authToken=`), `.pypirc` (`password`), `.netrc`, `credentials`, `docker-compose*.yml` `environment:` blocks

Skip files where `policy.is_env_template(relpath)` is true, if your P3 says so.

**Dotenv parsing (regex):** `^\s{0,10}(?:export\s{1,5})?(?P<key>[A-Za-z_][A-Za-z0-9_]{0,127})\s{0,5}=\s{0,5}(?P<val>.{0,4000})$`
- An optional `export`, a shell-style variable name, `=`, then the rest of the line.
- Then strip matching quotes, and strip ` #comment` if the value is unquoted.

**Credential-bearing pairs:** a pair counts if `policy.env_value_is_real_looking(key, val)` is true. Use the SEC-URL-CRED regex to detect a password inside URLs.

**Committed?** If `.git` exists and `git` is on PATH, run `git -C repo ls-files --error-unmatch -- <rel>` with a 5 s timeout. A return code of 0 means tracked. Otherwise assume committed and set `note = "no git metadata; assumed committed"`.

**Gitignore coverage (`gitignore.py`):**
- Read `.gitignore` files from the repo root down to the file's directory.
- Supported subset: comments, blank lines, `!` negation, trailing `/` (dir-only), a leading `/` or a middle `/` (anchored to that .gitignore's dir), `*` (no `/`), `?`, `**`, and `[...]`.
- Translate each pattern to a regex. The last match wins.
- Ship unit tests for 10 patterns.

**One finding per file** (rule `CRED-ENV-COMMITTED`):
- Location is the first credential line.
- Evidence is that line, masked, plus `(+N more credential lines)` when there are more.

**Fix:**
- If not covered by `.gitignore`: a diff appending `.env` (or the file's basename) to the root `.gitignore`, or a diff creating `.gitignore` if it doesn't exist. This diff contains no secrets, so it always applies.
- Commands:
  - `git rm --cached <rel>`
  - "Rotate: <list of key names, not values>", e.g. "rotate the DATABASE_URL password for user orders_app"
- If it is covered but still tracked: `kind="commands"` with `git rm --cached` plus rotate.

**Why:** "Credentials in a committed .env are readable by everyone with the repo, forever (git history)."

### 6.3 Detector 3: unpinned dependencies (`unpinned_deps.py`)

**Python** applies to files matching `requirements*.txt`, excluding `*.in` (which are meant to be loose).

**Per line:**
- Join `\` continuations, then strip ` #` comments.
- Skip blanks and options (`-r`, `-c`, `--index-url`, `--hash=...`).
- Name regex: `^(?P<name>[A-Za-z0-9][A-Za-z0-9._\-]{0,100})(?P<extras>\[[A-Za-z0-9,._\- ]{0,200}\])?\s{0,5}(?P<spec>[^;]{0,200})(?P<marker>;.{0,300})?$`. This is the PEP 508 name, optional extras, the version specifier, and an optional environment marker.
- Pinned means the spec is exactly `==X` with no `*`, or `===X`.
- `-e` and VCS URLs are unpinned unless they reference a 40-hex commit (`@[0-9a-f]{40}`).

**One finding per file** (rule `DEP-PY-UNPINNED`):
- Location is the first unpinned line.
- Evidence is that line, plus `(+2 more: requests~=2.31.0, gunicorn>=21.2.0)`.

**Fix diff:** pin each line.
- Use the lockfile version if a lockfile exists.
- Otherwise use the lower bound: `>=X`, `~=X` or `==X.*` all become `==X`.
- Lines with no lower bound (bare `flask`) are left out of the diff and listed in `fix.note` with the command `pip install pip-tools && pip-compile --generate-hashes -o requirements.txt requirements.in`.

**`DEP-PY-NOLOCK`:**
- Fires when a requirements file exists, and there is none of `poetry.lock`, `Pipfile.lock`, `pdm.lock` or `uv.lock`, and no requirements file that is fully pinned with `--hash`.
- Location is the requirements file at line 1.
- `kind="commands"` with the pip-compile command. Note that it can't be generated offline.

**Node** applies to every `package.json`, outside `node_modules`.
- Exact pin regex: `^\d{1,9}\.\d{1,9}\.\d{1,9}(?:-[0-9A-Za-z.\-]{1,64})?(?:\+[0-9A-Za-z.\-]{1,64})?$`, a full `MAJOR.MINOR.PATCH` with optional prerelease and build.
- Anything else in `dependencies` or `devDependencies` is unpinned: `^`, `~`, `>`, `*`, `x`, `latest`, `""`, or git URLs without a commit.
- `DEP-NPM-UNPINNED`: one finding per file.
  - Use `jsonpos` for line numbers.
  - The fix diff replaces the range with the version from `package-lock.json` `packages["node_modules/<name>"].version` if present, or else strips the leading `^` or `~`.
- `DEP-NPM-NOLOCK`: none of `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` or `npm-shrinkwrap.json` exists.
- `DEP-NPM-LOCK-DRIFT`: the lock's `packages[""].dependencies` and `devDependencies` differ from `package.json` (missing name or different spec).
  - Fix: `kind="commands"`, `npm install --package-lock-only`.
  - List the drifting names in the evidence.

**Why:** "An unpinned dependency means the next install can pull a different, possibly compromised, version without anyone reviewing it."

### 6.4 Detector 4: public storage (`public_storage.py`, export only)

**For each bucket `b` at `/buckets/i`:**
- **`STO-POLICY-WILDCARD`** fires for each statement `j` that meets all three conditions:
  - `Effect == "Allow"`
  - the principal is `"*"`, `{"AWS": "*"}`, or a list containing `"*"`
  - `Condition` is missing or empty
- **`STO-ACL-PUBLIC`** fires if either:
  - `acl.canned` is `public-read` or `public-read-write`, or
  - any grant has grantee URI `http://acs.amazonaws.com/groups/global/AllUsers` or `.../AuthenticatedUsers` (any AWS account counts as the public).
- **Block Public Access** is a factual AWS mitigation:
  - If `public_access_block.RestrictPublicBuckets` is true, the policy finding is downgraded to low with the note "mitigated by Block Public Access".
  - The same applies to `IgnorePublicAcls` for ACL findings.
- `policy.bucket_intentionally_public(b)` applies your P9.

**Location:** `kind="export"`, `path="aws-account.json"`, `field="/buckets/0/policy/Statement/0"`, and `line` from `jsonpos`.

**Evidence:** the statement as compact JSON, run through `redact_text`. For example: `{"Sid":"PublicRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::uploads-prod/*"}`.

**Fix diff (against the export, `apply_root="export_dir"`):**
- For the policy, change `"Principal": "*"` to `"Principal": {"AWS": "arn:aws:iam::<account_id>:root"}`. This is the smallest edit that removes the wildcard.
- For the ACL, change `"canned": "public-read"` to `"canned": "private"`.
- The note says the export is a desired-state snapshot.
- Real commands:
  - `aws s3api put-public-access-block --bucket uploads-prod --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`
  - `aws s3api put-bucket-policy --bucket uploads-prod --policy file://policy.json`
  - If files must be public, serve them through CloudFront with Origin Access Control instead.

**Why:** "Anyone on the internet can read every object in this bucket without credentials."

### 6.5 Detector 5: account basics (`account_basics.py`, export only)

- **`ACC-ROOT-MFA`:** fires when `/root/mfa_enabled` is false.
  - The fix diff on the export changes `false` to `true`.
  - Commands: "Sign in as root → Security credentials → Assign MFA device (hardware or passkey); store recovery in the company vault; stop using root for daily work."
- **`ACC-KEY-OLD`:** fires for each key where `status == "Active"` and `(now - created).days > 180`, with `now` = `--now` or else `exported_at`.
  - Evidence: `deploy-bot AKIA****[len=20] Active, created 2025-11-07, 400 days old, last used 2026-12-10`.
  - The fix diff changes `"status": "Active"` to `"status": "Inactive"`. The context guard (§8) keeps the key-id line out of the diff.
  - Commands: the create → update consumers → deactivate → wait a week → delete sequence.
  - An inactive key older than 180 days gets a low-severity `ACC-KEY-STALE` with a "delete it" fix.

### 6.6 Detector 6: debug in production (`debug_in_prod.py`)

| Rule | Where | Regex | Explanation |
|---|---|---|---|
| DBG-PY-DEBUG | `.py` where `policy.is_production_file` is true | `^\s{0,8}DEBUG\s{0,5}=\s{0,5}True\b` | A module-level `DEBUG = True` (Django/Flask config style). |
| DBG-FLASK-RUN | `.py` | `\.run\([^)\n]{0,200}\bdebug\s{0,3}=\s{0,3}True` | `app.run(..., debug=True)`, which turns on the Werkzeug debugger (remote code execution if reachable). |
| DBG-ENV | non-template `.env`, Dockerfile `ENV`, compose `environment` | `^\s{0,10}(?:ENV\s{1,5})?-?\s{0,3}(?P<k>NODE_ENV\|FLASK_ENV\|FLASK_DEBUG\|DJANGO_DEBUG)\s{0,3}[=: ]\s{0,3}["']?(?P<v>development\|1\|true\|True)\b` | Environment variables that switch frameworks into dev mode. |
| DBG-STACKTRACE | `.py .js .ts` | `(?:return\|jsonify\|Response\|HttpResponse\|res\.(?:send\|json)\|\.status\(\d{3}\)\.(?:send\|json))[^\n]{0,200}(?:format_exc\|format_exception\|print_exc\|err\.stack\|error\.stack\|e\.stack)` | A response-producing call whose arguments include a stack trace. |

**Fixes:**
- `DEBUG = True` becomes `DEBUG = False`.
- `debug=True` becomes `debug=False`.
- `NODE_ENV=development` becomes `NODE_ENV=production`.
- For a stack trace, replace the line with two lines at the same indent: `app.logger.exception("unhandled error")` and `return jsonify(error="internal error"), 500`. For JS: `console.error(err); res.status(500).json({ error: "internal error" })`.

**Why:** "Debug mode in production serves stack traces and settings to anyone who triggers an error."

---

## 7. Engine (`engine.py`)

1. Walk the repo, load the export (validating the schema; exit 2 on error), and build the context.
2. Run the 6 detectors. Each detector runs inside its own try/except: a crash records `stats.detector_errors[name] = ExceptionName` and the scan continues.
3. **Dedup:** group by `(location.path, location.line, location.field)`. Keep the highest score, put the other rules in `also_matched`, and keep the first fix. Detector 2 runs before detector 1 and publishes `claimed_lines`; detector 1 skips those lines.
4. Score and rank (§9).
5. Apply suppressions (§10). Suppressed findings get `rank=None` and go to a separate list.
6. Build fixes (§8) and run the secret guard.
7. Write the reports, then run the leak gate.

---

## 8. Diff builder (`diffs.py`)

```python
@dataclass
class Edit:
    start: int           # 1-based first line replaced (or insert-before position)
    end: int             # inclusive; end = start-1 means pure insertion
    new_lines: list[str] # without newline chars; builder adds the file's newline style

def build_diff(relpath: str, tf: TextFile | None, edits: list[Edit], create: bool = False) -> DiffResult
# DiffResult(text: str, contains_secret: bool, masked_text: str)
```

- **New text:** apply the edits bottom-up to `tf.lines`. New lines use `tf.newline`. Keep `has_final_newline`. When appending to a file with no final newline, add a newline to the old last line in the new version.
- **Output:** `difflib.unified_diff(a, b, fromfile=f"a/{relpath}", tofile=f"b/{relpath}", n=3)` on lines with `keepends=True`. Then post-process: if a line lacks a trailing newline, emit it followed by `\n\\ No newline at end of file\n`.
- **Header:** prefix with `diff --git a/{p} b/{p}\n`.
- **Create mode:** use `new file mode 100644`, `--- /dev/null`, `+++ b/{p}`, and `@@ -0,0 +1,N @@`.
- **Secret guard:**
  - After building, check every `-` and ` ` (context) line against the SEC regexes and the registry.
  - If only context lines contain secrets, rebuild with `n=2`, then `n=1`.
  - Never use `n=0`: `git apply` then assumes the hunk sits at the start or end of the file.
  - If secrets remain, set `contains_secret=True`, write `masked_text = redact_text(text)` to outputs, set `applies=False`, and set `apply_hint`.
- **`freefix patch <id> --reveal`:** rescans with the same arguments, finds the id, and prints the raw `text`. Prints to stderr: `WARNING: output contains a live secret; pipe straight into git apply.`
- **Combined patch:** `fixes.patch` holds all active findings with `applies=True`, merged per file by building one set of edits per file. Write it as a fourth output and verify it in tests.

---

## 9. Prioritisation (`priority.py`)

**Ordering rule:** `score = exposure × ease`. Exposure grows by doubling, so it dominates: a hard-to-fix critical still beats an easy low. Ties are broken by severity, then by detector order (1→6), then by path and line.

| Exposure | Meaning | Rules (proposed; adjust and own the reasoning) |
|---|---|---|
| 16 | Reachable from the internet now, no auth | STO-POLICY-WILDCARD, STO-ACL-PUBLIC, DBG-FLASK-RUN |
| 8 | Gives cloud or data access to anyone with the repo; account takeover | SEC-AWS-ID, SEC-AWS-SECRET, SEC-PEM, CRED-ENV-COMMITTED, SEC-URL-CRED, SEC-BEARER, ACC-ROOT-MFA, DBG-PY-DEBUG, DBG-STACKTRACE |
| 4 | Widens the blast radius | ACC-KEY-OLD, SEC-ENTROPY, DBG-ENV |
| 2 | Supply chain | DEP-*-UNPINNED, DEP-*-NOLOCK, DEP-NPM-LOCK-DRIFT |
| 1 | Hygiene | ACC-KEY-STALE, mitigated findings |

| Ease | Meaning |
|---|---|
| 3 | A one-line diff, no coordination (debug flag, `.gitignore`, pins, bucket principal) |
| 2 | A diff plus one follow-up action (move a secret to env, then rotate) |
| 1 | Needs a person or change window (rotate a key used by deploys, root MFA held by a founder) |

**Severity** comes from exposure: 16 → critical, 8 → high, 4 → medium, 2 or 1 → low.

**Resulting fixture order:**

| Score | Finding |
|---|---|
| 48 | Public bucket |
| 24 | DEBUG=True in production, stack trace |
| 16 | AWS id and secret, .env DB password, bearer token |
| 8 | Root MFA |
| 6 | Unpinned requirements |
| 4 | Old key, no lockfile |

Sanity-check this order yourself and adjust any weights you disagree with. You must be able to defend it in the call.

The `ORDERING_RULE` text constant is printed at the top of the HTML and stored in the JSON.

---

## 10. Suppression (`suppress.py`)

**Format** (a strict YAML subset, parsed by hand so there are no runtime dependencies; plain JSON is also accepted):
```yaml
# freefix suppressions
ignore:
  - id: FF-DEP-3a9c1e2b
    reason: "left-pad is vendored and frozen; removal tracked in ENG-142"
    owner: aryan
    expires: 2027-03-31
```

**Parser rules:**
- The file must contain the top-level key `ignore:`.
- Items start with `  - `, and keys are `key: value`. Values may be bare, `"double"` or `'single'` quoted.
- `#` comments are allowed outside quotes.

**Validation (exit 2, citing the line number):**
- The id must match `^FF-[A-Z]{2,5}-[0-9a-f]{8}(-\d+)?$`.
- The reason is required, must not be empty after stripping, and must be at least 10 characters.
- `expires` must be ISO.
- Unknown keys are an error.

**Applying suppressions:**
- A matching active id is suppressed.
- An expired suppression is *not* applied; the finding gets the note "suppression expired <date>".
- An id that matches nothing goes to `stale_suppressions`.
- All three appear in the HTML, JSON and CSV.

---

## 11. Outputs (`report/`)

### `findings.json`

```json
{
  "tool": {"name": "freefix", "version": "0.1.0"},
  "scanned_at": "2026-12-16T12:00:00Z",
  "inputs": {"repo": "broken-repo", "account_export": "aws-account.json", "ignore_file": "ignore.yml"},
  "ordering_rule": "score = exposure (16/8/4/2/1) × ease (3/2/1); ties: severity, detector, path, line",
  "summary": {"active": 0, "suppressed": 0, "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}},
  "stats": {"files_scanned": 0, "skipped_binary": [], "skipped_large": [], "skipped_symlink": [], "read_errors": [], "detector_errors": {}, "duration_ms": 0},
  "findings": ["...active, sorted, with rank..."],
  "suppressed": ["...with suppression object..."],
  "stale_suppressions": ["FF-..."]
}
```

Write it with `json.dumps(..., indent=2, ensure_ascii=False, default=<raise>)`. The `default` raises so that a `Secret` can never slip in.

### `findings.csv`

- Columns: `rank,id,severity,score,exposure,ease,detector,rule,title,path,line,field,evidence,why,fix_kind,fix_applies,apply_hint,diff,commands,suppressed,suppression_reason,suppression_owner`.
- Use `csv.writer` with `QUOTE_MINIMAL`; diffs are multi-line quoted cells, and commands are joined with ` && `.
- **Formula-injection guard:** if a cell starts with `= + - @ \t \r`, prefix it with `'`. Diffs start with `---`, so this guard matters. Document it.

### `report.html`

- One self-contained file: inline CSS, no JS, no external assets.
- **Every** dynamic string passes through `html.escape` *after* masking.

**Layout, top to bottom (readable in five minutes):**
1. Title, the scanned repo name, the time, and severity counts as coloured pills.
2. A "How this list is ordered" box containing `ORDERING_RULE`.
3. The top 10 active findings as cards. Each card shows:
   - rank, severity badge, title and id
   - `path:line` or `export field`
   - evidence in `<pre>`
   - the why line
   - the diff in `<pre>`, with lines coloured by `+`, `-` and `@@`
   - an "applies with git apply" badge, or the apply hint
   - the commands in `<pre>`
4. "N more findings in findings.json / findings.csv".
5. Suppressed findings in a table with id, title and **reason** (plus owner and expiry).
6. Stale and expired suppressions.
7. Scan stats, including skipped files.
8. "What this scanner does not check" (the same list as in the README).
9. A clean repo shows a green "No findings" box.

---

## 12. Fixture: exact contents

Appendix A writes all of these files for you. They're listed here as the reference. All credentials below are random strings invented for this plan, not real keys. **Never replace them with anything real.**

### `fixture/broken-repo/`

**`.gitignore`**
```
__pycache__/
*.pyc
.venv/
```

**`.env`** (must-find: DB URL with a password, not ignored)
```
APP_ENV=production
DATABASE_URL=postgres://orders_app:Xr7pLq92vNs4TbW8@db.internal:5432/orders
SECRET_KEY=k3Jx9QmW2vRt7LpZ8nBc4Yh6Fd1Gs5Ae
```

**`example.env`** (must not flag)
```
# Copy to .env and fill in real values. Never commit .env.
APP_ENV=development
DATABASE_URL=postgres://USER:PASSWORD@localhost:5432/orders
SECRET_KEY=change-me
AWS_ACCESS_KEY_ID=<your-access-key-id>
AWS_SECRET_ACCESS_KEY=<your-secret-access-key>
```

**`requirements.txt`** (must-find: three unpinned, no lockfile)
```
flask>=2.3.2
requests~=2.31.0
gunicorn>=21.2.0
psycopg2-binary==2.9.9
```

**`requirements-dev.txt`** (must not flag)
```
pytest==8.3.3
```

**`config/__init__.py`**: empty.

**`config/settings.py`** (must-find: AWS key id and secret in a dict literal)
```python
"""Base settings shared by every environment."""
import os

APP_NAME = "orders-api"
DEBUG = False

AWS = {
    "region": "ap-south-1",
    "access_key_id": "AKIAQ7X2M4R9TZ3LBN6P",
    "secret_access_key": "wJ8kQz3Rm/9TxVb2LpN7cYh4Fs1DgK6eUa0WqXo5",
    "bucket": "uploads-prod",
}

DATABASE_URL = os.environ.get("DATABASE_URL", "")
```

**`config/production.py`** (must-find: DEBUG = True)
```python
"""Production settings. Loaded when APP_ENV=production."""
from config.settings import *  # noqa: F401,F403

DEBUG = True
ALLOWED_HOSTS = ["orders.example.com"]
```

**`app/__init__.py`**: empty.

**`app/main.py`** (extra finding: stack trace served to clients)
```python
import traceback

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.errorhandler(Exception)
def handle_error(exc):
    return jsonify(error=str(exc), trace=traceback.format_exc()), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
```

**`app/client.py`** (extra finding: bearer token)
```python
import os

import requests

API_BASE = "https://api.partner.example.com"
HEADERS = {"Authorization": "Bearer 9fK2xQ7LmZ4tR8vN1bW6yH3cJ5sD0gPq"}


def fetch_orders():
    return requests.get(f"{API_BASE}/orders", headers=HEADERS, timeout=10).json()
```

**`tests/__init__.py`**: empty.

**`tests/fixtures/__init__.py`**: empty.

**`tests/fixtures/fake_key.py`** (must not flag; adjust the comment wording to match your P1 rule)
```python
# TEST FIXTURE: not a real credential. Used by tests/test_upload.py to check key-format validation.
FAKE_ACCESS_KEY_ID = "AKIAZ3FAKE0TEST1EXMP"
```

**`tests/test_upload.py`**
```python
from tests.fixtures.fake_key import FAKE_ACCESS_KEY_ID


def test_key_format():
    assert FAKE_ACCESS_KEY_ID.startswith("AKIA") and len(FAKE_ACCESS_KEY_ID) == 20
```

**`frontend/package.json`** (Node coverage, and a candidate for the suppression demo)
```json
{
  "name": "orders-frontend",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "react": "^18.2.0",
    "left-pad": "~1.3.0"
  }
}
```

**`frontend/package-lock.json`** (drift: `left-pad` is missing from the root)
```json
{
  "name": "orders-frontend",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "orders-frontend",
      "version": "1.0.0",
      "dependencies": {
        "react": "^18.2.0"
      }
    },
    "node_modules/react": {
      "version": "18.2.0"
    }
  }
}
```

**`static/logo.png`**: a real 1×1 PNG (the Appendix A script writes it). This tests binary skipping.

### `fixture/aws-account.json`

The full file content is in Appendix A. Summary:

- account `111122223333`, `exported_at` `2026-12-12T09:00:00Z`, root MFA off
- `deploy-bot` key: Active, created `2025-11-07` (exactly 400 days before export), last used `2026-12-10`
- `ci-runner` key: Active, created `2026-09-01`
- `uploads-prod`: policy with `"Principal": "*"`, no condition, Block Public Access all false
- `logs-internal`: account-only policy, Block Public Access all true (should be clean)
- `marketing-assets`: canned ACL `public-read`, tagged `purpose: public-website` (your P9 decision)

The field order puts `access_key_id` after `last_used`, so the diff for the `status` line keeps the key id out of its context (§8 guard).

**Export schema (for the README):**
- **Top level, all required:** `schema_version` (int, 1), `account_id` (12 digits), `exported_at` (ISO 8601 UTC), `root.mfa_enabled` (bool), `access_keys[]`, `buckets[]`.
- **Each access key:** `user` (string), `status` (`Active` or `Inactive`), `created` (ISO), `access_key_id` (string). `last_used` is optional (ISO or null).
- **Each bucket:** `name`, `acl.canned` (string), `acl.grants[]` (each `{grantee_type, uri?, id?, permission}`), and `policy` (an IAM policy document or null). `public_access_block` (4 booleans) and `tags` are optional.

### `fixture/ignore.yml`

Fill in the id after the first run, using the `left-pad` / npm drift finding (or another one that isn't a must-find), with a real reason.

---

## 13. Tests (`tests/`, pytest)

| File | Asserts |
|---|---|
| `conftest.py` | A `run_scan(tmp_out)` fixture that calls `cli.main([...])` and returns the parsed JSON. A `FIXTURE_SECRETS` list of every raw secret string in the fixture. A helper `line_of(path, substring)`. |
| `test_must_find.py` | Six cases. Each asserts that a finding exists with the expected rule and path, and that `location.line == line_of(path, marker)`. Markers: `"access_key_id": "AKIA`, `secret_access_key`, `DATABASE_URL=postgres`, `flask>=`, `/buckets/0/policy/Statement/0`, `/root/mfa_enabled`, `deploy-bot` key at `/access_keys/0`, and `DEBUG = True` in `config/production.py`. |
| `test_must_not_flag.py` | No active or suppressed finding with a path in `{tests/fixtures/fake_key.py, example.env, requirements-dev.txt}`. |
| `test_no_leak.py` | No `FIXTURE_SECRETS` value in any output file, nor in captured stdout or stderr. Also forces errors (a corrupt export, an unreadable file via chmod 000, and a detector monkeypatched to raise `ValueError(secret)`) and checks that stderr is still clean. |
| `test_leak_gate.py` | Monkeypatch the HTML writer to inject a raw value. Expect exit 3 and the outputs deleted. |
| `test_diffs_apply.py` | Skip if `git` is missing. Copy the fixture to tmp and `git init`. For every finding with `applies=True`, write the diff and run `git apply --check` in `apply_root`. Also check `fixes.patch`. Also `freefix patch <id> --reveal \| git apply --check` for one secret finding. Finally, the original fixture files are unchanged (compare hashes before and after). |
| `test_masking.py` | `mask` edge cases (length 0, 5, 12, 40). `repr(Secret)`, `f"{Secret}"`, and `json.dumps` raising. `redact_text` on each pattern. |
| `test_entropy.py` | Known Shannon values: `"aaaa"` → 0.0, `"abcd"` → 2.0, a hex string, a base64 string. |
| `test_gitignore.py` | 10 patterns × paths, including `!` negation, `**/`, anchored, and dir-only. |
| `test_suppress.py` | Missing reason → exit 2 with a line number. A valid entry appears in `suppressed` with its reason in all 3 outputs. Expired and stale cases. |
| `test_priority.py` | The top 3 ids are bucket, then debug and stack trace. Ordering is stable across 2 runs. |
| `test_clean_repo.py` | A tmp repo with `main.py` and a pinned `requirements.txt` plus a lockfile gives 0 findings, exit 0, and HTML containing "No findings". |
| `test_robustness.py` | A tmp repo with a 5 MB text file, a binary with NUL bytes, a symlink loop, a non-UTF-8 file, and a 100 KB single-line file finishes in under 5 s and exits 0. |
| `test_cli.py` | The one command produces exit 0 and `report.html`, `findings.json` and `findings.csv`. HTML top 10 has 10 or fewer cards. |

---

## 14. Build phases and DeepSeek prompts

Each prompt starts with: *"Using the master spec, implement Phase N only. Output every file in full. Standard library only. Do not change contracts in §3."*

| Phase | Time | Prompt focus | Acceptance check before moving on |
|---|---|---|---|
| 1 | 25m | `pyproject.toml`, `__init__`, `__main__`, `config.py`, `model.py`, `safety.py`, `ids.py`, `entropy.py` + `test_masking.py` + `test_entropy.py` | `pytest tests/test_masking.py tests/test_entropy.py` passes |
| 2 | 25m | The whole fixture (§12; or just run Appendix A), plus `walker.py`, `textfile.py`, `jsonpos.py`, `gitignore.py`, `gitinfo.py` + `test_gitignore.py` | The walker lists the fixture files, skips `logo.png`, and `jsonpos` returns the right line for `/root/mfa_enabled` |
| 3 | 15m | **You** write `POLICY.md`. Then: "implement `policy.py` exactly as POLICY.md says" | Read every function. Is it what you meant? |
| 4 | 50m | `detectors/base.py`, `hardcoded_secrets.py`, `committed_creds.py`, `diffs.py` | Must-finds 1 and 2 are found, `fake_key.py` and `example.env` are clean, and the `.gitignore` diff applies |
| 5 | 45m | `unpinned_deps.py`, `public_storage.py`, `account_basics.py`, `debug_in_prod.py`, `account.py` | All 6 must-finds pass in `test_must_find.py` |
| 6 | 30m | `engine.py`, `priority.py`, `suppress.py`, `report/*`, `cli.py` including `patch --reveal`, leak gate | The one command writes all 3 outputs (plus `fixes.patch`) and exits 0 |
| 7 | 30m | The remaining tests from §13. Fix whatever fails. | Full `pytest` green; then open `report.html` and read it as an engineer would |
| 8 | 20m | **You** write the README, AI.md and `ignore.yml`; regenerate `outputs/` | Final checklist (§17) |

**Review prompt to run after phases 4–6 (on the code, not the policy):** *"Review these files only for: any path where a raw secret could reach print, logging, an exception message, JSON, CSV or HTML; any regex with nested or unbounded quantifiers; any place the tool writes inside the scanned repo. List line numbers."*

---

## 15. README outline

1. **What it does** (3 lines) and **the one command**.
2. **Install:** none; Python 3.11+, standard library. Tests: `pip install -r requirements-dev.txt && pytest`.
3. **Inputs:** the repo path, plus the export schema (copy from §12).
4. **Detectors:** a table of rule, what it catches, and the fix shape. Include the regex explanations.
5. **False-positive policy:** a link to POLICY.md with a 5-line summary.
6. **Ordering rule:** the tables from §9, and why exposure doubles.
7. **Secret handling:** the mask format, the `< 12` rule, the leak gate, error handling, and the diff-versus-mask decision from §1.2 with `freefix patch --reveal`.
8. **Suppression:** the format, required reason, expiry and stale handling.
9. **Outputs:** HTML (top 10), JSON and CSV (full), `fixes.patch`, the CSV formula guard, and exit codes.
10. **When it finds a live secret.** Replace the bracketed roles with real names. The tool can't check liveness offline, so every hit is treated as live:
    - **Who is told:** [repo owner] and [whoever holds cloud admin], directly (call or DM, not a ticket), within 1 hour of the scan.
    - **How fast:** revoke or deactivate within 4 hours; full rotation the same day.
    - **What gets rotated:**
      - AWS keys: create new → update consumers → deactivate old → delete after a week. Review CloudTrail for the old key's use since the commit date.
      - Database passwords.
      - Third-party API tokens: revoke at the issuer.
      - Framework secret keys: invalidates sessions; plan for it.
    - **After:** history rewrite only once rotation is done. Rotation is the fix; the rewrite is cleanup.
11. **What it does not catch:** git history, files over 2 MB, secrets split or concatenated or base64-encoded, non-AWS clouds, IaC (Terraform/CloudFormation), container images, transitive dependency vulnerabilities, IAM policies on users and roles, and live verification of keys.
12. **Limitations of fixes:** export diffs are desired state; real changes go through the listed commands. Secret-line diffs are masked (§1.2).

---

## 16. AI.md skeleton (fill in honestly, about 10 lines)

```
- Planning: used Claude to produce a build spec from the brief.
- Code: used DeepSeek v4.1 phase by phase for <list what you kept>.
- Threw away: <what you rejected and why>.
- Not AI: the false-positive policy (POLICY.md) and the priority weights' final values.
- A false positive the model's suggestion produced: <a real one you hit during build,
  e.g. what an entropy rule flagged that it shouldn't have, and how you fixed it>.
- No real secrets were pasted into any prompt; fixture values are invented.
```

Only write the false-positive entry from something that actually happens while you build. The reviewer will ask about it.

---

## 17. Final checklist and call prep

**Before you zip it up:**
- [ ] One command produces exit 0 and the three outputs; `outputs/` is committed.
- [ ] All 6 must-finds are found with the right file and line; the 3 must-not-flags are clean.
- [ ] `grep -rF` for every fixture secret across `outputs/` and the captured console logs finds nothing.
- [ ] Every `applies=true` diff passes `git apply --check`; the scanned files are unchanged afterwards.
- [ ] `ignore.yml` without a reason exits 2; the reason shows in the HTML.
- [ ] A clean repo gives a clean report; the 5 MB file and binary don't stall it.
- [ ] README, POLICY.md and AI.md are written by you.

**For the 15-minute live scan:**
- Before the call, clone two or three small public repos and scan them offline. You'll see your real false-positive rate and fix the worst of it.
- In the call, open the HTML first and read the top 3 aloud, with why each is ranked there. Then point to the "does not catch" list for what it missed, git history first.
- Be ready to explain any regex in §6, your P1–P9 answers, the §1.2 trade-off, and why exposure doubles while ease is linear.

---

## Appendix A: `make_scaffold.py`

Save as `make_scaffold.py` and run `python make_scaffold.py`. It creates a `freefix/` folder with the layout from §2, every fixture file from §12, the full account export, starter docs and empty module stubs, then zips it as `freefix.zip`. Afterwards, copy this document into `freefix/PLAN.md`.

```python
"""Builds the freefix scaffold: fixture repo, account export, starter docs, empty package stubs.
Run: python make_scaffold.py  ->  ./freefix/ and ./freefix.zip
All credential-looking values are invented for the fixture. Never replace them with real ones."""
import shutil
import struct
import zlib
from pathlib import Path

ROOT = Path("freefix")

FILES = {
    # ---------- tool package stubs (DeepSeek fills these in, phase by phase) ----------
    "freefix/__init__.py": '__version__ = "0.1.0"\n',
    "freefix/__main__.py": "from freefix.cli import main\n\nraise SystemExit(main())\n",
    "freefix/cli.py": "",
    "freefix/config.py": "",
    "freefix/model.py": "",
    "freefix/safety.py": "",
    "freefix/walker.py": "",
    "freefix/textfile.py": "",
    "freefix/entropy.py": "",
    "freefix/gitignore.py": "",
    "freefix/gitinfo.py": "",
    "freefix/jsonpos.py": "",
    "freefix/policy.py": "",
    "freefix/diffs.py": "",
    "freefix/account.py": "",
    "freefix/priority.py": "",
    "freefix/suppress.py": "",
    "freefix/ids.py": "",
    "freefix/engine.py": "",
    "freefix/detectors/__init__.py": "",
    "freefix/detectors/base.py": "",
    "freefix/detectors/hardcoded_secrets.py": "",
    "freefix/detectors/committed_creds.py": "",
    "freefix/detectors/unpinned_deps.py": "",
    "freefix/detectors/public_storage.py": "",
    "freefix/detectors/account_basics.py": "",
    "freefix/detectors/debug_in_prod.py": "",
    "freefix/report/__init__.py": "",
    "freefix/report/json_report.py": "",
    "freefix/report/csv_report.py": "",
    "freefix/report/html_report.py": "",
    "tests/__init__.py": "",
    "outputs/.gitkeep": "",

    # ---------- project files ----------
    "pyproject.toml": '''[project]
name = "freefix"
version = "0.1.0"
description = "Finds the free security fixes in a repo and an AWS account export."
requires-python = ">=3.11"
dependencies = []

[project.scripts]
freefix = "freefix.cli:main"

[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
include = ["freefix*"]
''',
    "requirements-dev.txt": "pytest==8.3.3\n",
    "README.md": '''# freefix

TODO: write from the README outline in PLAN.md (section 15).

One command:

    python -m freefix scan fixture/broken-repo --account fixture/aws-account.json --ignore fixture/ignore.yml --out outputs
''',
    "POLICY.md": '''# False-positive policy

Written by me, not by an AI. policy.py implements exactly this.

P1. How a file or line declares itself a test fixture:
P2. What counts as a placeholder value:
P3. Which env file names are templates, and how they are treated:
P4. Entropy: minimum length, hex threshold, base64 threshold, key-name requirement:
P5. Files never secret-scanned:
P6. Which files count as production for the debug detector:
P7. What makes a .env value real-looking:
P8. AWS documented example keys:
P9. Deliberately public buckets:
''',
    "AI.md": '''# AI use

- Planning:
- Code (what I kept):
- Threw away:
- Not AI: the false-positive policy (POLICY.md) and the final priority weights.
- One false positive the model's suggestion produced:
- No real secrets were pasted into any prompt; fixture values are invented.
''',
    "ignore.example.yml": '''# freefix suppressions: every entry needs a reason
ignore:
  - id: FF-DEP-00000000
    reason: "explain why this is acceptable, in a full sentence"
    owner: your-name
    expires: 2027-03-31
''',

    # ---------- fixture: account export and suppressions ----------
    "fixture/ignore.yml": '''# Fill in a real finding id after the first run (not a must-find), with a real reason.
ignore: []
''',
    "fixture/aws-account.json": '''{
  "schema_version": 1,
  "account_id": "111122223333",
  "exported_at": "2026-12-12T09:00:00Z",
  "root": {
    "mfa_enabled": false
  },
  "access_keys": [
    {
      "user": "deploy-bot",
      "status": "Active",
      "created": "2025-11-07T09:00:00Z",
      "last_used": "2026-12-10T22:14:00Z",
      "access_key_id": "AKIAR4N8W2KD5TQ7MXB3"
    },
    {
      "user": "ci-runner",
      "status": "Active",
      "created": "2026-09-01T10:00:00Z",
      "last_used": "2026-12-11T08:00:00Z",
      "access_key_id": "AKIAM6P3J9VX2HC8LQT4"
    }
  ],
  "buckets": [
    {
      "name": "uploads-prod",
      "acl": {
        "canned": "private",
        "grants": []
      },
      "public_access_block": {
        "BlockPublicAcls": false,
        "IgnorePublicAcls": false,
        "BlockPublicPolicy": false,
        "RestrictPublicBuckets": false
      },
      "policy": {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Sid": "PublicRead",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::uploads-prod/*"
          }
        ]
      }
    },
    {
      "name": "logs-internal",
      "acl": {
        "canned": "private",
        "grants": []
      },
      "public_access_block": {
        "BlockPublicAcls": true,
        "IgnorePublicAcls": true,
        "BlockPublicPolicy": true,
        "RestrictPublicBuckets": true
      },
      "policy": {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Sid": "AccountOnly",
            "Effect": "Allow",
            "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::logs-internal/*"
          }
        ]
      }
    },
    {
      "name": "marketing-assets",
      "acl": {
        "canned": "public-read",
        "grants": []
      },
      "public_access_block": {
        "BlockPublicAcls": false,
        "IgnorePublicAcls": false,
        "BlockPublicPolicy": false,
        "RestrictPublicBuckets": false
      },
      "policy": null,
      "tags": { "purpose": "public-website" }
    }
  ]
}
''',

    # ---------- fixture: the broken repository ----------
    "fixture/broken-repo/.gitignore": "__pycache__/\n*.pyc\n.venv/\n",
    "fixture/broken-repo/.env": '''APP_ENV=production
DATABASE_URL=postgres://orders_app:Xr7pLq92vNs4TbW8@db.internal:5432/orders
SECRET_KEY=k3Jx9QmW2vRt7LpZ8nBc4Yh6Fd1Gs5Ae
''',
    "fixture/broken-repo/example.env": '''# Copy to .env and fill in real values. Never commit .env.
APP_ENV=development
DATABASE_URL=postgres://USER:PASSWORD@localhost:5432/orders
SECRET_KEY=change-me
AWS_ACCESS_KEY_ID=<your-access-key-id>
AWS_SECRET_ACCESS_KEY=<your-secret-access-key>
''',
    "fixture/broken-repo/requirements.txt": '''flask>=2.3.2
requests~=2.31.0
gunicorn>=21.2.0
psycopg2-binary==2.9.9
''',
    "fixture/broken-repo/requirements-dev.txt": "pytest==8.3.3\n",
    "fixture/broken-repo/config/__init__.py": "",
    "fixture/broken-repo/config/settings.py": '''"""Base settings shared by every environment."""
import os

APP_NAME = "orders-api"
DEBUG = False

AWS = {
    "region": "ap-south-1",
    "access_key_id": "AKIAQ7X2M4R9TZ3LBN6P",
    "secret_access_key": "wJ8kQz3Rm/9TxVb2LpN7cYh4Fs1DgK6eUa0WqXo5",
    "bucket": "uploads-prod",
}

DATABASE_URL = os.environ.get("DATABASE_URL", "")
''',
    "fixture/broken-repo/config/production.py": '''"""Production settings. Loaded when APP_ENV=production."""
from config.settings import *  # noqa: F401,F403

DEBUG = True
ALLOWED_HOSTS = ["orders.example.com"]
''',
    "fixture/broken-repo/app/__init__.py": "",
    "fixture/broken-repo/app/main.py": '''import traceback

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.errorhandler(Exception)
def handle_error(exc):
    return jsonify(error=str(exc), trace=traceback.format_exc()), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
''',
    "fixture/broken-repo/app/client.py": '''import os

import requests

API_BASE = "https://api.partner.example.com"
HEADERS = {"Authorization": "Bearer 9fK2xQ7LmZ4tR8vN1bW6yH3cJ5sD0gPq"}


def fetch_orders():
    return requests.get(f"{API_BASE}/orders", headers=HEADERS, timeout=10).json()
''',
    "fixture/broken-repo/tests/__init__.py": "",
    "fixture/broken-repo/tests/fixtures/__init__.py": "",
    "fixture/broken-repo/tests/fixtures/fake_key.py": '''# TEST FIXTURE: not a real credential. Used by tests/test_upload.py to check key-format validation.
FAKE_ACCESS_KEY_ID = "AKIAZ3FAKE0TEST1EXMP"
''',
    "fixture/broken-repo/tests/test_upload.py": '''from tests.fixtures.fake_key import FAKE_ACCESS_KEY_ID


def test_key_format():
    assert FAKE_ACCESS_KEY_ID.startswith("AKIA") and len(FAKE_ACCESS_KEY_ID) == 20
''',
    "fixture/broken-repo/frontend/package.json": '''{
  "name": "orders-frontend",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "react": "^18.2.0",
    "left-pad": "~1.3.0"
  }
}
''',
    "fixture/broken-repo/frontend/package-lock.json": '''{
  "name": "orders-frontend",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "orders-frontend",
      "version": "1.0.0",
      "dependencies": {
        "react": "^18.2.0"
      }
    },
    "node_modules/react": {
      "version": "18.2.0"
    }
  }
}
''',
}


def tiny_png() -> bytes:
    """A valid 1x1 white PNG, used to check that binary files are skipped."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    pixels = zlib.compress(b"\x00\xff\xff\xff")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


def main() -> None:
    if ROOT.exists():
        raise SystemExit(f"{ROOT}/ already exists; move it aside first.")
    for rel, content in FILES.items():
        path = ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        # newline="\n" keeps LF endings on Windows too, so line numbers and diffs match the plan
        path.write_text(content, encoding="utf-8", newline="\n")
    png = ROOT / "fixture/broken-repo/static/logo.png"
    png.parent.mkdir(parents=True, exist_ok=True)
    png.write_bytes(tiny_png())
    archive = shutil.make_archive("freefix", "zip", root_dir=".", base_dir=str(ROOT))
    print(f"Wrote {len(FILES) + 1} files to {ROOT}/ and {archive}")


if __name__ == "__main__":
    main()
```
