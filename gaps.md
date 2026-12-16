# Freefix: build plan for "The free fixes" (Assignment 03) — gaps from first review closed

Complete build plan, written to be handed to DeepSeek one phase at a time. Every file, contract, rule, fixture, test and acceptance check is here, and the gaps from the first review are closed. Appendix A builds the folder, fixture and two hardest modules, then zips it.

**Three warnings before you start:**

1. **Section 5 of the brief says the false-positive policy must be your own judgment.** This plan gives the mechanics (`policy.py` with function signatures). The decisions are questions in §1.1 for you to answer in `POLICY.md`, with a method for answering them.
2. **The brief contains a real conflict (§1.2).** Email the assigner today; the draft is below.
3. **Nothing in this plan has been executed.** Run the scaffold script first and fix any error before giving DeepSeek anything (§0).

## 0. How to use this plan

1. Run the scaffold (Appendix A): `python make_scaffold.py`. Confirm it prints the file count and creates `freefix.zip`. Run `pytest` once.
2. Paste §0–§11 into DeepSeek once as the master spec. Tell it: *"This is the spec. Don't write code yet. Confirm you understand and list any ambiguities."*
3. Write `POLICY.md` yourself (§1.1) before Phase 4.
4. Paste the phase prompts in §14 one at a time and run each acceptance check.
5. Keep `ai-log.txt` open. Every rejected or changed DeepSeek output gets one line: what it suggested, why it was wrong, what you did. AI.md is written from this log at the end.
6. Rules for DeepSeek every time:
   - Output complete files with no `...` and no `TODO`.
   - Python 3.11, standard library only at runtime.
   - Never put scanned content into an exception message, log line or print without `redact_text()`.
   - Every regex is a module-level constant in `freefix/config.py` ending in `_RE`. A test compiles all of them.
   - `freefix/jsonpos.py` and `freefix/gitignore.py` are provided. Use them; don't rewrite them.

## 1. Decisions you make yourself

### 1.1 False-positive policy: write `POLICY.md` in your own words

Answer each question in one to three sentences. `policy.py` implements the answers.

| # | Question | Fixture case |
|---|---|---|
| P1 | How does a file or line declare itself a test fixture? Marker, path, or both? Can a marker in a production path silence a finding? | `tests/fixtures/fake_key.py` clean |
| P2 | What makes a value a placeholder? (`<...>`, `changeme`, `USER:PASSWORD`, `xxx`, `${VAR}`, empty) | `example.env` clean |
| P3 | Which env file names are templates? Skipped entirely or still checked? | `example.env` |
| P4 | Entropy: minimum length, hex/base64 thresholds, sensitive key-name requirement | No hash noise |
| P5 | Which files are never secret-scanned (lockfiles, `*.min.js`, SVGs)? | Keeps noise down |
| P6 | Which files count as production for the debug detector? | `config/production.py` flagged |
| P7 | What makes a `.env` value real-looking vs not worth reporting? | `.env` flagged, `example.env` not |
| P8 | AWS documented example key (`...EXAMPLE` suffix) allowlist? | Your call |
| P9 | Deliberately public bucket (website)? Report it? At what severity? | `marketing-assets` |

**Method:** for each must-not-flag file write why a human knows it is not real; ask what a careless developer would do to get a real secret past the rule; tighten until that fails; write each rule as rule/reason/blind-spot. Before the call scan two or three small public repos and turn each false positive into a rule change or a documented blind spot.

### 1.2 The conflict: "no secret in any output" vs "every diff applies with `git apply`"

A unified diff removing a hardcoded secret must contain that secret on its `-` line for `git apply` to accept it, conflicting with "no full secret in any output".

**Step 1: email the assigner:** ask whether masked display diffs plus `freefix patch <id> --reveal | git apply` (rebuilds real patch on demand) are acceptable, or whether a different trade-off is preferred.

**Step 2: until they reply, build the default: masking wins.** Non-secret findings get exact applicable diffs. Secret-line findings get masked display diffs with `fix.applies=false` and apply hint `freefix patch <id> --reveal | git apply`; that subcommand prints the raw patch to stdout only on request with a stderr warning. `.env` avoids the conflict because its diff only appends `.env` to `.gitignore`.

**Step 3:** give the conflict its own short README section.

### 1.3 Cut list (cut in this order if time runs out)

1. Combined `fixes.patch`
2. `--fail-on`
3. Optional git-history scanning (§6.7)
4. `pyproject.toml` / Poetry support (keep `requirements*.txt` and `package.json`)
5. npm lock drift (keep npm "no lockfile")
6. `freefix patch --reveal`, only if the assigner accepts masked diffs

**Never cut:** masking, leak gate, six must-finds, three must-not-flags, suppression with required reason, clean-repo and large-file behaviour.

## 2. Repository layout

```
freefix/
├── pyproject.toml
├── requirements-dev.txt              # pytest==8.3.3
├── .gitattributes                    # * text eol=lf, *.png binary
├── README.md
├── AI.md
├── POLICY.md
├── PLAN.md
├── ai-log.txt
├── ignore.example.yml
├── freefix/
│   ├── __init__.py  __main__.py  cli.py  config.py  model.py  safety.py
│   ├── walker.py  textfile.py  entropy.py
│   ├── gitignore.py                  # PROVIDED
│   ├── gitinfo.py
│   ├── jsonpos.py                    # PROVIDED
│   ├── policy.py  diffs.py  account.py  priority.py  suppress.py  ids.py  engine.py
│   ├── detectors/{__init__,base,hardcoded_secrets,committed_creds,unpinned_deps,public_storage,account_basics,debug_in_prod}.py
│   └── report/{__init__,json_report,csv_report,html_report}.py
├── fixture/{aws-account.json,ignore.yml,broken-repo/}
├── outputs/
└── tests/{test_regexes_compile.py,...}
```

**One command:**
```
python -m freefix scan fixture/broken-repo --account fixture/aws-account.json --ignore fixture/ignore.yml --out outputs
```

## 3. Core contracts

Unchanged from the previous plan except:
- `Location.kind` also accepts `"history"`; `Location.adds commit: str | None` for history findings.
- `Finding` never holds a raw secret.
- `mask(value)`: `****[len=N]` for length < 12, otherwise `first4****[len=N]`.
- `Secret.__slots__ = ("_v",)`, masks via `str`/`repr`/`format`, `reveal()` only in `diffs.py` and `freefix patch`, `__reduce__` and JSON raise `TypeError`.
- `SecretRegistry` is a process-global set of every raw value found, memory only, used by the leak gate.
- `redact_line(line, spans)` masks spans right-to-left then runs `redact_text`; evidence truncated to 240 chars adding `…`.
- `redact_text` masks AWS key IDs, PEM bodies, URL passwords, bearer tokens, **GitHub/Slack/Stripe tokens**, and any registry value of 6+ characters.
- `leak_gate(paths: list[Path], console_text: str) -> None` checks each output **and console text**. Fails on registry values (6+), `AKIA[0-9A-Z]{16}`, GitHub/Slack/Stripe token patterns, or a PEM header followed by an unmasked base64 line. On failure deletes outputs, prints `LEAK GATE: unmasked secret in <filename>; outputs removed` (no value), exits 3.
- Logging uses a redacting `Filter` on `record.msg`/`args`; per-file read errors are `{path, error: ClassName}` never `str(e)`; `sys.excepthook` prints `freefix: internal error <ExceptionName>: <redact_text(str(e))>` and exits 4 (redacted traceback only with `--debug`); export/ignore validation errors cite pointer/line, never value.
- Finding IDs: `FF-{prefix}-{sha256(f"{rule}|{path}|{field or ''}|{normalized_masked_evidence}")[:8]}` with prefixes SEC/CRED/DEP/STO/ACC/DBG, line-shift stable, collision `-2`/`-3`, raw secret never hashed.
- `policy.py` signatures unchanged (`is_test_fixture`, `is_placeholder`, `is_env_template`, `env_value_is_real_looking`, `entropy_should_report`, `skip_secret_scan`, `is_production_file`, `is_known_example_value`, `bucket_intentionally_public`). Detectors call these; no detector-local allowlists.

## 4. CLI

```
freefix scan REPO [--account PATH] [--ignore PATH] [--out DIR=./freefix-out]
                  [--exclude GLOB ...] [--now ISO8601] [--fail-on {critical,high,medium,low}]
                  [--max-file-bytes N=2000000] [--history N] [--debug]
freefix patch FINDING_ID REPO [--account PATH] --reveal
```

Exit codes: 0 scan completed; 1 only `--fail-on` when an active finding is at or above severity; 2 usage/config error (bad path, invalid export, invalid ignore, missing reason); 3 leak gate; 4 internal error. Console summary 5–15 lines (severity counts, top 3 titles with ids, output paths), no colour when stdout is not a TTY. `--now` defaults to export `exported_at` for account age checks; `scanned_at` uses real clock unless `--now` is given.

## 5. Walker (`walker.py`, `textfile.py`)

- `os.walk(root, topdown=True, followlinks=False)`; prune `.git node_modules .venv venv env __pycache__ .mypy_cache .pytest_cache .tox dist build .next target vendor .idea .gradle coverage`.
- Skip symlinked files and record `stats.skipped_symlink`.
- `--exclude` uses `fnmatch` against posix relpath.
- Binary extension denylist (`.png .jpg .jpeg .gif .ico .webp .pdf .zip .gz .tgz .tar .jar .war .class .woff .woff2 .ttf .otf .so .dylib .dll .exe .pyc .db .sqlite .mp3 .mp4 .mov`) or NUL in first 8192 bytes → `stats.skipped_binary`.
- **Size tiers:**
  - up to `--max-file-bytes` (default 2 MB): full scan by all detectors;
  - 2 MB–20 MB: streamed line by line, only linear-time checks (AWS key ID, PEM header, GitHub/Slack/Stripe prefixes); recorded in `stats.partially_scanned`;
  - over 20 MB: skipped without reading, `stats.skipped_large` and listed as a known miss.
- Streaming helper `iter_lines_capped(path, max_bytes=20_000_000, max_line=4000)` yields `(line_no, raw[:max_line].decode("utf-8", "replace"))` while `read <= max_bytes`.
- Full scan reading: read bytes, strip UTF-8 BOM, decode `errors="replace"`, `splitlines(keepends=True)`, record dominant newline (`\r\n`/`\n`) and `has_final_newline`.
- Regex work caps each line at 4000 chars; longer lines only get linear checks. `PermissionError`/`OSError` → `stats.read_errors` with class name only. A 5 MB file and a binary file each add less than 1 second.

## 6. Detectors

Each detector is `class X(Detector)` with `name` and `run(ctx: ScanContext) -> list[Finding]`. Regexes use bounded quantifiers, no nested quantifiers, and live in `config.py` ending `_RE`.

### 6.1 Hardcoded secrets (`hardcoded_secrets.py`)

Skip `policy.skip_secret_scan` files, lines claimed by detector 2, and `policy.is_test_fixture` lines.

Existing rules and regexes:
- SEC-AWS-ID: `(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])`
- SEC-AWS-SECRET: `(?i)(?P<key>[a-z0-9_]{0,30}secret[a-z0-9_]{0,30})["']?\s{0,5}[:=]\s{0,5}["'](?P<val>[A-Za-z0-9/+]{40})["']`
- SEC-PEM: `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----` (one finding per block; header line; evidence header plus `[N lines of key material masked]`)
- SEC-BEARER: `(?i)\bbearer\s{1,3}(?P<tok>[A-Za-z0-9\-._~+/]{20,512}=*)`
- SEC-URL-CRED: `(?i)\b[a-z][a-z0-9+.\-]{1,20}://(?P<user>[^:/@\s]{1,64}):(?P<pw>[^@/\s]{1,128})@`
- SEC-ENTROPY: `(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})["']?\s{0,5}(?:=|:|:=|=>)\s{0,5}["'](?P<val>[^"'\s]{16,256})["']` gated by entropy policy

**New token rules:**
- SEC-GITHUB: `(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])`
- SEC-SLACK: `(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9\-]{10,72}`
- SEC-STRIPE: `(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{24,99}(?![A-Za-z0-9])` (test keys ignored)

**Entropy (`entropy.py`):** Shannon entropy `H = -Σ p(c) log2 p(c)`; charset classified as `hex` (only 0-9a-f, max 4.0), `base64` (A-Za-z0-9+/=_- max 6.0) or `other`; thresholds are P4.

**Per match:** skip placeholders and known example values; wrap/register raw value; evidence `redact_line(line, [span])`. Fix replaces only the quoted literal span:
- Python: `os.environ["ENV_NAME"]`; AWS ID → `AWS_ACCESS_KEY_ID`, AWS secret → `AWS_SECRET_ACCESS_KEY`, bearer → `PARTNER_API_TOKEN`, GitHub/Slack/Stripe → `GITHUB_TOKEN`/`SLACK_TOKEN`/`STRIPE_API_KEY`; inside `"Bearer ..."` rewrite `f"Bearer {os.environ['PARTNER_API_TOKEN']}"`; add `import os` after docstring/`__future__` imports as a second hunk if missing.
- JS/TS: `process.env.ENV_NAME`.
- PEM, JSON, YAML, other: `kind="commands"` (move to secret manager/env var + rotate).
- Every secret gets rotate commands (AWS key create/update/deactivate/delete; GitHub/Slack/Stripe revoke/roll at issuer; history note: rotate first, optionally rewrite with git filter-repo).

### 6.2 Committed credentials (`committed_creds.py`)

Unchanged: candidate files `.env`, `.env.*`, `*.env`; `config/**/*.{json,yaml,yml,ini,toml,cfg}`; `.npmrc`, `.pypirc`, `.netrc`, `credentials`, compose environment blocks. Skip env templates per P3. Dotenv regex `^\s{0,10}(?:export\s{1,5})?(?P<key>[A-Za-z_][A-Za-z0-9_]{0,127})\s{0,5}=\s{0,5}(?P<val>.{0,4000})$`, strip quotes/comments; credential pair iff `policy.env_value_is_real_looking`. Committed check via `git ls-files --error-unmatch`, assume committed with note if no git. Gitignore coverage via provided `gitignore.py` chain. One finding per file `CRED-ENV-COMMITTED`, first credential line, evidence masked + `(+N more credential lines)`; publish claimed lines so detector 1 skips them. Fix appends basename to root `.gitignore` (or creates it) — secret-free diff applies — commands `git rm --cached <rel>` and `Rotate: <key names only>`; covered-but-tracked uses commands only. Why text unchanged.

### 6.3 Unpinned dependencies (`unpinned_deps.py`)

Unchanged Python `requirements*.txt` rules (join continuations, strip comments/options/`--hash`, PEP 508 name regex, pinned exactly `==X` no `*` or `===X`, `-e`/VCS need 40-hex commit; one finding per file; pin diff from lock or lower bound; bare names left out with pip-compile note/command; `DEP-PY-NOLOCK` with no poetry/Pipfile/pdm/uv lock and no fully pinned `--hash` requirements file). New plan also describes optional `pyproject.toml` PEP 621/Poetry support (cut item 4).

Node unchanged: `package.json`, exact semver pin regex, unpinned ranges/git URLs without commit; `DEP-NPM-UNPINNED` with `jsonpos` lines and lock version or strip `^`/`~`; `DEP-NPM-NOLOCK`; `DEP-NPM-LOCK-DRIFT` with drifting names in evidence and `npm install --package-lock-only`. Yarn/pnpm get lockfile-exists check only (document in README).

### 6.4 Public storage (`public_storage.py`, export only)

Unchanged: load export with line numbers; per bucket:
- `STO-POLICY-WILDCARD` for Allow + wildcard principal (`"*"`, `{"AWS":"*"}`, list containing `"*"`) + missing/empty Condition.
- `STO-ACL-PUBLIC` for canned `public-read`/`public-read-write` or grant URI AllUsers/AuthenticatedUsers.
- Block Public Access mitigation (`RestrictPublicBuckets` for policy, `IgnorePublicAcls` for ACL) downgrades to low with note `mitigated by Block Public Access`.
- `policy.bucket_intentionally_public(b)` applies P9.
- Location export basename, field JSON pointer, line from jsonpos; evidence compact JSON through `redact_text`; policy diff changes `"Principal": "*"` to `"Principal": {"AWS": "arn:aws:iam::<account_id>:root"}`; ACL diff changes `"canned": "public-read"` to `"private"`; note desired-state export; AWS CLI put-public-access-block/put-bucket-policy commands + CloudFront OAC guidance; why line unchanged.

### 6.5 Account basics (`account_basics.py`, export only)

Unchanged: `ACC-ROOT-MFA` false → diff true + MFA command; `ACC-KEY-OLD` Active and `(now-created).days > 180` with now from `--now` else `exported_at`, evidence `deploy-bot AKIA****[len=20] Active, created 2025-11-07, 400 days old, last used 2026-12-10`, diff status Active→Inactive with context guard keeping key id out, rotate commands; inactive >180 low `ACC-KEY-STALE` delete fix.

### 6.6 Debug in production (`debug_in_prod.py`)

Unchanged rules: `DBG-PY-DEBUG` (`^\s{0,8}DEBUG\s{0,5}=\s{0,5}True\b`, production files only), `DBG-FLASK-RUN` (`\.run\([^)\n]{0,200}\bdebug\s{0,3}=\s{0,3}True`), `DBG-ENV` (`NODE_ENV|FLASK_ENV|FLASK_DEBUG|DJANGO_DEBUG` with development/1/true/True in env/Dockerfile/compose), `DBG-STACKTRACE` response call within 200 chars of format_exc/stack. Fixes: flip debug flags/env values; stack trace Python two lines (`app.logger.exception(...)` + `return jsonify(error="internal error"), 500`) or JS single line; why line unchanged.

### 6.7 Optional git-history scanning (`--history N`, cut item 3)

Only if `.git` and `git` available: `git -C repo log -p -n N --no-color --unified=0` with 10 s timeout; parse commit and `+++ b/<path>`; feed added lines to detector 1; `location.kind="history"`, commit short sha, no line; commands-only fix; merge if same secret still in working tree. If cut, list git history first under README "does not catch".

## 7. Engine

Walk, load export (validate schema; exit 2), build context; run six detectors with detector 2 before detector 1, each in its own try/except recording `stats.detector_errors[name] = ExceptionName`; dedup by `(path,line,field)` keeping highest score, merging other rules into `also_matched`; score/rank; apply suppressions (suppressed rank None, separate list); build fixes/secret guard; write reports then leak gate over files and console text.

## 8. Diff builder (`diffs.py`)

Unchanged Edit/DiffResult and `build_diff` behavior: apply edits bottom-up, preserve newline style/final newline, unified_diff with `n=3`, `\ No newline at end of file` markers, `diff --git` header, create mode; secret guard checks removed and context lines, rebuilds with `n=2` then `n=1` (never 0), masks/reduces `contains_secret`, `applies=false` + hint; `freefix patch <id> --reveal` prints raw patch to stdout with stderr warning `WARNING: output contains a live secret; pipe straight into git apply.`; combined `fixes.patch` holds all active applies=true findings merged per file (cut item 1).

## 9. Prioritisation

Same `score = exposure × ease` ordering, tie-break severity, detector order, path, line; severity mapping 16 critical, 8 high, 4 medium, 2/1 low. Exposure 8 now also includes SEC-GITHUB, SEC-SLACK, SEC-STRIPE; history findings at 4 if built. Ease tables unchanged (3 one-line diff, 2 diff+follow-up, 1 person/change window). `ORDERING_RULE` constant appears in HTML and JSON.

## 10. Suppression

Same strict YAML subset/JSON: top-level `ignore:` required, `ignore: []` allowed; items `  - ` with `key: value`, bare/quoted values, comments outside quotes; **tabs in indentation are an error**. Validation exit 2 citing line number: id `^FF-[A-Z]{2,5}-[0-9a-f]{8}(-\d+)?$`, reason required/nonempty/at least 10 chars, expires ISO, unknown keys error. Active suppression removes/separates finding; expired not applied with note `suppression expired <date>`; unmatched id in `stale_suppressions`; all three appear in HTML/JSON/CSV. Fill fixture `ignore.yml` after first run using a non-must-find (left-pad npm drift), with real reason/owner/expiry.

## 11. Outputs

JSON adds `stats.partially_scanned`; otherwise same shape (`tool`, `scanned_at`, `inputs`, `ordering_rule`, `summary`, `stats`, `findings`, `suppressed`, `stale_suppressions`) and raises on non-serialisable objects so `Secret` cannot slip in. CSV same columns, QUOTE_MINIMAL, multi-line diffs, commands joined with ` && `, formula-injection guard for leading `= + - @ \t \r` (prefix `'`). HTML self-contained inline CSS/no JS/no external assets; every dynamic string masked then `html.escape`d; layout top-to-bottom: title/repo/time/pills, "How this list is ordered", top 10 cards (rank, severity/title/id, path:line or export field, evidence, why, coloured diff, applies badge or apply hint, commands), "N more findings", suppressed table with reason/owner/expiry, stale/expired suppressions, scan stats including partially scanned and skipped files, "What this scanner does not check" list, clean green "No findings" box.

## 12. Fixture

Same broken repo/account export as before plus:
- `deploy/legacy_deploy_key.pem`: fake PEM block with seeded random bytes body (not a real key), detected by SEC-PEM.
- All values invented; never replace with real secrets.
Expected findings include new PEM extra (16, commands-only) alongside previous table; must-not-appear: `tests/fixtures/fake_key.py`, `example.env`, `requirements-dev.txt`, `app.run(...)` in `app/main.py` (no debug), `APP_ENV=production` in `.env`, and anything for `logs-internal`.
Export schema and account fixture unchanged.

## 13. Tests

Existing 13 test files plus:
- `test_regexes_compile.py` (provided): every `*_RE` in config compiles.
- `test_jsonpos.py`: `/root/mfa_enabled` line, `/buckets/0/policy/Statement/0` line, key containing `/` escaped `~1`, trailing data error has a line and no content.
- `test_gitignore.py`: 10+ pattern cases plus provided API `parse_gitignore`/`is_ignored` including `.env`, `/.env`, `*.pyc`, `build/`, `docs/**/*.md`, negation, character classes, `?`, nested base `frontend`, `example.env` not ignored by `.env`.
- `test_deps_extra.py` if pyproject/Poetry built.
- `test_masking.py` adds GitHub/Slack/Stripe token shapes.
- `test_no_leak.py` includes skipped-on-Windows chmod test; forces corrupt export, chmod 000, detector raising `ValueError(secret)`.
- `test_robustness.py`: 5 MB text with key planted near start, 25 MB file, binary NUL, symlink loop, non-UTF-8, 100 KB single line, finishes <10 s exit 0, key found, partial/skip stats.
- `test_diffs_apply.py`: copy fixture, git init, check every applies=true diff in apply_root, fixes.patch, `patch --reveal | git apply --check`, original fixture hashes unchanged (use --check only).

## 14. Build phases

Phase 0 run scaffold/send email; 1 config/model/safety/ids/entropy + masking/entropy/regex tests; 2 walker/textfile/gitinfo + provided-module tests; 3 you write POLICY.md then implement policy.py; 4 base + hardcoded + committed creds + diffs; 5 unpinned/public/account/debug + account loader; 6 engine/priority/suppress/reports/cli including patch/leak gate; 7 remaining tests; 8 fill ignore.yml, rank-check, README/AI.md, regenerate outputs. Review prompt after phases 4–6: look only for raw-secret paths to output, nested/unbounded quantifiers, and writes inside scanned repo.

## 15. README outline

1. What it does + one command. 2. Install (none; Python 3.11+ stdlib; `pip install -r requirements-dev.txt && pytest`). 3. Inputs + export schema. 4. Detector table + regex explanations (including GitHub/Slack/Stripe). 5. False-positive policy link + summary. 6. Ordering tables + why exposure doubles. 7. Secret handling: mask `<12`, registry, leak gate over files+console, error handling. 8. Own section on diff-vs-masking conflict and assigner answer. 9. Suppression format/reason/expiry/stale/tabs. 10. Outputs HTML/JSON/CSV/fixes.patch/CSV formula guard/exit codes. 11. Live-secret response: notify repo owner + cloud admin within 1h; deactivate within 4h, rotate same day; rotation steps for AWS keys, DB passwords, third-party tokens, framework secret keys; history rewrite only after rotation. 12. Does not catch: git history (unless built), files over 20 MB, split/encoded secrets, token formats beyond listed, non-AWS clouds, IaC, container images, transitive dep vulns, IAM policies on users/roles, Yarn/pnpm lock drift, pyproject/Poetry if cut, live verification. 13. Limitations of fixes (export desired state, masked secret diffs, bare package names command). 14. Windows `.gitattributes`/LF and skipped permission tests.

## 16. AI.md

Fill from `ai-log.txt`: planning, code kept, threw away, not AI policy/weights, a real false positive hit during build and fix, no real secrets in prompts.

## 17. Final checklist

One command exit 0 + outputs committed; all six must-finds right file/line + three must-not-flags clean; grep outputs/console for every fixture secret nothing; every applies=true diff passes `git apply --check`; source fixture unchanged; missing-reason ignore exits 2 with reason shown in HTML; clean repo clean; 5 MB + binary don't stall; README/POLICY/AI written by you; diff-versus-masking conflict own README section; for call read top 3 aloud from HTML, point to does-not-catch list, be ready to explain regexes, P1–P9, conflict trade-off and exposure-doubling priority.

## Appendix A: `make_scaffold.py` (summary)

Creates `freefix/` and `freefix.zip` with every fixture file, account export, the two provided modules `jsonpos.py` (JSON parser recording line per JSON pointer via `parse_with_lines`, errors naming a line never content) and `gitignore.py` (subset matcher with `parse_gitignore(text, base="")` and `is_ignored(relpath, is_dir, rules)`, known gap: git never re-includes a file whose parent directory is excluded), the fake PEM fixture generated from seeded random bytes, the regex-compile test, starter docs and empty module stubs.
