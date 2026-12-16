# False-positive sampling on deliberately vulnerable repos

Three small public deliberately vulnerable repositories were cloned shallowly
and scanned with `freefix` (repo-only; no AWS account export was supplied).
All scans ran with a fixed `--now 2026-12-16T00:00:00Z` and exited `0` (leak
gate passed). Raw findings and reports are in each repository's directory.

| Repo | Commit | Files scanned | Active findings | By severity |
|---|---|---:|---:|---|
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` | 89 | 2 | 1 high, 1 low |
| [digininja/DVWA](https://github.com/digininja/DVWA) | `5c41a21910ff71d9aabfa356193c2fb9af035661` | 240 | 1 | 1 high |
| [OWASP/wrongsecrets](https://github.com/OWASP/wrongsecrets) | `1ed2dafab7884eb51f32417470b13d131b075ba3` | 2191 | 16 | 2 high, 9 medium, 5 low |

Command used for each (from `freefix/`):

```sh
python3 -m freefix scan <repo> --now 2026-12-16T00:00:00Z --out sampling/<name>
```

Outputs per repo: `report.html`, `findings.json`, `findings.csv`,
`fixes.patch`, `scan.log`. `sampling/summary.json` has the same counts in
machine-readable form.

## Findings by rule

| Repo | Rule | Count | Sampling assessment |
|---|---|---:|---|
| NodeGoat | `SEC-PEM` (`artifacts/cert/server.key`) | 1 | True positive: deliberately committed test key, kept by policy. |
| NodeGoat | `DEP-NPM-UNPINNED` (`package.json`) | 1 | True positive: range/tarball dependencies. |
| DVWA | `CRED-ENV-COMMITTED` (`compose.yml:38`) | 1 | True positive under policy: intentional local demo `MYSQL_PASSWORD` is not a placeholder. Local-only compose default; suppress via `ignore.yml` if the team accepts it. |
| wrongsecrets | `SEC-PEM` (`.ssh/wrongsecrets.keys`, `src/test/resources/RSAprivatekey.pem`) | 2 | True positives: planted challenge keys. |
| wrongsecrets | `SEC-ENTROPY` (challenge files, devcontainer, workflow) | 9 | True positives: planted challenge secrets/keys. |
| wrongsecrets | `DEP-NPM-UNPINNED` / `DEP-NPM-NOLOCK` | 5 | True positives: unpinned helper/test packages and one helper without a lockfile. |

Four files >20 MB (prebuilt challenge binaries) were skipped without reading
and listed under `stats.skipped_large`, as intended.

## False positives found and actions taken

1. **NodeGoat `artifacts/db-reset.js:19,28,36` — commented-out bcrypt hashes
   flagged as `SEC-ENTROPY` (3 findings).**
   - Why a human knows they are not live credentials: the values are
     `$2a$10$...` password *hashes* in commented-out lines, not plaintext
     secrets.
   - Rule change: `policy.entropy_should_report` now excludes stored password
     hash prefixes (`$2a$`, `$2b$`, `$2y$`, `$argon2id$`, `$scrypt$`,
     `$pbkdf2...$`) via `is_password_hash`; documented in `POLICY.md` P4.
   - Blind spot kept: a weak hash can still be cracked offline; it is not
     reported as a live secret.
   - Regression test: `tests/test_entropy.py::test_password_hash_is_not_an_entropy_secret`.

2. **wrongsecrets `Challenge29.java:59` — PEM header in a `replace()` string
   flagged as `SEC-PEM` (1 finding).**
   - Why a human knows it is not a key: the line only strips the armour
     header string; there is no base64 key material between header and END.
   - Rule change: both full and partial `SEC-PEM` scans now require a matching
     END line and at least one non-empty key-material line between them.
     Documented in `POLICY.md` P5 and `README.md`.
   - Regression tests: `tests/test_sampling_fp.py` (header-only literal is
     ignored; a real PEM block is still flagged).

After the changes all three scans were rerun: NodeGoat dropped from 5 to 2
findings and wrongsecrets from 17 to 16. Test suite: `71 passed`.

## Documented blind spots / notes for review

- These repos intentionally contain fake/planted secrets; `freefix` is
  offline and cannot distinguish planted values from real ones, so every
  remaining hit is treated as live.
- Password hashes are excluded from `SEC-ENTROPY` (see above) and should
  still be rotated if exposed.
- Intentional local/demo credentials in compose files (DVWA) and fixture-like
  test values without fixture markers (wrongsecrets tests) are reported
  unless suppressed with a reasoned `ignore.yml` entry.
- Repo scans only: no AWS account export was supplied, so account/storage
  rules were not exercised here.
