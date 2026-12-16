# Sampling 2: Real-World Vulnerable Repos Scanned with FreeFix

We tested `freefix` on two real, deliberately vulnerable open-source repositories to see how it behaves outside our own test fixture.

## How FreeFix Works (In Plain Language)

Think of `freefix` as a fast pre-flight checklist for a codebase:

1. **Reads the repo safely:** It walks through code, config files, `.env` files, and dependency lists (`requirements.txt`, `package.json`), skipping binary or oversized files so it never stalls.
2. **Looks for 6 common "free" mistakes:**
   - Hardcoded secrets (API keys, private keys, tokens, passwords in URLs)
   - Committed `.env` or credential files missing from `.gitignore`
   - Unpinned dependencies or missing lockfiles
   - Debug mode left on in production (e.g. `DEBUG = True`, `app.run(debug=True)`)
   - Public storage buckets (when an `aws-account.json` export is provided)
   - Basic AWS account hygiene (root MFA off, old access keys)
3. **Masks secrets everywhere:** Any secret it finds is hidden except for the first 4 characters and its length.
4. **Prioritizes & writes fixes:** It ranks issues by exposure × ease of fix, generates ready-to-apply patches (`fixes.patch`), and outputs `report.html`, `findings.json`, and `findings.csv`.

---

## Sample 1: `we45/Vulnerable-Flask-App`

- **Folder:** `vulnerable-flask-app/`
- **What FreeFix found (2 issues):**
  1. **[Critical] Flask debug mode enabled in `app.run()`** (`app/app.py:339`) — Leaving debug mode on in Flask exposes an interactive debugger and stack traces to anyone who triggers an error.
  2. **[Low] No Python dependency lockfile** (`app/requirements.txt:1`) — Without a lockfile, installs aren't reproducible and can pull in unexpected package versions.

## Sample 2: `appsecco/dvna` (Damn Vulnerable NodeJS Application)

- **Folder:** `dvna/`
- **What FreeFix found (2 issues):**
  1. **[Low] Unpinned npm dependencies** (`package.json:16`) — Version ranges like `^` or `~` allow automatic updates that can introduce breaking changes or supply-chain risks.
  2. **[Low] No npm dependency lockfile** (`package.json:1`) — Missing `package-lock.json` means dependency trees aren't locked across environments.

> **Note:** Both repos are designed to demonstrate runtime/application-logic vulnerabilities (like SQL injection and XSS). `freefix` intentionally focuses only on the 6 configuration and hygiene issues listed above, which is why it cleanly surfaced 2 items in each repo with zero crashes or false alarms.
