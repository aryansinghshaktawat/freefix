# Changelog

All notable changes to freefix are documented here.

## [Unreleased]

- HTML report header now summarises fix status across all active findings:
  applyable diffs, masked diffs using `freefix patch --reveal`, and
  commands-only findings (including items below the top-10 card cutoff).

## [0.1.0] - 2026-12-16

### Added

- Offline `freefix scan` CLI for repositories and AWS account exports, with
  deterministic `--now`, `--exclude`, `--fail-on` and `--max-file-bytes`.
- Six detectors covering hardcoded secrets (including GitHub, Slack and Stripe
  token shapes), committed credentials, unpinned Python/npm dependencies,
  public S3 storage, account basics and debug settings in production.
- Secret masking, in-memory secret registry, redacting log filter and a leak
  gate over output files and console text.
- Unified diff builder with secret guard and `freefix patch <id> --reveal`.
- Status-based prioritisation (`score = exposure × ease`), suppression parser
  with required reasons/expiry/stale handling, and stable finding IDs.
- Self-contained HTML report (top 10), full JSON/CSV reports and combined
  `fixes.patch` output.
- Broken-repo and AWS account fixtures, regression suite and generated
  `outputs/` (13 active findings, 1 suppressed npm lock-drift finding).
- Repository hygiene: LF line endings via `.gitattributes`, CI workflow and
  branching model (`main`, `develop`, `feature/*`, `release/*`).
