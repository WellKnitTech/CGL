# Changelog

All notable changes to CGL are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are
`vX.Y.Z` Git tags, and the release workflow publishes the `## [X.Y.Z]`
section as the GitHub Release notes.

## [Unreleased]

## [5.1.0] - 2026-12-23

### Added

- **Linux disk/memory evidence stages** — `public/ftp_linux.py` (Tier 2
  worker) runs Sleuth Kit, Volatility 3, Plaso, and `bulk_extractor`
  stages over `disk_image` / `memory_image` collections inside the
  `analysis/` container, writing the same `CSVOutput/<collection>/*.csv`
  layout plus `.linux.COMPLETE` markers. `--doctor` reports the 12
  required tools by name; the Windows mill (`ftp_5_0.py`) classifies and
  hashes these collections and queues them instead of extracting them.
  See `docs/linux-worker-runbook.md`.
- **EZ Tools (Eric Zimmerman)** — `public/ftp_win/ez.py` registry plus
  `run_ez_tools` in `public/ftp_windows.py` for `velo_windows`,
  `velo_files`, and `velo_offline` collections, gated on artifact
  presence and run before Hayabusa. See `docs/ez-tools.md`.
- **Synology generalization** — hidden `.SYNOCONNDB` / `.SYNOSYSDB`
  (with WAL) under `var/log/synolog` are converted to CSV, and
  `/root/.ash_history` is parsed alongside the existing UAC handling.
- **Cloud log classification** — AWS CloudTrail JSONL (`cloud_aws`),
  plus GCP, Azure, and Microsoft 365 log shapes, classify and parse to
  `cloud_events.csv` instead of falling through to `unknown`.
- **Release packaging** — `npm run release` (`scripts/release.mjs`)
  builds a deterministic `dist/cgl-<version>.zip` (allowlisted mill
  files only) plus `dist/SHA256SUMS`, with version guards across
  `VERSION`, `package.json`, the case DB, and the Python version test.

### Known limitations

From the v5.1.0 external-tester readiness gate
(`docs/release-readiness-5.1.0.md`, PASS with recorded limitations):

- The `analysis/` Docker image build and a real ext4 smoke test were
  not verified (no container daemon available in the test environment);
  only fake-tool `--doctor` checks were run.
- `cgl.ps1` / `cgl-open.ps1` were byte-compared against the source
  tree and balance-checked, not executed — no Windows VM or `pwsh`
  was available.
- The Python 3.10+ floor was not re-verified; all checks ran on
  Python 3.14.9.
- `npm run test` passed on the readiness run (313 tests), but the CI
  header comment still describes legacy brand/Grok-PWA fixture
  failures; re-check before the next release. The gated suites
  (typecheck, lint, `build:dev`, `test:mill`, Python tests,
  `py_compile`) are what CI enforces.
