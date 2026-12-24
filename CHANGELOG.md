# Changelog

All notable changes to CGL are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are
`vX.Y.Z` Git tags, and the release workflow publishes the `## [X.Y.Z]`
section as the GitHub Release notes.

## [Unreleased]

### Added

- **Evidence-expansion kinds (I1–I8)** — 9 new collection kinds on the
  stdlib-only Windows mill, each writing `CSVOutput/<collection-name>/*.csv`
  and never running Hayabusa/RECmd/EZ: `network_flow` + `zeek`
  (`network_flows.csv`, `zeek_<path>.csv`), `email_mailbox`
  (`.mbox`/`.eml` → `email_messages.csv` / `email_attachments.csv`),
  `browser_artifacts` (read-only SQLite copy, allowlisted tables →
  `browser_history.csv` / `browser_downloads.csv` / `browser_cookies.csv`),
  `identity_logs` (Okta / Google Workspace / Entra → `identity_events.csv`),
  and `database` (SQLite schema-only → `database_tables.csv`).
  `network_pcap`, `mobile_backup`, and `container_image` are hash/list-only
  inventories queued for the worker. Workbench: kind/stage labels, 9
  fictional demo cases (`cbravo` only), and artifact surfacing for the new
  CSV outputs. See `docs/evidence-expansion-spec.md`.
- **Evidence-expansion limitations** — no pcap dissection, binary
  NetFlow/IPFIX, Parquet, PST/OST/EDB/MSG parsing, encrypted backups,
  container layer unpacking, or database row content; those formats queue
  or flag instead of parsing (spec §6).

### Security

- **Dependabot alerts cleared (15 → 0 open)** — `vite` 8.3.5 → 8.4.5,
  `better-auth` 1.6.30 → 1.7.31 (genericOAuth providers migrated to the
  first-class `signIn.social` / `signInSocial` API), `zod` 4.5.4 → 4.6.7,
  plus `npm overrides` for `cross-spawn` 7.1.1 and `semver` 6.3.2 / 7.8.6,
  and `typescript-eslint` ^8.77.0 (minimatch 11.0.22). `npm audit`:
  0 vulnerabilities. Verified live 2026-12-24: all 15 S1 alert numbers
  closed on GitHub, none dismissed (S1 issued no dismiss verdicts).
- **Security tooling (in-repo)** — Dependabot config (npm, weekly,
  grouped minor/patch) and a CodeQL workflow (javascript-typescript +
  python, push/PR + weekly). CodeQL runs green on `main` with 0
  code-scanning alerts. Secret-scanning / push-protection,
  Dependabot security updates, private vulnerability reporting, and
  automated security fixes still require a repo-admin Settings change —
  the available PAT returns 403 for those API calls; exact calls and
  manual steps are in `docs/security-tooling-2026-12-24.md`.

### Fixed

- **CI `npm ci` lockfile sync** — the lockfile was missing the optional
  peer entry `node_modules/nitro/node_modules/lru-cache@11.6.6`
  (unstorage peer), which npm 12 tolerated but CI's npm rejected.
  Regenerated the lockfile with npm 10; `npm ci` now passes under both.
- **Lint** — removed an unused `HayabusaHit` import in `pipeline.ts`;
  lint is 0 errors / 0 warnings.

### Changed

- **CI runs the full test suite** — replaced the focused-subset
  workaround with `npm test` (313 tests: scripts, strip-types, mill),
  and added an `npm audit` gate (fail on critical, warn on high).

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
