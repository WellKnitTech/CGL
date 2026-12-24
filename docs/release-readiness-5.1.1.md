# Release-readiness report — v5.1.1

Date: 2026-12-24. Tester clone: fresh
`git clone --branch main https://github.com/WellKnitTech/CGL.git` at
commit `2cfad43` ("chore(release): prepare 5.1.1 — version bump +
CHANGELOG (no tag/publish)"). All commands below were run in that
fresh clone, not the working checkout, on hal0 (node v26.15.1,
npm 12.2.2, Python 3.14.9). This gate is for the 5.1.1 release
candidate; no tag or GitHub release was published (`git tag -l`
shows only `v5.0.0` and `v5.1.0`).

Patch justification: hardening/CI/docs only (EZ SHA256 fail-closed,
analysis-container + ext4 smoke + Python 3.10 CI, Dependabot/ESLint
closeout, release-workflow full-suite run). No new evidence kinds.

## Verdict

**PASS.** Every gated check passed in the fresh clone, and
`npm run release` produced a verifiable `dist/cgl-5.1.1.zip`.
Remaining known limitation: PowerShell entry points not executed
(no Windows VM / `pwsh` on hal0) — see §3.

## 1. Fresh-clone build and test battery

| Check | Command | Result |
|---|---|---|
| Install | `npm ci` | PASS (exit 0; `npm audit` 0 vulnerabilities) |
| Typecheck | `npm run typecheck` | PASS (exit 0) |
| Lint | `npm run lint` | PASS (exit 0 — 0 errors, 1 pre-existing `react-refresh` warning in `src/routes/index.tsx`) |
| Full test suite | `npm test` | PASS (exit 0 — 153 + 88 + 72 = 313 tests, 0 fail) |
| Python tests | `python3 -m unittest discover -s public -p 'test_*.py'` | PASS — 145 tests, OK |
| Syntax | `python3 -m py_compile public/*.py public/ftp_win/*.py` | PASS (exit 0) |
| Dev build | `npm run build:dev` | PASS (exit 0) |
| Release tests (extra) | `npm run test:release` (in working checkout) | PASS — 5 tests, 0 fail |

Version pins verified agreeing on `5.1.1`: `VERSION`, `package.json`
(+ `package-lock.json` root entries), `src/lib/ftp/case-db.ts`,
`public/test_version.py`, `scripts/release.test.mjs`, and the CI
ext4-smoke fixture `script_version`. The mills read `VERSION` at
runtime (`SCRIPT_VERSION`), so no other pin exists.

## 2. Release artifact smoke test

| Check | Command / evidence | Result |
|---|---|---|
| Build artifact | `npm run release` | PASS — wrote `dist/cgl-5.1.1.zip` (67,108 bytes) and `dist/SHA256SUMS`; hash `1c29c0db54fba243e76d14a277802940a34c37830eb4e145eb8c0046a60c8288` |
| Checksum | `(cd dist && sha256sum -c SHA256SUMS)` | PASS — `cgl-5.1.1.zip: OK` |
| Unzip | python `zipfile` extract to a clean directory | PASS — 13 entries: `VERSION`, `public/cgl.cmd`, `public/cgl.ps1`, `public/cgl-open.ps1`, `public/ftp_5_0.py`, `public/ftp_linux.py`, `public/ftp_windows.py`, `public/ftp_win/*.py`, `public/requirements.txt`; no `test_*`, caches, or web assets |
| Shipped version | `python3 public/ftp_linux.py --version` (from unzipped tree) | PASS — prints `5.1.1`, exit 0, matches `VERSION` |

## 3. Known limitations (not verified on hal0)

- **PowerShell parse/execution** — `cgl.ps1` / `cgl-open.ps1` were
  shipped unchanged since 5.1.0 and were byte-compared / balance
  checked there, not executed; no Windows VM or `pwsh` available
  here. Carried over from the 5.1.0 gate.
- **Analysis container / real ext4 smoke / Python 3.10 floor** —
  not re-run locally (no Docker daemon on hal0). These are now
  covered by CI jobs on `main` (green on `90d0931`: checks,
  Python 3.10 floor, Analysis container with the real ext4 smoke),
  which is the proof for 5.1.1; they were the 5.1.0 limitations
  this release closes.

## 4. Publish step (human)

A maintainer may now tag the pushed commit and push the tag:

```sh
git tag v5.1.1
git push origin v5.1.1
```

That triggers `.github/workflows/release.yml` (full `npm test`,
then `npm run release` and a GitHub Release). No tag was created
by this preparation.
