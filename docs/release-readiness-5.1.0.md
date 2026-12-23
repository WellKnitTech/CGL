# Release-readiness report — v5.1.0 (R3 external-tester gate)

Date: 2026-12-23. Tester clone: fresh `git clone --branch main
https://github.com/WellKnitTech/CGL.git` at commit `0cb991a`
("chore(release): harden and wire scripts/release.mjs packaging").
All commands below were run in that fresh clone, not the working checkout,
on hal0 (node v26.15.1, npm 12.2.2, Python 3.14.9). This gate is for the
5.1.0 release candidate; no tag or GitHub release was published.

## Verdict

**PASS with known limitations** (see §5). Every gated check passed. Two
stale README steps were fixed in the same commit as this report.

## 1. Fresh-clone build and test battery

| Check | Command | Result |
|---|---|---|
| Install | `npm ci` | PASS (exit 0) |
| Typecheck | `npm run typecheck` | PASS (exit 0) |
| Lint | `npm run lint` | PASS (exit 0) |
| Dev build | `npm run build:dev` | PASS (exit 0) |
| Mill tests | `npm run test:mill` | PASS — 72 tests, 0 fail |
| Python tests | `python3 -m unittest discover -s public -p 'test_*.py'` | PASS — 124 tests, OK |
| Syntax | `python3 -m py_compile public/*.py` | PASS (exit 0) |
| Release tests (extra) | `npm run test:release` | PASS — 5 tests, 0 fail |
| Full test script (extra) | `npm run test` | PASS on this run — 153 + 88 + 72 tests, 0 fail, exit 0 (see caveat in §5) |
| Dev server (extra) | `npm run dev` | PASS — `VITE ready`, HTTP 200 on a free port (18080). Port 8080 was occupied by a pre-existing hal0 service, so the default port was not used for this check. |

## 2. Release artifact smoke test

| Check | Command / evidence | Result |
|---|---|---|
| Build artifact | `npm run release` | PASS — wrote `dist/cgl-5.1.0.zip` (64,780 bytes) and `dist/SHA256SUMS`; hash `a9be822beae7de1420fb8ff0339f56fd3d1686a60e85bfa6324ec268d8d5cded` |
| Checksum | `(cd dist && sha256sum -c SHA256SUMS)` | PASS — `cgl-5.1.0.zip: OK` |
| Unzip | python `zipfile` extract to a clean directory (no `unzip` binary on hal0) | PASS — 13 entries: `VERSION`, `public/cgl.cmd`, `public/cgl.ps1`, `public/cgl-open.ps1`, `public/ftp_5_0.py`, `public/ftp_linux.py`, `public/ftp_windows.py`, `public/ftp_win/*.py`, `public/requirements.txt` |
| Shipped version | `python3 public/ftp_linux.py --version` (from unzipped tree) | PASS — prints `5.1.0`, exit 0, matches `VERSION` |
| Shipped doctor, no tools | `python3 public/ftp_linux.py --doctor` | Expected exit 1 — JSON reports `all_present: false`, 0/12 tools present (none installed on hal0) |
| Shipped doctor, fake tools | same command with 12 stub executables (`fls`, `mmls`, `fsstat`, `icat`, `img_stat`, `ewfinfo`, `affinfo`, `qemu-img`, `bulk_extractor`, `vol`, `psort`, `log2timeline`) on `PATH` | PASS — exit 0, `all_present: true`, 12/12 present, stub version strings reported |
| Shipped syntax | `python3 -m py_compile public/*.py public/ftp_win/*.py` (from unzipped tree) | PASS |
| Windows entry points | `diff` of `public/cgl.cmd`, `public/cgl.ps1`, `public/cgl-open.ps1` (unzipped vs fresh clone) | PASS — byte-identical; brace/paren balance 0/0. No `pwsh`/`powershell` on hal0, so PowerShell was not parse-checked by an interpreter (see §5) |

## 3. Secret / hygiene scan

| Check | Result |
|---|---|
| Zip contents | PASS — 13 entries; none match `node_modules`, `dist/`, `.env`, `case.db`, `case.json`, `__pycache__`, `.pyc`, `test_*` |
| Zip secret patterns | PASS — no hits for GitHub tokens, `sk-` keys, AWS `AKIA`, private-key headers, or Slack `xox*` tokens in any shipped file |
| Fresh tree | PASS — no `.env`, `.env.*`, `*.case.db`, or `*.case.json` outside `node_modules`/`.git`/`.vercel` (the latter two are gitignored build output; `npm ci`/`build:dev` regenerate them) |
| Tracked files | PASS — same secret-pattern scan over `git grep` (excluding `.grok/**`) found 0 matches. `.grok/app-env.json` is tracked sandbox metadata and contains only `VITE_AUTH_ENABLED: "false"`; the release zip excludes `.grok/` entirely |

## 4. README quickstart accuracy

Followed README Dev + Windows lab sections literally from the fresh clone.
Verified accurate: clone URL, `py -3 public\ftp_5_0.py` entry point and
flags, `public\cgl.cmd` / `public\cgl.ps1` (including `-RegisterTask` /
`-RegisterProtocol` and the 30-minute `IgnoreNew` schedule, confirmed in
`public/cgl.ps1`), `docs/appliance-runbook.md` link, and the
`tqdm`/`orjson`/`ijson` package names.

Fixed (this commit):

- Dev section: `npm install` → `npm ci` (reproducible install, matches the
  gate); `npx tsx --test src/lib/ftp/pipeline.test.ts` → `npm run test:mill`
  (runs both `pipeline.test.ts` and `conformance.test.ts`).
- Windows lab: `pip install -r requirements.txt` → `pip install -r
  public\requirements.txt` (the file lives under `public/`; the old path
  does not exist at the repo root).

## 5. Known limitations (not verified on hal0)

- **Docker build of `analysis/`** — not verified. A `docker` binary exists
  but `docker info` fails (no daemon); no `podman`/`dockerd` binaries.
- **Real ext4 smoke** — not verified (depends on the analysis container
  and real Sleuth Kit/Plaso tools; only fake-tool `--doctor` was run).
- **PowerShell parse** — `cgl.ps1`/`cgl-open.ps1` were byte-compared and
  balance-checked, not executed; no Windows VM or `pwsh` available here.
- **`npm run test` baseline** — `.github/workflows/ci.yml` still carries
  the comment that `npm test` includes "legacy brand/Grok-PWA fixture
  failures". On this fresh-clone run `npm run test` passed completely
  (313 tests, exit 0), so the comment appears stale as of `0cb991a`;
  it was not treated as a pass claim and should be re-checked before the
  next release. The gated suites (§1) are what CI enforces.
- **Python 3.10+ floor** — README claim not re-verified; all checks ran
  on Python 3.14.9.
