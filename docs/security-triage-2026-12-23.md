# Security / quality triage — 2026-12-23

Re-verified live against `WellKnitTech/CGL` at `72c281e` (v5.1.0, `origin/main`)
on 2026-12-23T21:54:12Z. Baseline from the S1 card was re-queried, not trusted:
it was essentially correct, with two corrections — **21 closed Dependabot alerts
(not 20)**, and the CVE ids below are from the GitHub Advisory Database
(`GET /advisories/{GHSA}`), since the Dependabot alert payload returns
`cve_id: null` for every open alert.

Raw API snapshot saved (not committed — it is regenerable API output):
`/opt/data/cache/scratch/cgl-s1-snapshot/` — `dependabot-open.json`,
`dependabot-closed.json`, `code-scanning.json` (+`.err`),
`secret-scanning.json`, `repo.json`, `workflows.json`,
`branch-protection.json` (+`.err`), `advisory-*.json`, `npm-audit-*.json`.

**Nothing was upgraded, dismissed, or fixed in this card.** Verdicts only;
upgrades are S2, tooling enablement is S3. No alert was dismissed on GitHub.

## Live state

| Source | Result |
|---|---|
| Dependabot open (`GET /repos/WellKnitTech/CGL/dependabot/alerts?state=open`) | **15 open** — 3 critical, 6 high, 3 medium, 3 low. All npm. |
| Dependabot closed | 21 closed (4 critical, 7 high, 8 medium, 2 low). |
| Code scanning (`…/code-scanning/alerts?state=open`) | **HTTP 404 `{"message": "no analysis found"}`** — no CodeQL analysis has ever run. No CodeQL workflow exists (only `ci.yml`, `release.yml`). |
| Secret scanning (`…/secret-scanning/alerts?state=open`) | `[]` — no open alerts. **Caveat:** this only proves no *detected* secrets; see `security_and_analysis` below. |
| Repo metadata (`GET /repos/WellKnitTech/CGL`) | `security_and_analysis: null`, `visibility: public`, default branch `main`. Features are not enabled via API. |
| Workflows (`…/actions/workflows`) | `CGL CI` (active), `Release` (active), plus dynamic `Dependabot Updates` / `Dependency Graph`. No CodeQL, no dependency-review workflow. |
| Branch protection (`…/branches/main/protection`) | **HTTP 403 `Resource not accessible by personal access token`** — **unverified**. Do not claim branch protection is on or off. |
| `.github/dependabot.yml` | Absent (verified on disk and via the workflow list). |
| `npm audit --omit=dev` (local, current lockfile) | **6 total: 2 critical, 1 high, 1 moderate, 2 low** — matches baseline. (`npm audit` all: 14 total.) |

## Open alerts

Installed versions from `package-lock.json`; direct/transitive from
`package.json` + lockfile parent chains. "First patched" is the
`first_patched_version` from the alert's
`.security_advisory.vulnerabilities[]` (where an advisory lists several
version branches, the row for the installed branch is shown).

| # | Severity | Package | Direct / transitive | Installed | First patched | GHSA / CVE |
|---|---|---|---|---|---|---|
| 34 | critical | vite | **Direct** (`devDependencies`, `^8.3.5`) | 8.3.5 | 8.3.7 | GHSA-p4f5-76q4-ffq7 / CVE-2026-140097 |
| 27 | critical | cross-spawn | Transitive, dev-only — via `eslint` (`^7.0.6`) | 7.0.6 | 7.1.0 | GHSA-ghv9-86vm-4v8m / CVE-2026-137199 |
| 19 | critical | better-auth | **Direct** (`dependencies`, `~1.6.30`) | 1.6.30 | 1.7.7 | GHSA-965c-763c-88jm / CVE-2026-114607 |
| 35 | high | better-auth | Direct | 1.6.30 | 1.7.16 | GHSA-q747-mqgr-4gh7 / CVE-2026-141323 |
| 30 | high | cross-spawn | Transitive, dev-only — via `eslint` | 7.0.6 | 7.1.1 | GHSA-w3gc-668g-rf8f / CVE-2026-137197 |
| 29 | high | cross-spawn | Transitive, dev-only — via `eslint` | 7.0.6 | 7.1.0 | GHSA-m6qr-m48x-3xhh / CVE-2026-137198 |
| 17 | high | better-auth | Direct | 1.6.30 | 1.7.7 | GHSA-r4xp-prcw-77qf (no CVE) |
| 12 | high | better-auth | Direct | 1.6.30 | 1.7.0-rc.3 (pre-release) | GHSA-q84f-53jg-9ppm (no CVE) |
| 11 | high | zod | **Direct** (`dependencies`, `^4.4.0`) | 4.5.4 | 4.6.6 | GHSA-mrhx-c7xc-m3w5 / CVE-2023-54404 |
| 32 | medium | semver | Transitive — `6.3.1` via `@babel/core` (prod-reachable, `npm audit --omit=dev` flags it); also `7.8.5` dev-only via `@typescript-eslint/typescript-estree` | 6.3.1 / 7.8.5 | 6.3.2 / 7.8.6 | GHSA-rfgr-cjwv-66j6 / CVE-2026-137201 |
| 28 | medium | minimatch | Transitive, dev-only — vulnerable instance is `10.2.6` via `@typescript-eslint/typescript-estree` (`3.1.5` via eslint is below the affected range) | 10.2.6 | 11.0.8 | GHSA-c859-jr93-m5j4 / CVE-2026-140006 |
| 26 | medium | minimatch | Transitive, dev-only — same `10.2.6` instance | 10.2.6 | 11.0.1 | GHSA-g3hv-75wg-m249 / CVE-2026-118764 |
| 15 | low | better-auth | Direct (advisory is on the adapter packages) | 1.6.30 | 1.7.7 | GHSA-44jh-23m7-hpcf (no CVE) |
| 14 | low | @better-auth/drizzle-adapter | Transitive — pinned `1.6.30` via `better-auth` | 1.6.30 | 1.7.7 | GHSA-44jh-23m7-hpcf (no CVE) |
| 13 | low | @better-auth/kysely-adapter | Transitive — pinned `1.6.30` via `better-auth` | 1.6.30 | 1.7.7 | GHSA-44jh-23m7-hpcf (no CVE) |

Note on #34's scope: Dependabot reports vite as `runtime`, but in
`package.json` it is a `devDependency` only (the lockfile omits the `dev`
flag because vite is a peer of several runtime packages). The distinction
matters for exploitability, not for the verdict.

## Exploitability in this app

- **better-auth (#19, #35, #17, #12, #15, #14, #13) — the real auth path.**
  `src/lib/auth/server.ts` runs `betterAuth()` with the `genericOAuth`
  plugin (broker federation to Google/X), `bearer()`, and
  `tanstackStartCookies()`. #19 (OAuth `state` usable as a Magic Link to
  sign in as another user) is **directly relevant**: genericOAuth is
  enabled and this is a session-takeover class bug. #17 (OAuth Proxy
  impersonation) and #12 (device-login approval) and #35 (phone-number
  claim) affect plugins that a grep of `src/`, `scripts/` finds **not
  enabled** in this app (`oauthProxy`, `deviceAuthorization`,
  `phoneNumber`, `magicLink` all absent) — so they are not exploitable as
  configured, but a single version bump clears all seven alerts, so there
  is no reason to defer them. #13/#14/#15 (rate-limit bypass via concurrent
  requests on PostgreSQL adapters): the app uses a raw `pg` `Pool` when
  `DATABASE_URL` is set and PGLite otherwise — neither goes through the
  kysely/drizzle adapter entry points the advisory names — but again the
  fix is the same bump. **Do not stop at 1.7.0-rc.3** (the first patched
  version for #12): S2 should target a stable ≥ 1.7.16 so #35 is cleared
  too, and re-run the auth tests — this is a behaviour-bearing upgrade.
- **vite (#34) — dev-server only, but network-exposed by design.**
  Vite is never shipped: `scripts/release.mjs` zips an explicit allowlist
  (Python mill + launchers), and production uses `vite build` only.
  However, `vite.config.ts` sets `server.host: "0.0.0.0"` (the
  live-preview contract) and `npm run dev` passes `--host 0.0.0.0`. So a
  dev/preview instance reachable on the LAN is exactly the
  "network-exposed development server" the advisory describes. Fixing is a
  patch bump (`^8.3.5` → 8.3.7, peers already allow `^8`); do not dismiss
  on "dev-only" grounds while `0.0.0.0` is the default bind.
- **zod (#11) — direct, runtime.** Imported in `src/lib/ftp/mill-functions.ts`,
  `src/lib/settings/functions.ts`, `src/lib/preview-host-bridge.ts`,
  `src/lib/iris/functions.ts` for request/input validation. The DoS needs
  an attacker-controlled oversized constrained collection, so exposure is
  bounded by what those handlers accept — but the patch (4.6.6) is
  in-range for `^4.4.0` and cheap. Fix.
- **cross-spawn (#27, #30, #29) — dev-only, Windows-relevant.** Only via
  `eslint` (dev tooling), never in the shipped mill (which is Python
  stdlib). The Windows batch/argument-injection bugs bite only if a
  Windows developer runs the lint toolchain with attacker-controlled
  filenames/arguments — plausible on the Windows lab VMs this project
  targets, so fix via `npm overrides` / eslint-chain update rather than
  dismissing. Patch 7.1.1 clears all three.
- **semver (#32) — transitive ReDoS.** The `6.3.1` instance reaches
  production installs via `@babel/core`, but no first-party code calls
  `semver` directly (grep: none in `src/`/`scripts/`); exposure is
  build-time parsing of version ranges. `7.8.5` is dev-only. Fix via
  overrides (6.3.2 / 7.8.6) in S2 if the parents accept them; if a parent
  pins the old range, record the blocker instead of forcing a break.
- **minimatch (#28, #26) — dev-only lint tooling.** Only the `10.2.6`
  instance (via `@typescript-eslint/typescript-estree`) is in range;
  the `3.1.5` eslint instance is not. Glob parsing runs on local files
  during lint, not on untrusted input. Lowest urgency, but a single
  override/update of the typescript-eslint chain clears both — fix in S2,
  do not dismiss.

## Verdicts (S2 to execute; none dismissed)

| Alert(s) | Verdict | Priority | Justification |
|---|---|---|---|
| #19 | **FIX** | P0 | Critical session takeover in the enabled genericOAuth flow. |
| #34 | **FIX** | P0 | Critical RCE; dev server is bound to `0.0.0.0` by design. Patch bump only. |
| #17, #12, #35, #15, #14, #13 | **FIX** (one bump) | P0/P1 | Same `better-auth` upgrade clears all; several plugins not enabled, but the bump is the same work and #19 forces it anyway. Target stable ≥ 1.7.16, re-run auth tests. |
| #11 | **FIX** | P1 | Direct runtime dep, in-range patch 4.6.6. |
| #27, #30, #29 | **FIX** | P1 | Dev-only but Windows-relevant; override to 7.1.1. |
| #32 | **FIX** | P2 | Transitive ReDoS; override 6.3.2 / 7.8.6 if parents allow, else record blocker. |
| #28, #26 | **FIX** | P2 | Dev-only lint tooling; update typescript-eslint chain / override to ≥ 11.0.8. |

No **dismiss** verdicts: every alert has a published patch, none is
provably unreachable in a way that survives the next feature addition
(e.g. enabling `deviceAuthorization` or `phoneNumber` would reactivate
#12/#35), and the cost is one coordinated dependency pass. No **defer**
verdicts either — deferring would only be defensible if a patch forced a
major-version break, which none does here (better-auth needs care, not a
deferral).

## Missing tooling (S3 to enable)

1. **`.github/dependabot.yml`** — absent. Without it there are no grouped
   minor/patch PRs; security updates still arrive as alerts, but nothing
   proposes the fix. (Dependabot *alerts* themselves are working — 36
   alerts exist.)
2. **CodeQL** — no workflow, no analysis (404). Nothing scans the TS or
   Python code.
3. **Secret scanning / push protection** — `security_and_analysis: null`;
   the `[]` result above cannot be taken as evidence the feature is on.
4. **Branch protection** — unverified (403, PAT scope). Check manually in
   Settings → Branches; do not assume it is set.
5. **Private vulnerability reporting / automated security fixes** — not
   verifiable from the repo payload; enable in S3 where the token allows,
   record 403s otherwise.

## S2 handoff

Direct bumps: `vite` 8.3.5 → ≥ 8.3.7, `better-auth` ~1.6.30 → stable
≥ 1.7.16 (clears #19, #17, #12, #35, #15, #14, #13), `zod` 4.5.4 → ≥ 4.6.6.
Transitive via overrides/audit-fix: `cross-spawn` → 7.1.1, `semver`
→ 6.3.2 / 7.8.6, `minimatch` → ≥ 11.0.8. Then re-run `npm audit` and
`dependabot/alerts?state=open` and the full gate set; do not dismiss any
alerts on GitHub in S2 either.
