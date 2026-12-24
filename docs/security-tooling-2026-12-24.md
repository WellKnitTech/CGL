# Security tooling enablement — 2026-12-24 (S3)

Repo: `WellKnitTech/CGL` (public). Verified live 2026-12-24 against `ee568bf`.

## Done in-repo (committed `ee568bf`)

- `.github/dependabot.yml` — npm ecosystem, weekly (Mon 09:00 UTC), minor/patch
  grouped, `open-pull-requests-limit: 10`. No ignore rules: S1 triage made no
  deferral verdicts.
- `.github/workflows/codeql.yml` — javascript-typescript + python, push/PR to
  `main` (path-filtered), weekly schedule, `workflow_dispatch`, permissions
  `security-events: write`, `actions: read`, `contents: read`. YAML-validated.
- CodeQL first run already succeeded on the `ee568bf` push: runs
  `51461961449` / `51461926339`, `completed` / `success`, 0 code-scanning alerts.

## NOT enabled — API calls returned 403 (PAT scope)

The `gh` token has `admin: true` on the repo but lacks the scope GitHub
requires to change security settings ("Resource not accessible by personal
access token"). `security_and_analysis`, `private_vulnerability_reporting`,
`vulnerability_alerts`, and `automated_security_fixes` are still `null` in
`gh api repos/WellKnitTech/CGL`. Do not treat any of these as enabled.

Exact failing calls (all run 2026-12-24):

```sh
# 403 — Resource not accessible by personal access token
gh api -X PATCH repos/WellKnitTech/CGL \
  -f security_and_analysis[advanced_security]=enabled \
  -f security_and_analysis[dependabot_security_updates]=enabled \
  -f security_and_analysis[secret_scanning]=enabled \
  -f security_and_analysis[secret_scanning_push_protection]=enabled \
  -f security_and_analysis[secret_scanning_delegated_bypass]=enabled \
  -f security_and_analysis[secret_scanning_validity_checks]=enabled \
  -f security_and_analysis[secret_scanning_non_provider_patterns]=enabled \
  -f security_and_analysis[secret_scanning_partner_patterns]=enabled \
  -f security_and_analysis[code_scanning_default_setup]=enabled

# 403 — same message
gh api -X PATCH repos/WellKnitTech/CGL \
  -f private_vulnerability_reporting=true -f vulnerability_alerts=true

# 403 — same message
gh api -X PUT repos/WellKnitTech/CGL/private-vulnerability-reporting

# 403 (GET) / 404 (PUT) — default-setup endpoint not usable with this token
gh api repos/WellKnitTech/CGL/code-scanning/default-setup
gh api -X PUT repos/WellKnitTech/CGL/code-scanning/default-setup \
  -f state=configured -f query_suite=extended
```

## Manual steps needed (repo admin, browser)

Settings → Security → Code security and analysis, enable:

1. Dependency graph (already on — Dependabot alerts queryable).
2. Dependabot alerts + Dependabot security updates.
3. Secret scanning + push protection (+ delegated bypass / validity checks /
   partner patterns as desired).
4. Code scanning — keep the `codeql.yml` workflow (do not also enable the
   default setup; the workflow is the configured analysis).
5. Private vulnerability reporting.
6. Automated security fixes (requires Dependabot security updates).

A PAT with `admin:repo` (classic) or an equivalent fine-grained permission
can then be used to re-run the calls above and verify via
`gh api repos/WellKnitTech/CGL --jq .security_and_analysis`.

## Live verification (2026-12-24)

- `gh api repos/WellKnitTech/CGL/actions/workflows` — CodeQL
  (`.github/workflows/codeql.yml`, `active`), plus CGL CI, Release,
  Dependabot Updates, Dependency Graph.
- Open Dependabot alerts: 0. Open code-scanning alerts: 0.
  Secret-scanning alerts endpoint returns `[]` (feature state unverified
  while `security_and_analysis` is null).
