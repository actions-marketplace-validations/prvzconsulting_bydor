# Testing Bydor locally ($0, no Docker, no cloud minutes)

Bydor is a **composite** GitHub Action: Node + Playwright run natively. It makes requests to your `target-url` (plus assets that page itself loads), and to any login or webhook URL you configure. No telemetry, analytics or license checks exist in the code. Otherwise the only other host it can contact is `api.github.com`, and only to post the PR comment.

## 1. Setup
```powershell
npm install
npx playwright install chromium     # one-time browser download (Playwright pinned to 1.66.1)
npm run build                        # tsc -> dist/ (composite action runs dist/index.js)
```
> `dist/` must be **committed** to the repo: the composite action runs `dist/index.js` without a build step. Re-run `npm run build` before each commit that changes `src/`.

## 2. Run the vulnerable fixture
```powershell
npm run fixture                      # http://localhost:3000
$env:FIXTURE_EXTRA = "1"; npm run fixture   # optional: also serves a bad /api/users (wildcard+credentials CORS, unauthenticated PII)
```
Planted: fake `sk_live_…` key in `/app.js`, no CSP/HSTS, `/.env` exposed, 640px button overflowing on mobile.
Decoys that must NOT be flagged: Stripe `pk_live_…` and a Supabase `anon` JWT.

## 3. Scan it from the CLI
```powershell
npm run test:local -- http://localhost:3000 --framework web
npm run test:local -- http://localhost:3000 --framework web --fail-on warning --output report.md
npm run test:local -- https://preview.example.com --framework web --headers '{"x-vercel-protection-bypass":"TOKEN"}'
npm run test:local -- https://staging.example.com --framework web --auth user:pass
```
Exit codes: `0` pass, `1` gate failed, `2` error. The fixture is expected to **fail** the gate (critical findings).
You can also exercise the compiled action entrypoint: `$env:'INPUT_TARGET-URL'` is awkward in PowerShell, so use bash: `env "INPUT_TARGET-URL=http://localhost:3000" "INPUT_FRAMEWORK=web" node dist/index.js`.

The built command is `node dist/cli.js <url> --framework web`, which is what `npx` runs.

`--framework` is required (see the README). Switch a single check off with `--disable-checks secrets,cors`.

## 4. Pull request check
`.github/workflows/ci.yml` builds and tests Bydor on every pull request and push to `main`. `.github/workflows/bydor.yml` is a demo you start by hand (Actions > bydor > Run workflow): it starts the fixture, runs the action against `http://localhost:3000`, and the job fails on criticals, which is expected for the fixture. For a real preview, remove the "Start fixture" step, set `target-url` and trigger it on `pull_request` (use `extra-headers` / `basic-auth` secrets for protected previews).

Notes: PRs from forks get a read-only token, so the comment is skipped with a warning (the report still appears in the job summary). The workflow needs `pull-requests: write`, already set.

## 5. Multi-page scans and PDF certificate
```powershell
npm run test:local -- https://preview.example.com --framework web --max-pages 10 --pdf
```
The crawler follows same-origin `<a href>` links, one page at a time. It skips downloads and logout, delete, remove and unsubscribe paths. Routes reachable only through buttons or `#/` hash routing are not discovered; name them with `--page` (repeatable) or `--pages-file`. Headers and CORS are checked once for the origin; headers are read from the entry page.

## 6. Two users and the "not tested" list
`test-fixture/two-users.ts` is a small app with two users and planted leaks; `npm test` drives it (`test/access.test.ts`). To check your own app, save two sessions and pass `--auth-state` and `--second-auth-state` (see the README). Every report also lists the buttons and forms that were not clicked.

## Allowlist
Copy `.bydor.example.json` to `.bydor.json`. `ignoreRules` match finding ids (`*` globs allowed, e.g. `layout/overflow-*`); `ignorePatterns` are regexes tested against a finding's location/title/detail.

## What Bydor sends
- `extra-headers` and `basic-auth` go only to the target origin, never to third-party hosts.
- With `--max-pages` above 1, GET navigations to linked same-origin pages; with `--page` or `--pages-file`, to each address you list.
- With `--second-auth-state`: a second browser session loads pages as that user, and addresses the first user's pages asked for are retried with GET, signed out and as the second user.
- If you configure them: the login page (form login) and your Slack, Teams or JSON webhook URLs (POST).
- API QA: GET requests to operations in an OpenAPI document (from `--openapi`, or `/openapi.json` / `/swagger.json` on the target), and a GraphQL introspection query (GET, then POST) to `/graphql`.
- Active GET probes: `/.env`, `/.git/config`, `/swagger.json`, `/openapi.json`, and same-origin `/api/*`/GraphQL endpoints with a fake `Origin` header (CORS test).
- Nothing is ever clicked or submitted, apart from your own login form.
- Secrets in reports are redacted (prefix + length) so the PR comment never re-leaks them.
