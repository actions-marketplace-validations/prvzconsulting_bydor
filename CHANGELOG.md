# Change log

## Unreleased
- The HTML report and PDF certificate show the Bydor mark and the verdict as a gate: down and red when Blocked, up and green when Passed.
- Reports link to the GitHub repository, and every PDF page has a footer with the mark, the link and the page number.

## 1.6.0 (2026-12-26)
- List the addresses to scan: `--page` (repeatable), `--pages-file`, Action input `pages`. Screens after `#` are scanned separately.
- Reports list, page by page, the buttons and forms Bydor saw and did not click or send (`notClicked` in JSON). This never changes the result.
- Two-account check: `--second-auth-state` (Action input `second-auth-state`) reports records that a second signed-in user can read but should not (`access/other-user-data`, warning). Read-only.
- README: a sample report, certificate and screenshot from a demo site with planted problems.

## 1.5.0 (2026-12-26)
- Run Bydor without cloning it: `npx github:prvzconsulting/bydor#v1 <url> --framework web`. A missing Chromium is downloaded on the first run.
- `--version`.
- Vulnerable-library data refreshed.

## 1.4.1 (2026-12-26)
- Baseline: CORS, API and header findings that quote an address now match when one run loads one page and another loads several.

## 1.4.0 (2026-12-26)
- Fail only on new problems: `--save-baseline` saves a run, `--baseline` judges later runs against it (Action inputs `save-baseline`, `baseline`).
- On pull requests the baseline is read from the target branch.
- Reports mark findings New or Known. The certificate still judges the run on its own.
- Optional `--confirm-fixed <name>`, printed only against what the run did not recheck.

## 1.3.1 (2026-12-25)
- Fewer false alarms: links inside closed sections, and the page behind an open pop-up window, are no longer reported as covered.
- Libraries inside Salesforce's own components are reported as supplied by the platform (information), not as yours to upgrade.
- "Skip to content" links that show only on keyboard focus are no longer reported as covered.
- Page data that only names `dangerouslySetInnerHTML` is no longer read as AI output being written as raw HTML.

## 1.3.0 (2026-12-25)
- New performance checks, information only: compression, caching, oversized images, heavy scripts, repeated API calls and development builds.
- `framework: performance` or `perf-<check>` alone runs only performance; with other names it runs both. CLI shortcut: `perf <check|all> <url>`.
- Performance reports list what was checked. A performance-only certificate is titled "Performance Check" and says security was not checked.

## 1.2.0 (2026-12-25)
- `framework` is required and there is no auto-detection: name `web`, `salesforce`, `fiori`, `ai`, `hipaa`, `pci`, `gdpr`, `wcag`, or a comma list.
- The `compliance` input and `--compliance` flag are removed; name the areas in `framework`.
- New `disable-checks` setting switches a check off, and the report says which were off.
- A warning when a site uses Salesforce, SAP Fiori or AI that was not named.
- One report: pick the issues and download PDF, HTML, Markdown or JSON, full or summary. The separate executive report is removed.
- Reports say when a scan was signed in. Signed in, a page that answers 403 is an "access refused" warning, not a critical; 401 still fails.
- One entry per problem in every check, with each page list printed once.
- A crawl tries top-level pages first, then the page types with the most addresses.

## 1.1.1 (2026-12-24)
- One entry per problem on noisy sites, a readable appendix, fewer false alarms.

## 1.1.0 (2026-12-24)
- Executive report, grouped findings, plainer evidence, fewer false alarms.

## 1.0.3 (2026-12-24)
- More secret rules, four exposure checks, fewer false alarms.

## 1.0.2 (2026-12-23)
- The private-network guard also covers redirects and WebSockets.

## 1.0.1 (2026-12-20)
- A slow session-state read at the end of a scan no longer fails the whole scan.

## 1.0.0 (2026-12-19)
- First release.
