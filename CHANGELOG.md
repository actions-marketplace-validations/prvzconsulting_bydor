# Change log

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
