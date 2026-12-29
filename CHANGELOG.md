# Change log

## 1.7.1 (2026-12-29)
- Baseline: when two runs did not load the same pages, reports say so.
- Baseline: CORS, API and two-account problems read "not rechecked", not "not found", unless every page of the baseline was loaded again.

## 1.7.0 (2026-12-29)
- Scans a website or app from outside, read-only, and passes or blocks the release: GitHub Action, command line and `runScan(config)`.
- Reports show the verdict as a gate, down when Blocked and up when Passed, as a PR comment, HTML, PDF certificate, Markdown and JSON.
- Buttons and forms that were not tested are named once, with the pages they are on.
- Checks for web security basics, and by name for Salesforce, SAP Fiori, AI / LLM, HIPAA, PCI, GDPR, WCAG and performance.
- Baselines (fail only on new problems), listed pages, signed-in scans, a two-account check and Slack, Teams or JSON alerts.
