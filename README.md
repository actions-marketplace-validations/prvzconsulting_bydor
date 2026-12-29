# Bydor

An outside-in, black-box **Security & Production Readiness release gate**, delivered as a zero-Docker GitHub Action and CLI (Node.js 22+ and Playwright). Point it at a live URL. It sends no telemetry. It contacts your target, any login page or webhook you configure, and the GitHub API for PR comments; the browser also loads the third-party assets your page embeds.

## Sample report

[![Bydor report for a demo site: Blocked, with 3 critical issues and 4 warnings](examples/sample-report.png)](examples/sample-report.md)

This is the report for a small demo site with problems planted on purpose ([test-fixture/server.ts](test-fixture/server.ts)). Read it [here on GitHub](examples/sample-report.md), see the [PDF certificate](examples/sample-certificate.pdf), or download the [HTML report](examples/sample-report.html) and open it in a browser.

## What it checks

- **What the browser should not have:** [source maps, libraries with published holes, personal details in the page, trackers that ignore the US opt-out signal](#exposure-checks).
- **Secrets:** server keys in loaded code and API responses, secrets or cookies logged to the console, credentials in request URLs ([what is and is not detected](#secret-detection)).
- **DOM & XSS:** URL values reaching HTML or code execution sinks, unsafe script/iframe sources, `postMessage` misuse, `javascript:` links. This is high-confidence static analysis of inline and first-party scripts, not a full audit.
- **Headers & exposure:** CSP, HSTS, framing, cookie flags, `/.env`, `/.git`, API docs.
- **CORS & API data:** permissive CORS and unauthenticated sensitive JSON.
- **API QA:** OpenAPI endpoints that answer without authentication, sensitive fields in responses, cache/content-type hygiene, GraphQL introspection.
- **Layout & runtime:** desktop and mobile overflow, obscured controls, broken images, console and 5xx errors. A control is not called obscured when it is in a closed section, behind an open pop-up window, or a "Skip to content" link waiting for keyboard focus.
- **Compliance hygiene:** PCI-DSS checkout, HIPAA patient portal, GDPR pre-consent tracking and WCAG 2.x accessibility via axe-core, with PHI and card masking ([below](#compliance-hygiene-checks)).
- **Salesforce Experience Cloud / LWC:** with `framework: salesforce`, strictly passive checks of what a visitor's browser receives: exposed Apex controller names, guest-readable record payloads, verbose errors, debug mode, weak CSP and record IDs leaking to trackers ([below](#salesforce-experience-cloud--lwc-hygiene)).
- **AI / LLM integrations:** with `framework: ai`, strictly passive: provider keys sent from the browser or kept in storage, AI endpoints anyone can call, visible system prompts, raw provider errors and model output rendered as HTML ([below](#ai--llm-integration-hygiene)).
- **Performance:** with `framework: performance`, missing compression and caching, oversized images, heavy scripts, repeated API calls and development builds ([details](#performance)).
- **SAP Fiori / SAPUI5:** with `framework: fiori`, unsafe HTML controls, OData CSRF and `$metadata` exposure, hidden `$batch` failures and launchpad session hygiene ([below](#sap-fiori--sapui5-hygiene)).

## What is not tested: buttons and forms

Bydor follows links and never clicks a button or sends a form, because that could change data. Every report lists what that left untested, by name and page, for example:

> **/checkout** Buttons (2): “Pay”, “Decline”. Forms (1): “Finance”.

If one of them opens a screen with its own address, scan that address. Only buttons and forms marked up as such are listed, not clickable cards or rows.

## Secret detection

No scanner can find every secret: a secret is just text, and many keys that look secret are meant to be public. Bydor works at two levels.

**Known formats (critical).** Stripe, AWS, GitHub, OpenAI, Anthropic, Hugging Face, Replicate, Groq, xAI, private keys, the Supabase service_role JWT, database URLs with a password (PostgreSQL, MongoDB, MySQL, MariaDB, Redis), and `secrets/slack-token`, `secrets/slack-webhook`, `secrets/sendgrid-key`, `secrets/gitlab-token`, `secrets/npm-token`, `secrets/shopify-token`, `secrets/supabase-secret-key`, `secrets/twilio-api-key`, `secrets/google-oauth-secret`, `secrets/mailgun-key`. A Mailgun key is only recognised with "mailgun" just before it, because `key-` followed by 32 characters is too common on its own.

**Possible secrets (information only).** `secrets/possible-secret` points out a secret-sounding name (such as `clientSecret` or `dbPassword`) holding a random-looking value in the site's own pages and scripts, for services with no rule of their own. It shows the name and file, never the value.

- *Why information only:* it is a doubt, not a proof. Bydor never tries a key to see whether it works, and a wrong alarm should not fail a release.
- *Why a plain `apiKey` is not counted:* front ends commonly use that name for keys that are public by design. Qualified names such as `secretApiKey` are counted.
- *Also skipped:* public client keys, CSRF and pagination tokens, component style tokens and analytics site tokens.
- Turn it off with `"ignoreRules": ["secrets/possible-secret"]`.

A pass means none of the above was seen in what the page loaded. It does not mean the site holds no secret.

## Exposure checks

These report what was seen, and say what Bydor cannot know.

| Finding | Severity | What it means | What Bydor does not do |
|---|---|---|---|
| `headers/exposed-sourcemap` | Warning (Info if only file names) | A script's source map can be downloaded. Known secrets found only in the original source are reported as critical `secrets/*` findings | Know whether publishing it was intended. Maps on another host are not requested |
| `dom/vulnerable-library` | Warning (Info if every listed issue is low) | A script identifies itself as a version with published vulnerabilities | Test the hole, or see a vendor's patch that kept the version number. Copies shipped by Salesforce or SAP, including those inside Salesforce's own component bundles, are Info, since only the vendor can update them |
| `headers/private-data-in-page` | Info | Next.js, Nuxt-style or JSON data in the page holds several people's email, phone or birth date, or any password hash or social security number. Values are never shown | Know what the page is meant to show (a staff directory holds contacts) |
| `gdpr/tracker-despite-gpc` | Info | A known ad or analytics tracker still ran when the page was loaded again with Global Privacy Control, the "do not sell or share" signal | Say a law was broken. Only the entry page is checked, and not on signed-in scans |

The library list is a dated copy of [Retire.js](https://github.com/RetireJS/retire.js)'s data (Apache-2.0, see `data/NOTICE`); refresh it with `node scripts/update-vulnerable-libraries.mjs`.

## Choose what to check: `framework`

Every scan names what the site is. Nothing is chosen by detection. The basic checks (secrets, headers, CORS, DOM, API QA, layout and exposure) always run, unless you name only performance; each name adds its own checks.

| `framework` | Adds |
|---|---|
| `web` | nothing: a site that is none of the below |
| `salesforce` | Salesforce Experience Cloud / LWC |
| `fiori` | SAP Fiori / SAPUI5 |
| `ai` | AI / LLM integrations |
| `hipaa` | patient portal hygiene |
| `pci` | checkout and card hygiene |
| `gdpr` | tracking before consent |
| `wcag` | accessibility (axe-core) |
| `performance`, `perf-<check>` | [delivery and build checks](#performance). Named alone, nothing else runs |

Use a comma list for a site that is more than one, such as `salesforce,ai`. It is required: without it the scan stops and lists the names. If a scan sees Salesforce, SAP Fiori or AI traffic that was not named, it reports `scan/framework-not-named` (warning) and runs none of those checks. It does not warn about `hipaa`, `pci`, `gdpr` or `wcag`, so name each one you need.

**Switching a check off.** `--disable-checks` (Action input `disable-checks`) takes a comma list of: `secrets`, `dom-security`, `source-maps`, `libraries`, `page-data`, `headers`, `cors`, `api-qa`, `layout`, `salesforce-hygiene`, `fiori-hygiene`, `ai-hygiene`, `hipaa-hygiene`, `payment-hygiene`, `privacy-a11y`, `wcag`. The report then says which were off (`scan/checks-off`, information only).

## Performance

How your site is delivered and built. It reads what one page load already fetched: no extra requests, no load or stress testing, no score. Every finding is **information**, so it never fails a build.

Name it alone to check performance only, with no security, layout or compliance checks. The report says so, and its certificate is titled "Performance Check", not a release sign-off. Name it with others, such as `web,performance`, to run both.

| `framework` | Command line | Reports | Limitations |
|---|---|---|---|
| `performance` | `perf all <url>` | All six below | |
| `perf-compression` | `perf compression <url>` | Text, script, style and JSON files over 2 KB sent without gzip or Brotli | This site's own files only, not a CDN's or a third party's |
| `perf-caching` | `perf caching <url>` | Files with a build hash in their name that the browser keeps for less than 30 days | This site's own files only. A hash it does not recognise (short, or without two digits) is skipped, and so are files without a hash |
| `perf-images` | `perf images <url>` | Images over twice their shown size, with more than 100 KB beyond what a high-density screen needs | `<img>` only: not CSS backgrounds. Lazy images that never loaded are not seen |
| `perf-scripts` | `perf scripts <url>` | More than 500 KB of script (as sent) to open one page, own and third party | Size only: not how long the script takes to run, or how much of it is used |
| `perf-repeated-calls` | `perf repeated-calls <url>` | The same call to your own API three or more times in one page load | A page that polls on purpose is reported too. Nothing is clicked, so only calls made on load are seen |
| `perf-dev-build` | `perf dev-build <url>` | A Vite or Next.js development server, or a React or Vue development build | Other frameworks are not recognised, and a build with these signs removed is not caught, so no finding is not proof. Skipped on `localhost` |

```bash
npm run test:local -- perf dev-build https://app.example.com
npm run test:local -- perf images,scripts https://app.example.com --max-pages 10 --html --open
npm run test:local -- https://app.example.com --framework web,performance
```

In the GitHub Action, put the same names in `framework`:

```yaml
    framework: perf-dev-build     # or: performance, or web,performance
```

## Quick start

```yaml
- uses: prvzconsulting/bydor@v1
  with:
    target-url: https://preview.example.com
    framework: web                      # required, see above
    max-pages: '10'                      # optional, default 1
    pdf-report: bydor-certificate.pdf    # optional
```

Or run it once from your own computer, with nothing to clone (Node.js 22+ and git):

```bash
npx github:prvzconsulting/bydor#v1 https://preview.example.com --framework web --max-pages 10 --pdf --open
```

The first run downloads Chromium (a few hundred MB). On Linux, if the browser will not start, install its system libraries with `npx playwright@1.66.1 install-deps chromium`. From a clone of this repository, use `npm run test:local --` in place of `npx github:prvzconsulting/bydor#v1`.

## Fail only on new problems (baseline)

A site with old known problems can still use Bydor as a release gate. Save one run as the baseline, commit the file, and later runs fail only on what is not in it.

```bash
# choose a run: this writes bydor-baseline.json and does not fail
npm run test:local -- https://preview.example.com --framework web --max-pages 10 --save-baseline
# later runs: only new problems fail
npm run test:local -- https://preview.example.com --framework web --max-pages 10 --baseline bydor-baseline.json
```

```yaml
- uses: actions/checkout@v4            # for runs that are not pull requests
- uses: prvzconsulting/bydor@v1
  with:
    target-url: https://preview.example.com
    framework: web
    baseline: bydor-baseline.json      # pull requests read it from the target branch (needs contents: read)
    # save-baseline: new-baseline.json # writes this run; upload it with actions/upload-artifact, then commit it
```

- **The file is yours.** It holds the rule, severity, page path and a short hash for each place, no values, addresses of hosts or page text. Bydor writes it only when asked and never changes or commits it.
- **What fails** follows `fail-on`, counting only new critical and warning problems. A second problem of the same kind on a page is new, and so is a warning that became critical.
- **Pull requests** read the file from the target branch, so a pull request cannot add its own problem and pass. Changing the file takes effect once it is merged. This applies to `pull_request` and merge queue events; other events, such as `deployment_status`, read the checked-out file. A pull request can still edit the workflow itself, so protect that with review.
- **The certificate judges the run on its own.** Known problems that are still there count, so a run can pass the gate while its certificate says Blocked, and it says why.
- **Reports** mark findings New or Known, and say of each baseline rule whether it is still present, not found in this scan, or not rechecked (page not scanned, check off, or a page that would not load). "Not found" is not proof of a fix.
- **Confirming fixes.** `--confirm-fixed "Your Name"` (Action input `confirm-fixed`) prints your statement, marked as not verified by Bydor, only against what was not rechecked.
- **Public repositories:** anyone can read the file, including which pages have which kind of problem, and a hash of predictable text can be guessed. Fix serious problems rather than recording them.

**Limits.** Matching is by rule, page and the text of each place. If a build renames elements or files in a way Bydor does not recognise, an old problem can show as new; save the baseline again. Two identical places, such as two secrets of one kind in one file, count as one. A damaged or missing file is not used: every finding counts. After upgrading Bydor, changed wording can do the same, and the report says when the versions differ.

## API QA gate

```bash
npm run test:local -- https://staging.example.com --framework web --openapi ./openapi.json
# also inspect authenticated responses:
npm run test:local -- https://staging.example.com --framework web --openapi https://staging.example.com/openapi.json \
  --headers '{"Authorization":"Bearer <test-token>"}'
```

```yaml
- uses: actions/checkout@v4          # only needed for a spec file in your repository
- uses: prvzconsulting/bydor@v1
  with:
    target-url: https://staging.example.com
    framework: web
    openapi: openapi.json
    extra-headers: '{"Authorization":"Bearer ${{ secrets.QA_API_TOKEN }}"}'   # optional
```

`/openapi.json` and `/swagger.json` served by the target are picked up automatically, without the flag. JSON only (not YAML).

| Finding | Severity | Meaning |
|---|---|---|
| `api/unauth-endpoint` | Critical / Warning | A GET returned JSON data without credentials: critical if the spec requires security on it, warning if the spec declares no security anywhere |
| `api/sensitive-field-leak` | Critical | A response contains `password`, `passwordHash`, `secret`, `privateKey`, `resetToken`, `ssn` or `apiKey` (snake_case too) with an unmasked value |
| `api/cache-or-nosniff` | Warning | API JSON without `nosniff`, or authenticated/personal JSON without `Cache-Control: no-store` |
| `api/graphql-introspection` | Warning | `/graphql` returns its schema to an anonymous introspection query |

**Which endpoints should be protected?** Operations with `security` requirements in the spec. Operations marked `security: []`, or left without security in a spec that uses it elsewhere, are treated as public. If the spec declares no security at all, open routes are reported as warnings, except health, status, version, docs and login-style routes. Mark intentionally public routes with `security: []`.

**Safety.** Only `GET` operations are called; POST, PUT, PATCH and DELETE operations are never requested. The one POST is the fixed GraphQL introspection query. Requests go to the target origin only, whatever `servers` says. Every operation is tested; parameters are filled from spec examples, and operations without one are reported as not tested. A GET that changes data on your server will be called, so point this at staging.

For the unauthenticated test, headers in `--headers` whose names look like credentials (`Authorization`, `Cookie`, or containing API key, access key, secret, token, session or JWT) are removed. A credential under any other name would still be sent. Form login and `--auth-state` sessions apply to the browser only, not to spec endpoint requests.

**Read-only limits.** API QA only sends `GET` to the operations in the document, so authorization on write operations is **not** tested. To check authenticated responses, pass a test credential with `--headers` (Action input `extra-headers`).

## Upgrading from 1.1 or earlier

Version 1.2.0 changed what runs:

- `framework` is **required**. There is no auto-detection: name `web`, `salesforce`, `fiori`, `ai`, `hipaa`, `pci`, `gdpr`, `wcag`, or a comma list. A workflow without it fails with a message saying so.
- The `compliance` input and `--compliance` flag are **removed**. Put `hipaa`, `pci`, `gdpr` or `wcag` in `framework`. Before, these ran when a page looked like one they apply to; now they run only when named.
- New: `disable-checks` switches a check off, and the report says which were off.
- The separate executive report is removed.

## Compliance hygiene checks

These are **technical pre-merge sanity checks, not a legal assessment or certification** under PCI-DSS, HIPAA, GDPR, WCAG or the ADA. A passing result does not mean you comply. They read the pages the scan already loaded and never click, type or submit.

Each area is reported in its own section of the PR comment, HTML report, PDF certificate and webhook payloads (Area column: `Compliance · PCI-DSS`, `Compliance · HIPAA`, `Compliance · GDPR`, `Compliance · WCAG`, `Framework · Fiori/UI5`).

```bash
npm run test:local -- https://shop.example.com --framework pci,gdpr     # checkout and consent checks
npm run test:local -- https://portal.example.com --framework hipaa,wcag # patient portal and accessibility
```

These run only when named in `framework` (`pci`, `hipaa`, `gdpr`, `wcag`), and a named check treats **every** page as in scope.

| Finding | Severity | When |
|---|---|---|
| `payment/insecure-checkout` | Critical | A page with a payment SDK or checkout form is served over HTTP, or a checkout, cart or payment route references `http://` resources (localhost excluded) |
| `payment/raw-card-input` | Critical | A card number, CVV or expiry field (`autocomplete="cc-number"`, `cc-csc`, `cc-exp*`, or card/cvv/cvc names) is in your own page rather than a hosted payment iframe (PCI-DSS v4.0). Gift card, promo code, loyalty ID, cardholder name and zip fields are not flagged |
| `payment/checkout-csp-or-sri` | Warning | A page with a payment SDK has no restrictive `script-src`, or third-party scripts without `integrity` |
| `hipaa/phi-in-url-or-console` | Critical | `ssn`, `mrn`, `dob`, `patient_id`, `diagnosis`, `icd10`, `prescription` or `insurance_id` with a value, or an SSN-shaped value (`XXX-XX-XXXX`), in a URL or the console. Values are never reported |
| `hipaa/third-party-tracker` | Warning | Google Analytics/Tag Manager, Meta, DoubleClick, TikTok, Hotjar, Mixpanel or Segment requests on a signed-in page or a portal route (`/patient`, `/portal`, `/ehr`, `/clinic`, `/medical`, `/intake`, `/health`, `/chart`, `/appointment`, `/telehealth`) |
| `hipaa/cacheable-portal-page` | Warning | Such a page or its data lacks `Cache-Control: no-store` |
| `gdpr/pre-consent-tracker` | Warning | Analytics or ad requests (Google Analytics, Meta, TikTok, DoubleClick, Clarity, Hotjar) or tracking cookies (`_ga`, `_gid`, `_fbp`, `_fbc`, `_tt_enable_cookie`, `hubspotutk`, `ajs_anonymous_id`, …) before any consent. Essential cookies (`__Host-*`, `csrf*`, `session*`, `next-auth*`, `sb-*`, `cf_clearance`) are never flagged |
| `a11y/wcag-violation` | Critical / Warning | An axe-core rule for WCAG 2.0, 2.1 or 2.2 level A or AA failed on the desktop page. axe impact `critical` is a Critical finding, `serious` a Warning, and `moderate` or `minor` Info, which never fails the gate. Each finding lists the rule ID, impact, selectors and the help URL |

**The GDPR check is passive.** Bydor never clicks a consent banner, so everything it sees ran before consent. It cannot test what happens after a visitor accepts or rejects, or detect dark patterns. A tool that drives the consent flow (for example [gdpr-cookie-scanner](https://github.com/Slashgear/gdpr-cookie-scanner)) complements it. Google Analytics before consent is a warning because Consent Mode can send cookieless pings; silence it with `ignoreRules` if that is your set-up.

**WCAG.** Accessibility uses [axe-core](https://github.com/dequelabs/axe-core) through `@axe-core/playwright`, with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa`. It runs on the settled desktop page, before the layout check scrolls it. One adjustment to axe: a label mismatch (WCAG 2.5.3) is not reported when the only difference is a symbol used as an icon, such as a button showing "▲ 1" and named "Upvote (1 votes)". Accessibility evidence names each element by what is on screen. It quotes the text of links and buttons, except on a signed-in scan or one that names `hipaa` in `framework`, where it gives the selector instead. Automated tools find only part of WCAG; a pass does not mean the page conforms.

**PHI and card masking.** Whatever a check produces, patient identifiers and card numbers are masked before they reach a log line, the PR comment, job summary, HTML report, PDF certificate or any webhook: SSNs, `ssn=`/`mrn=`/`dob=`-style values become `[REDACTED-PHI]`, and Luhn-valid card numbers (13-19 digits starting 2 to 6; only those starting 4 may have 13) become `[REDACTED-PAN]`. Masking is a safety net on top of the checks, which already report names, not values.

Not covered: card fields that appear only after interaction, consent behavior after a click, and most of WCAG that axe cannot test (keyboard use, screen reader behavior, meaning of content). Silence a finding with `ignoreRules`, for example `"hipaa/*"`.

## Salesforce Experience Cloud / LWC hygiene

These checks run only with `--framework salesforce`. Without it, Bydor only notices Salesforce (two independent signals among Aura or Lightning Web Runtime traffic, shell markup and page globals) and warns that the checks did not run. Sites under a path prefix such as `/support/s/` work.

When Salesforce is detected, Bydor waits up to 10 seconds for loading spinners (`.slds-spinner`, `.siteforceLoadingBalls`, `.auraLoadingBox`, `body.loading`, `lightning-spinner`, including inside open shadow roots) to clear **before** the DOM, WCAG and layout checks run, and reports `salesforce/not-settled` if they do not. Lightning Web Runtime shows no spinner, so it also waits, within the same limit, for the network and the DOM to go quiet, ignoring telemetry beacons such as `/webruntime/log/metrics` that never complete. axe-core pierces open shadow roots, so Lightning Web Components are scanned.

| Finding | Severity | When |
|---|---|---|
| `salesforce/apex-controller-exposure` | Info | Custom `apex://Controller/ACTION$method` (Aura) or `@salesforce/apex/Controller.method` (LWR) names appear in served JavaScript. Platform and managed-package methods are counted, not listed. |
| `salesforce/self-registration-link` | Info | A `/SelfRegister` link is on the page, or `GET <prefix>/s/login/SelfRegister` answers 200 where a made-up sibling page does not (a catch-all shell proves nothing, so it is ignored). |
| `salesforce/public-record-surface` | Info | A guest page has `forceCommunity:recordList`-style components, a `lightning-datatable`, or `/sfc/servlet.shepherd/` file links. Nothing is opened or downloaded. |
| `salesforce/guest-record-payload` | Warning / Critical | A response the page itself fetched from an Aura, `/webruntime/api` (including `/webruntime/api/apex/execute`) or UI API endpoint carries records with personal fields (Warning, guest scans only) or secret-like fields (Critical). Records are recognised by `attributes.type`, UI API `apiName` + `fields`, or, for Apex methods that return sObjects, plain objects with a checksum-valid `Id`. Custom field names are matched without their `__c` suffix, so `Email__c` counts as an email. Field names and object types are shown, never values. |
| `salesforce/verbose-error` | Warning | An Aura `"state":"ERROR"` or 4xx/5xx response contains an Apex stack frame, an exception class name or SOQL text. |
| `salesforce/debug-mode` | Warning | `"isDebugMode":true`, an Aura context with `"mode":"DEV"`/`"DEBUG"`, or an `aura.mode=` request parameter. |
| `salesforce/csp-weak` | Info (Aura) / Warning (LWR) | `script-src` allows `'unsafe-eval'`, or `'unsafe-inline'` with no nonce or hash (Warning on LWR, which can run strict; Info on Aura). A CSP with **no** `script-src` or `default-src` is what a default Experience Cloud site sends, so that alone is Info on both. A missing CSP is reported by `headers/csp-missing`. |
| `salesforce/session-cache-hygiene` | Warning | Signed-in scans only: the community page or its Aura/UI API responses lack `Cache-Control: no-store`. On Salesforce this replaces `hipaa/cacheable-portal-page`, so there is one warning, not two. |
| `salesforce/id-leak-to-third-party` | Warning | A Salesforce record ID or an email address is in a request URL to, or the `Referer` sent to, an ad or analytics host. An 18-character ID must pass Salesforce's case checksum; a 15-character ID must sit in a record-looking URL position and start with a known key prefix. Only object types and counts are reported. |
| `salesforce/not-settled` | Info | A spinner was still showing after 10 seconds, so results may reflect a half-rendered page. |

Related existing checks also understand Salesforce: CORS discovery includes `/aura`, `/s/sfsites/aura` and `/webruntime/` endpoints, and the cookie check points a missing `sid` HttpOnly to *Setup > Session Settings > Require HttpOnly attribute* while treating a missing HttpOnly on the platform's script-readable cookies (`sid_Client`, `oid`, `BrowserId`, `BrowserId_sec`, `inst`, `CookieConsentPolicy`, `LSKey-*`, `renderCtx`, `pctrk`) as Info. `Secure` is still checked.

**100% passive and black-box.** Bydor reads traffic the browser already made. It never sends a POST to an Aura endpoint, never calls an Apex method, never opens a record or file, and its only own requests are at most two anonymous `GET`s for the self-registration page. IDs, emails, phone numbers and field values are never written to a finding, the PR comment, the HTML report, the PDF or a webhook.

**What it does not do, and what to pair it with.** It cannot tell you what a guest user *could* read, only what the page actually loaded. For guest profile, field-level security and sharing audits use an org-level scanner such as [`sfsec`](https://github.com/deeedev/sf-security-scanner) or GuestShield. For LWC source linting use `@lwc/eslint-plugin-lwc` and Salesforce Code Analyzer. Bydor looks only at what a visitor's browser receives at runtime. It is a technical pre-merge check, not a Salesforce security review.

**Verified against one real org, plus synthetic fixtures.** The shapes below were captured from a Developer Edition org with one Aura site and one LWR site, as a guest, and the test fixtures reproduce them (the values are fake). Anything not listed as confirmed is still an assumption, and a single org is a small sample.

| What was checked | Result |
|---|---|
| Aura markers: `$A`, `Aura`, `data-aura-rendered-by`, `data-aura-class`; LWR marker: `window.LWR` | Confirmed. Shadow roots on both are open. |
| Spinner class names | Aura: `.slds-spinner`, `.siteforceLoadingBalls`, `.auraLoadingBox` and `body.loading` seen. LWR: none seen, hence the network and DOM wait. |
| Default CSP | Both sites send only `frame-ancestors 'self'; report-uri ...`, with **no** `script-src`. The belief that Aura's default needs `'unsafe-inline'` was **not** observed; the strict-CSP setting has not been captured yet. |
| Apex references in served JavaScript | `@salesforce/apex/Class.method` confirmed on both (Aura inside the `auraCmpDef` response, LWR inside `LWR.define(...)` in the view bundle). The `apex://Class/ACTION$method` form was **not** seen: Aura sends `aura://ApexActionController/ACTION$execute` with the class and method as request parameters, and LWR posts to `/webruntime/api/apex/execute` naming the class by Id. The `apex://` pattern is kept for older Aura components and is unverified. |
| Apex responses | Aura wraps results as `actions[].returnValue.returnValue` with no `while(1);` prefix; sObjects are plain `{Id, Name, Email__c}` objects. Errors carry `exceptionType`, `message` and `stackTrace`, so `verbose-error` is a real exposure. |
| Cookies | A guest receives only `CookieConsentPolicy`, `LSKey-c$CookieConsentPolicy` and (Aura) `renderCtx`, all `Secure; SameSite=None` and not HttpOnly, plus script-set `pctrk`. `sid`, `BrowserId`, `oid` and `inst` are **not** set for guests; whether they are script-readable when signed in is unverified. |

Locker Service's synthetic shadow DOM (older Aura components) cannot be reproduced in a fixture; the shadow-root tests use native open shadow roots.

To check these assumptions against your own org, run `npm run capture:ground-truth -- --aura <url> --lwr <url> [--storage-state auth.json | --pause]`. It loads each site under Slow 3G, then normally, and writes a JSON file of spinner selectors, `Set-Cookie` flags, CSP headers, DOM markers, Apex references in served JavaScript and the shape of Aura/UI API exchanges. It sends only page navigations (the Aura/LWR POSTs are the page's own), redacts cookie values, tokens, session and org IDs, emails and field values, and refuses to write the file if any captured secret would remain. Use it only on sites you own.

## SAP Fiori / SAPUI5 hygiene

These checks run only with `--framework fiori`. Without it, Bydor only notices SAPUI5 or OpenUI5 (`window.sap.ui`, `sap.ushell.Container`, a `sap-ui-core.js` script or `data-sap-ui-*` attributes) and warns that the checks did not run.

**Readiness.** Before the DOM, layout and WCAG checks run, Bydor waits (bounded by the scan deadline) for the UI5 runtime to be ready, for its busy indicators to clear (`.sapUiLocalBusyIndicator`, `.sapUiBusy`, `.sapMBusyDialog`, the block layer) (the official `sap/ui/test/RecordReplay.waitForUI5()` when the runtime has it) and for the OData requests the page started to be answered, on two polls in a row. A request that is never answered cannot stall the scan: it gives up, the scan continues, and `fiori/not-settled` says so.

| Finding | Severity | When |
|---|---|---|
| `fiori/unsafe-html-control` | Critical / Warning | A `data-sap-ui` control contains an inline `<script>`, an `on*=` handler or a `javascript:` URI (Critical); first-party controller code assigns non-literal values to `innerHTML` or builds `sap.ui.core.HTML` without `sanitizeContent` (Warning) |
| `fiori/odata-csrf-or-exposure` | Critical / Warning | A POST, PUT, PATCH, MERGE or DELETE to an OData service succeeded without a usable `X-CSRF-Token` (Critical); `$metadata` or the service document answers an anonymous request; 4xx/5xx responses reveal `sap-client` numbers or internal hostnames (Warning) |
| `fiori/odata-anonymous-data` | Critical / Warning / Info | Entity rows came back for a visitor who is not signed in: Critical if a field looks like a secret, Warning if it has personal fields (name, email, phone, address, IBAN, tax id and similar), Info for other rows. Counts and field *names* only; no values, IDs or emails |
| `fiori/odata-batch-error` | Critical | A `multipart/mixed` `/$batch` response is HTTP 200 but a sub-request failed with 5xx or returned a stack trace |
| `fiori/odata-verbose-error` | Warning | `error.innererror` in a 4xx/5xx response carries a stack trace, application component, transaction id or similar. The kinds are named, the values are never repeated |
| `fiori/csrf-weak` | Warning | An X-CSRF-Token is shorter than 16 characters, has fewer than 6 distinct characters, or is identical in two separate anonymous sessions. The token is never printed |
| `fiori/session-cookie-flags` | Warning / Info | `SAP_SESSIONID_*`, `MYSAPSSO2`, `JSESSIONID` and similar lack `HttpOnly` or `Secure` (Warning); `SameSite` missing (Info); `sap-usercontext` needs `Secure` and `SameSite` but not `HttpOnly` |
| `fiori/session-cache-hygiene` | Warning | A Fiori Launchpad or shell page lacks `Cache-Control: no-store`, or sets a session cookie without `HttpOnly` (or `Secure`, except on localhost HTTP) |
| `fiori/debug-mode` | Warning / Info | `sap-ui-debug=true` in the URL or a `-dbg.js` source is loaded (Warning); `sap-ui-xx-componentPreload=off` alone is Info |
| `fiori/outdated-ui5` | Warning / Info | The version from `sap.ui.version` or `sap-ui-version.json` is below 1.96 (Warning) or below 1.108 (Info, review) |
| `fiori/icon-button-no-label` | Warning | An icon-only `sap.m.Button` has no text, `aria-label`, `aria-labelledby` or tooltip |
| `fiori/table-no-label` | Warning | A `sap.m.Table` / `sap.m.List` / `sap.ui.table.Table` has no accessible label |
| `fiori/stuck-blocklayer` | Warning | A `sap-ui-blocklayer` overlay covers at least half the viewport with no dialog open, so the page cannot be used |
| `fiori/not-settled` | Info | The page was still busy (or an OData call unanswered) when Bydor stopped waiting; results for that page may be incomplete |

**Version bands are a heuristic.** The 1.96 and 1.108 cut-offs are named constants (`UI5_OUT_OF_MAINTENANCE_BELOW`, `UI5_REVIEW_BELOW`) in `src/checks/fiori-hygiene.ts`. SAP's own version overview is the authority on what is in maintenance; check it and adjust the constants for your landscape.

**Read-only.** Bydor never sends a state-changing request. OData CSRF inspection is passive (the requests the page itself made). The extra requests are anonymous `GET`s only: up to five `$metadata` and five service-document probes, plus reading the rows the page itself fetched. **Known limit:** an OData V4 service outside `/sap/opu/odata*` has no recognisable root until `$metadata` or `$batch` is seen, so it may not be probed.

## AI / LLM integration hygiene

Passive and provider-agnostic: it reads the traffic, storage and markup the page produced on its own, whichever backend it uses (OpenAI, Anthropic, Google Gemini / Vertex, Azure OpenAI, Groq, Hugging Face, Ollama or another self-hosted model, or a bring-your-own-key page). It **never sends a prompt, never asks a model to reveal anything and never tests whether a key is live**, so it does not spend anyone's credits.

These checks run only with `--framework ai`. Without it, Bydor only notices AI use (a known endpoint or provider host, an AI stream, or a provider-shaped key in browser storage) and warns that the checks did not run. A path that only looks like chat (`/api/chat` returning `{"ok":true}`) is not counted. Open streams and unanswered AI requests are waited for with a bound (10 seconds, 5 in `--fast`) and then given up on.

| Finding | Severity | When |
|---|---|---|
| `ai/endpoint-inventory` | Info | Lists the AI endpoints the page used, the provider shape, whether each streams and whether the call carried credentials |
| `ai/key-in-request` | Critical | The browser sends a provider credential (Bearer, `x-api-key`, Azure `api-key`, Gemini `?key=`) straight to an AI provider host |
| `ai/key-in-storage` | Warning | `localStorage` / `sessionStorage` holds an OpenAI-, Anthropic-, Google-, Hugging Face-, Replicate-, Groq- or xAI-shaped key, or a credential-like value under a key-like name (BYOK pages). Only the kind and storage name are shown |
| `ai/key-in-bundle` | Warning | A Google `AIza…` key is in a script or response on a page that uses Gemini. Google keys are often public by design, so it is only flagged where Gemini is in use |
| `ai/open-proxy` | Critical / Info | The site's own AI endpoint answered a request with no credentials and sends `Access-Control-Allow-Origin: *` (Critical: any website can spend your provider credits). Info when it is anonymous and shows no rate-limit header |
| `ai/prompt-or-tools-exposed` | Critical / Warning | A system prompt, tool or function definitions, retrieved document chunks or vector store IDs are visible in a request the browser builds or in a response to an anonymous visitor. Critical when a response hands over the system prompt. Text is never repeated |
| `ai/verbose-provider-error` | Warning | A response from the site's own AI endpoint carries raw upstream detail: `insufficient_quota`, `RESOURCE_EXHAUSTED`, model or deployment names, upstream URLs, request IDs or a stack trace |
| `ai/unsafe-html-render` | Critical / Warning | A chat or response container already holds script, `onerror`/`onload` handlers or `javascript:` links (Critical), or first-party code writes model output with `innerHTML`-style calls with no sanitiser nearby (Warning). `onclick` and `onmouseover` are not counted, because a chat widget's own buttons and menus use them. Page data that only names `dangerouslySetInnerHTML` is not counted |
| `ai/not-settled` | Info | An AI request had not answered when Bydor stopped waiting |
| `ai/ok` | Pass | The AI checks ran and found nothing to fix |

Provider keys that appear in **scripts or responses** are reported by the existing `secrets/*` rules, now including Hugging Face (`hf_`), Replicate (`r8_`), Groq (`gsk_`) and xAI (`xai-`) next to OpenAI (including `sk-proj-`, `sk-svcacct-`, `sk-admin-`) and Anthropic. The OpenAI shapes match the ProjectDiscovery Nuclei key templates.

**Limits.** Prompt and tool exposure is judged only from traffic the page produced. "Open proxy" means the endpoint answered an anonymous request with wildcard CORS in front of Bydor; Bydor never replays a request, so it says "can be used", not "was abused". A WebSocket's frames are not read. Keys the page never reveals are not found.

| Finding | Severity | When |
|---|---|---|
| `scan/framework-not-named` | Warning | Signs of Salesforce, SAP Fiori or AI were seen but not named in `framework`, so those checks did not run |
| `scan/checks-off` | Info | Checks were switched off with `disable-checks`; the report does not cover them |

## Web-UI report (`runScan(config)`) and safety options

For a web front end, call the programmatic entry point instead of parsing Markdown:

```ts
import { runScan } from 'bydor/dist/api';
const report = await runScan({ targetUrl: 'https://example.com', framework: 'web', maxPages: 3, blockPrivateNetworks: true });
// report.verdict: 'pass' | 'attention' | 'fail'; report.plainSummary; report.findings[]
```

Every finding, across Core, Salesforce, SAP Fiori and AI, carries `plainSummary` (one or two sentences for a non-engineer), `howToFix` (ordered steps), `fixSnippet` (`{ language, code }` to start from) and `area`. `verify:coverage` fails if any finding ID has no specific guidance, so a new detector cannot ship without it. `runScan` also takes `pages` (addresses to scan after the target) and, with `auth`, `secondAuth` for the [two-account check](#two-accounts-can-one-user-see-anothers-data); the report's `notClicked` lists the buttons and forms that were not used. `scanFailureReport(url, message)` turns a scan that could not run into the same shape. The CLI writes the same report with `--report-json <file>`.

- `blockPrivateNetworks: true` (CLI `--block-private-networks`) refuses a target that resolves to a loopback, private, link-local (cloud metadata) or reserved address, and refuses every connection to one during the scan, redirects and WebSockets included. The browser is sent through a local proxy that connects to the address it checked, so DNS rebinding does not get around it. Because of that proxy, a system or corporate proxy is not used while the option is on. Turn it on for any scan a stranger can start, and as a second layer run the scanner somewhere with no route to your internal ranges. It is off by default because the CLI is usually pointed at staging and local servers.
- `fast: true` (CLI `--fast`) scans the desktop viewport only and gives every wait for a stalled request or spinner a 5 second ceiling. It is for development, not for the release check.

## Verification suite (`npm run verify:*`)

A standalone proof that Bydor's detectors work, with no AI, no internet and no cloud account. Each suite starts local fixture servers (on free ports, bound to 127.0.0.1), runs the **real scanner** against them in a real browser, and asserts the findings. Nothing is mocked inside Bydor itself.

| Command | What it proves | Time |
|---|---|---|
| `npm run verify:core` | Every pre-Salesforce feature: headers, CSP, cookies, secrets, DOM XSS, CORS, API QA, WCAG, layout, PCI, HIPAA, GDPR, redaction, the Markdown/HTML/PDF/JSON/Slack/Teams outputs, the CLI flags and exit codes, and resilience to never-ending responses | ~4 min |
| `npm run verify:salesforce` | Aura and LWR sites built from the response shapes captured from a real org: guest rows, secrets, verbose errors, CSP, cookies, self-registration, spinner and unsettled handling, zero POSTs | ~3 min |
| `npm run verify:fiori` | Fiori / SAPUI5 with mock OData V2 and V4: every signal, readiness, anonymous exposure, CSRF, cookies, debug and version, accessibility, and the stalled-request guard | ~2 min |
| `npm run verify:ai` | AI / LLM: OpenAI-, Anthropic-, Gemini-, Azure- and Ollama-shaped endpoints, a BYOK page, a leaky RAG backend, raw errors, unsafe HTML, a stream that never ends and a hardened app; provider-host key leaks use a fake page context | ~1 min |
| `npm run verify:fast` | **The quick check while you work.** The core, Salesforce, Fiori and AI suites in parallel, desktop only, 5 second stall ceiling, slow stall-waiting scenarios skipped, no mutations. Add `--with-unit` for `npm test` | ~2 min |
| `npm run verify:coverage` | Every finding ID in `src/` and every feature is registered and proven by at least one passing assertion; fails if a new detector has no verification | seconds |
| `npm run verify:mutations` | Plants one bug at a time and checks a suite fails for it. Each mutant runs in a throwaway copy, three at a time, so `src/` is never edited. Prints the real caught/total count | ~10 min |
| `npm run verify:all` | Unit tests, the four suites, coverage and mutations, with one pass/fail table. `--skip-mutations` for a run without them | ~25 min |

Options: `--scenario a,b` runs only those scenarios; `--list` lists them; `--json <file>` writes the results (coverage reads `scripts/verify/.results/`); `--quiet` shows only failures. `verify:fiori --live <url>` also scans a SAPUI5 system you own, read-only. Run live scans only against sites you own. For mutations: `--list`, `--check` (confirm every mutant still matches the source), `--only <id-prefix>`, `--module core|salesforce|fiori|ai`, `--changed` (only mutants in files you changed), `--sample <n>` (spread over the list), `--jobs <n>` (default 3), `--fast`. Any suite also takes `--fast`.

A few checks (HSTS on https, third-party trackers, CORS with secrets, payment mixed content) need an https or third-party host. Those scenarios call the check directly with a fake page context, as the unit tests do, and say so in their description. Run `verify:all` before a release; if `verify:coverage` fails after you add a finding ID, add it to `scripts/verify/registry.ts` and give it a scenario.

## Multi-page scans

`--max-pages <n>` follows same-origin links from the entry page and scans up to `n` pages, one at a time. Every finding lists the routes it occurred on. The same problem on several pages, or on desktop and mobile, is reported once, with every element and the pages it was found on. Problems that need different fixes are separate findings. The default is 1, which keeps PR checks fast.

When there are more links than the limit, pages are chosen by **page type**, so hundreds of articles do not use it all up. Addresses with the same pattern are one type (`/quote/*`, `/markets/article/*`): an ID, a code or a headline counts as `*`, as do ten or more different names under one section. One page of each type found is scanned before a second of any. Top-level pages go first, then the types with the most addresses, then the one found first, so the same links give the same pages. The report says how many of the types found were covered. Pages of one type can still differ.

The crawler makes GET requests only and skips downloads and logout, delete, remove, unsubscribe, cart-change and checkout-create links. URLs that differ only by `utm_*`, `fbclid`, `gclid` or a numeric `page` count as one page. Point it at staging if your site changes data on GET. Pages reachable only through buttons or `#/` hash routing are not discovered: [list them yourself](#listing-the-addresses-yourself).

### Listing the addresses yourself

For screens that no link leads to, name them. Every listed address is scanned, after the start address, in the order given:

```bash
npm run test:local -- https://app.example.com --framework web --page /orders/101 --page "#/invoices"
npm run test:local -- https://app.example.com --framework web --pages-file pages.txt   # one address per line
```

In the GitHub Action, set `pages`, one address per line. Addresses must be on the same site as the target; sign-out, delete and file addresses are refused. After `#`, only a screen name is kept (`#/orders`), never a token. No links are followed unless `max-pages` is larger than the list. An address that cannot be scanned is reported, never skipped silently.

## PDF QA sign-off certificate

`--pdf [path]` writes an A4 PDF (default `bydor-certificate.pdf`). Page one is the certificate: target, pages scanned, UTC timestamp, Git commit and branch (in CI), the verdict (Blocked or Passed, with the gate drawn down or up), severity counts and sign-off lines. The findings follow: for each, the page and element, then one fix. Each finding names every element and page it was seen on, with one fix; problems that need different fixes are separate findings. The HTML report is laid out the same way. The certificate shows Blocked whenever there is a critical finding, even with `fail-on: none`.

See [LOCAL_TESTING.md](LOCAL_TESTING.md) for more options and allowlisting.

## Authenticated flows

Scan pages behind a login with **one** of these. Use a dedicated low-privilege test account.

**Saved session (recommended).** Record it once, then reuse it:

```bash
npx playwright codegen --save-storage=auth-state.json https://app.example.com/login
npm run test:local -- https://app.example.com/dashboard --framework web --auth-state auth-state.json --max-pages 10
```

The file holds live session cookies: never commit it, and refresh it when the session expires.

**Form login.** For a single-step email/username and password form:

```bash
export BYDOR_LOGIN_URL=https://app.example.com/login BYDOR_USERNAME=qa@example.com BYDOR_PASSWORD=...
npm run test:local -- https://app.example.com/dashboard --framework web --max-pages 10
```

Action inputs: `auth-state`, or `login-url`, `login-username`, `login-password`. CAPTCHA, MFA and two-step logins need a saved session. Sessions kept only in `sessionStorage` are not supported.

Bydor redacts the password, cookie values and stored tokens from logs and reports. Reports can still contain other text from private pages, so share them accordingly. The crawler follows links while signed in, so scan staging, or an account that cannot change anything.

A report of a signed-in scan says **Scanned signed in**. A page that answers 403 to the signed-in account is reported as *access refused* (a warning): that page was not checked, which is correct if the account should not open it. A 401 still fails, because the session did not count.

## Two accounts: can one user see another's data?

Give Bydor saved sessions for **two ordinary users of the same kind**, each with a few records of their own:

```bash
npx playwright codegen --save-storage=user-a.json https://app.example.com/login
npx playwright codegen --save-storage=user-b.json https://app.example.com/login
npm run test:local -- https://app.example.com --framework web --auth-state user-a.json --second-auth-state user-b.json --max-pages 10
```

In the GitHub Action, set `auth-state` and `second-auth-state`. The files hold live sessions: never commit them.

**What it does.** It notes the addresses user A's pages ask for that name a record (`/api/orders/101`), browses separately as user B, and retries the ones B's own pages never asked for, once signed out and once as B. An address is reported (`access/other-user-data`, warning) when a visitor is refused but B receives A's personal details or the identical record. Only GET requests are sent, and no value from either account is printed, only patterns such as `/api/orders/{id}`.

**What it cannot see.**
- Data fetched with POST, which includes GraphQL and Salesforce Aura requests.
- Records whose address carries no ID, and APIs on another host than the site.
- Records that open only when something is clicked: Bydor follows links and never clicks. If such a screen has its own address, list it with `--page`.
- Records on pages that were not scanned: raise `--max-pages`.
- Whether B is *meant* to see the record. Teams that share records will see them listed, and records on pages B did not visit can look private. That is why it is a warning: it fails the gate only with `--fail-on warning`.
- Changing or deleting another user's data: it never tries.

If it cannot show that B is really signed in, or has nothing to try, it says **not tested** instead of passing.

## Slack, Microsoft Teams and JSON alerts

| Target | CLI flag | Action input | Environment variable |
|---|---|---|---|
| Slack | `--slack-webhook` | `slack-webhook` | `BYDOR_SLACK_WEBHOOK` |
| Microsoft Teams | `--teams-webhook` | `teams-webhook` | `BYDOR_TEAMS_WEBHOOK` |
| JSON (Discord via a relay, n8n, Zapier, custom) | `--webhook-url` | `webhook-url` | `BYDOR_WEBHOOK_URL` |

`--notify-on fail` (default) alerts only when the gate fails or the scan cannot run. `--notify-on all` alerts every time. `--slack-on` is an alias. Alerts include finding titles and routes; the JSON payload also includes evidence.

## Daily production monitor

Copy [examples/bydor-cron-monitor.yml](examples/bydor-cron-monitor.yml) into `.github/workflows/` to scan up to 10 pages every day, keep the PDF certificate as an artifact and get an alert when a deploy breaks production.

## Community and Business

### Bydor Community (GitHub Action and CLI) — MIT, free forever

The GitHub Action, the CLI and the scanner behind them are open source under the [MIT license](LICENSE) and stay free for everyone, including commercial use. Everything documented above is available today, runs on your own machine or CI runner, and sends nothing to us.

### Hosted Bydor at bydor.dev — coming soon, with a 6-month free early-access beta

We are building a hosted version of the same scanner for teams that don't want to run a CLI or maintain a workflow. **It is not live yet**; [bydor.dev](https://bydor.dev) is the project's landing page. It will be a paid service. Planned:

- a web page where a non-technical teammate pastes a URL and gets a plain-language report (the `runScan` / `ScanReport` contract in this repository is the foundation)
- scheduled scans and a history of results over time
- PDF compliance and sign-off reports you can hand to a client or auditor

Early-access teams and agencies will get the hosted product **free for the first 6 months** once it opens; paid plans follow after that. Pricing is not set, and nothing here is a commitment until the product is available.

**Join the early-access list:** [email support@prvzconsulting.com](mailto:support@prvzconsulting.com?subject=Bydor%20hosted%20early%20access) or [open a GitHub Issue](https://github.com/prvzconsulting/bydor/issues/new?title=Bydor%20hosted%20early%20access). Issues are visible to anyone who can see the repository, so use email for anything private.
