<!-- bydor-report -->
## ❌ FAIL — Bydor Release Gate

**Target:** `http://localhost:3000/` · **Pages scanned:** 1 · **Fail on:** `critical` · 🔴 3 critical · 🟡 4 warning · 🔵 1 info · 🟢 3 passed

> 🔵 Info items are for you to check. Some are only possible problems that Bydor cannot confirm. They never change the result.

| Status | Area | Check | Finding | Fix |
|---|---|---|---|---|
| 🔴 Critical | Security · CORS/API | CORS allows any origin together with credentials<br><sub>`cors/wildcard-credentials`</sub> | observed response: Access-Control-Allow-Origin: * + Allow-Credentials: true (http://localhost:3000/api/users) | Replace wildcard/reflected origins with an explicit allowlist of trusted origins; never combine credentials with `*` or a reflected Origin. |
| 🔴 Critical | Security · Headers/Exposure | Environment file publicly readable at /.env<br><sub>`headers/exposed-env`</sub> | GET http://localhost:3000/.env returned 200 with matching content. | Block dotfiles at the web server/CDN, remove the file from the deploy artifact, and rotate every secret it contained. |
| 🔴 Critical | Security · Secrets | Stripe live secret/restricted key exposed<br><sub>`secrets/stripe-secret-key`</sub> | `sk_live…[28 chars]` in http://localhost:3000/app.js | Treat the secret as compromised: rotate/revoke it now, remove it from client-side code and build output, load it only server-side via environment variables, and purge it from git history and CI caches. |
| 🟡 Warning | Security · API QA | Authenticated or personal API JSON may be cached<br><sub>`api/cache-or-nosniff`</sub> | No `Cache-Control: no-store` on: http://localhost:3000/api/users | Send `Cache-Control: no-store` on authenticated and personal-data responses. |
| 🟡 Warning | Security · CORS/API | Sensitive-looking JSON returned without authentication<br><sub>`cors/unauth-pii`</sub> | http://localhost:3000/api/users answered a request with no Authorization/cookie and exposed fields: email, phone. | Require authentication/authorization on this endpoint and return only the fields the caller needs. |
| 🟡 Warning | Security · Headers/Exposure | Content-Security-Policy header missing<br><sub>`headers/csp-missing`</sub> | No CSP on the main document, so injected scripts run unrestricted. | Send `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` and tighten for your CDNs. |
| 🟡 Warning | QA · Layout/Runtime | Horizontal overflow at mobile 390x844<br><sub>`layout/overflow-mobile`</sub> | The page is 664px wide on a 390px screen, so it scrolls sideways. Widest: button “Buy now - this button is…” (right edge 664px) | Constrain the offending element (`max-width: 100%`, flexible widths, `overflow-wrap`) and test with browser devtools at this width. |
| 🔵 Info | Security · Headers/Exposure | Strict-Transport-Security header missing<br><sub>`headers/hsts-missing`</sub> | Target is served over plain HTTP (HSTS only takes effect over HTTPS) - verify this on the HTTPS deployment. | Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` from your HTTPS origin. |
| 🟢 Pass | Security · DOM/XSS | No high-confidence DOM XSS or postMessage sinks found<br><sub>`dom/ok`</sub> | Analyzed 1 inline/first-party script(s). | — |
| 🟢 Pass | Security · Headers/Exposure | Passed header/exposure checks<br><sub>`headers/ok`</sub> | X-Frame-Options, X-Content-Type-Options, Referrer-Policy | — |
| 🟢 Pass | QA · Layout/Runtime | Layout OK at desktop 1440x900<br><sub>`layout/ok-desktop`</sub> | No overflow, obscured controls, broken images, 5xx or console errors. | — |

<details><summary>Not tested: buttons and forms</summary>

Bydor did not click any button or send any form, because that could change data or lead away from the page. What happens after them was not checked. If one opens a screen with its own address, scan that address. Cards, rows and other clickable things that are not marked up as buttons are not listed.

- `/`: Buttons (1): “Buy now - this button is 640px wide and overflows on mobile”.

</details>

<sub>Bydor v1 · scanned in 1.3s · black-box, self-contained, no telemetry. Allowlist findings via `.bydor.json` (`ignoreRules`, `ignorePatterns`).</sub>

<sub>Hosted Bydor (bydor.dev) is coming soon: join the 6-month free early-access list · [Contact us](mailto:support@prvzconsulting.com?subject=Bydor%20SMB%20Early%20Adopter%20Beta) · [Bydor on GitHub](https://github.com/prvzconsulting/bydor)</sub>
