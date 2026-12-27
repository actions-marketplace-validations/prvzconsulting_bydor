/**
 * Plain-language guidance for every finding Bydor can produce: what it means for someone who is not a security engineer,
 * the steps to fix it, and a snippet to start from. Used by the web-UI report contract (`ScanReport`). The reporters for
 * PRs, HTML, PDF and webhooks keep their own, shorter `remediation` text.
 *
 * A guidance entry matches a finding ID exactly or by pattern. `verify:coverage` fails if any registered finding ID
 * falls through to the generic fallback, so a new detector cannot ship without guidance.
 */
import type { Finding } from './types';

export interface FixSnippet { language: string; code: string; note?: string }
export interface Guidance { plainSummary: string; howToFix: string[]; fixSnippet: FixSnippet }

const g = (plainSummary: string, howToFix: string[], language: string, code: string, note?: string): Guidance =>
  ({ plainSummary, howToFix, fixSnippet: { language, code, ...(note ? { note } : {}) } });

const NOTHING = (what: string): Guidance => g(`${what} Nothing to fix here.`, ['No action needed.'], 'text', '# nothing to change');

const SECRET = (what: string): Guidance => g(
  `${what} is visible to anyone who opens the page's source, so it should be treated as stolen.`,
  ['Revoke or rotate the key in the provider dashboard right away.', 'Move the call that needs it to your server and read the key from an environment variable.', 'Rebuild and redeploy so the old key is gone from the shipped files, then check the provider logs for use you do not recognise.'],
  'javascript', "// server only (never in browser code)\nconst key = process.env.PROVIDER_API_KEY; // set in your host's secret store, not in the repo");

const CODEBOOK: [RegExp, Guidance][] = [
  // Headers and exposure
  [/^headers\/csp-missing$/, g('The site does not tell browsers which scripts it trusts, so injected code would run freely.', ['Add a Content-Security-Policy header on the server or CDN.', 'Start in report-only mode, fix what it flags, then enforce it.', 'Allow only your own domain and the few services you really use.'], 'http', "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'")],
  [/^headers\/hsts-(missing|weak)$/, g('Browsers can be tricked into using the unencrypted version of the site on a first visit.', ['Serve the site over HTTPS only.', 'Send the Strict-Transport-Security header with a long lifetime.', 'Add includeSubDomains once every subdomain supports HTTPS.'], 'http', 'Strict-Transport-Security: max-age=31536000; includeSubDomains')],
  [/^headers\/xfo-missing$/, g('Another site can put yours in a hidden frame and trick visitors into clicking on it (clickjacking).', ['Send X-Frame-Options or a CSP frame-ancestors rule.', 'Allow framing only by sites you control.'], 'http', "Content-Security-Policy: frame-ancestors 'none'")],
  [/^headers\/xcto-missing$/, g('Browsers may guess a file\'s type and run something that was only meant to be shown.', ['Send the nosniff header on every response.'], 'http', 'X-Content-Type-Options: nosniff')],
  [/^headers\/referrer-policy-missing$/, g('Full page addresses, which can contain tokens, may be passed to other sites a visitor clicks through to.', ['Send a Referrer-Policy header.'], 'http', 'Referrer-Policy: strict-origin-when-cross-origin')],
  [/^headers\/cookie-flags$/, g('A login cookie is missing protections that stop scripts and other sites from reading or sending it.', ['Set HttpOnly so page scripts cannot read it.', 'Set Secure so it is only sent over HTTPS.', 'Set SameSite=Lax (or Strict) to limit cross-site use.'], 'http', 'Set-Cookie: session=...; Path=/; HttpOnly; Secure; SameSite=Lax')],
  [/^headers\/exposed-(env|git|swagger|openapi)$/, g('A private file or documentation page that should not be public can be downloaded by anyone.', ['Remove the file from the web root, or block the path in the web server.', 'If it held secrets, rotate them: assume they were copied.'], 'nginx', 'location ~ /\\.(env|git) { deny all; return 404; }')],
  [/^headers\/ok$/, NOTHING('The standard security headers are all present.')],
  // Two accounts
  [/^access\/other-user-data$/, g('One signed-in user can open another user\'s records by asking for their address.', ['On the server, check for every record that the signed-in user is allowed to see it.', 'Do not rely on the page hiding links, or on IDs being hard to guess.', 'Scan again with the same two users.'], 'javascript', "app.get('/api/orders/:id', requireLogin, async (req, res) => {\n  const order = await orders.find(req.params.id);\n  if (!order || order.ownerId !== req.user.id) return res.sendStatus(404);\n  res.json(order);\n});")],
  [/^access\/(ok|not-tested)$/, NOTHING('No record of the first user was handed to the second, or it was not tried.')],
  // CORS and API data
  [/^cors\/wildcard-credentials$|^cors\/reflected-origin-credentials$/, g('Any website a visitor opens could read this API using the visitor\'s logged-in session.', ['Allow only your own origins by name in CORS.', 'Never combine a wildcard or reflected origin with credentials.'], 'javascript', "const allowed = new Set(['https://app.example.com']);\napp.use((req, res, next) => {\n  const o = req.headers.origin;\n  if (allowed.has(o)) { res.set('Access-Control-Allow-Origin', o); res.set('Vary', 'Origin'); }\n  next();\n});")],
  [/^cors\/unauth-(secrets|pii)$/, g('An API hands out secrets or personal data to anyone, without signing in.', ['Require authentication on the endpoint.', 'Return only the fields the caller is allowed to see.', 'Check it with a logged-out browser window.'], 'javascript', "app.get('/api/people', requireLogin, (req, res) => res.json(people.map(({ id, name }) => ({ id, name }))));")],
  [/^cors\/(ok|none|unreachable)$/, NOTHING('No cross-origin data problem was found.')],
  // DOM
  [/^dom\/(url-to-sink|untrusted-script-or-iframe|insecure-postmessage|javascript-href)$/, g('The page\'s own code can be tricked into running an attacker\'s script (cross-site scripting).', ['Write untrusted text with textContent, not innerHTML.', 'Load scripts and frames only from sources you control, with Subresource Integrity where possible.', 'Check the origin of every postMessage before using its data.'], 'javascript', "el.textContent = userText; // not el.innerHTML = userText\nwindow.addEventListener('message', (e) => { if (e.origin !== 'https://app.example.com') return; /* use e.data */ });")],
  [/^dom\/(ok|not-analyzed)$/, NOTHING('No risky browser-side patterns were found, or the page could not be read.')],
  // Secrets (generic and per provider)
  [/^secrets\/(stripe-secret-key)$/, SECRET('A live Stripe secret key')],
  [/^secrets\/aws-access-key$/, SECRET('An AWS access key')],
  [/^secrets\/github-token$/, SECRET('A GitHub token')],
  [/^secrets\/(anthropic-key|openai-key|huggingface-token|replicate-token|groq-key|xai-key)$/, SECRET('An AI provider key')],
  [/^secrets\/(slack-token|slack-webhook|sendgrid-key|twilio-api-key|mailgun-key)$/, SECRET('A messaging or email service credential')],
  [/^secrets\/(gitlab-token|npm-token)$/, SECRET('A code or package registry token')],
  [/^secrets\/(shopify-token|google-oauth-secret)$/, SECRET('A private app credential')],
  [/^secrets\/supabase-secret-key$/, SECRET('A Supabase secret key, which bypasses all data access rules,')],
  [/^headers\/exposed-sourcemap$/, g('Your original source code, or its file names, can be downloaded by anyone.', ['Check whether publishing it was intended.', 'If not, stop deploying .map files or restrict them to your error-tracking service.', 'Look through the exposed source for anything private.'], 'text', 'productionBrowserSourceMaps: false   // Next.js\nbuild: { sourcemap: false }          // Vite')],
  [/^dom\/vulnerable-library$/, g('A JavaScript library on the page has published security holes in the version it reports.', ['Upgrade the library to the version named in the finding.', 'If a vendor or platform supplies it, ask them whether the listed issues are patched.', 'Test the pages that use it after upgrading.'], 'bash', 'npm outdated\nnpm install <library>@latest')],
  [/^headers\/private-data-in-page$/, g('The page code holds personal details, which reach the browser even if they are never shown.', ['Open the page source and find the named fields.', 'Decide whether this visitor should receive them.', 'Return only the fields the page displays.'], 'javascript', 'return { props: { users: users.map(({ id, name }) => ({ id, name })) } };')],
  [/^gdpr\/tracker-despite-gpc$/, g('Some trackers still ran when the browser asked for data not to be sold or shared.', ['Ask whoever handles privacy whether US opt-out signals apply to you.', 'Configure the tag manager or consent tool to honour navigator.globalPrivacyControl.', 'Scan again to confirm.'], 'javascript', 'if (navigator.globalPrivacyControl) { /* do not load advertising tags */ }')],
  [/^secrets\/possible-secret$/, g('Something in the page code is named like a secret and looks random. It may be harmless, but it is worth a look.', ['Open the named file and find the value.', 'If it is private, rotate it and move the call that needs it to your server.', 'If it is meant to be public, allow it with ignoreRules in .bydor.json.'], 'json', '{ "ignoreRules": ["secrets/possible-secret"] }')],
  [/^secrets\/database-uri$/, SECRET('A database password')],
  [/^secrets\/private-key$/, SECRET('A private key')],
  [/^secrets\/supabase-service-role$/, SECRET('A Supabase service_role key, which bypasses all data access rules,')],
  [/^secrets\/url-query-leak$/, g('A password or token travels in the web address, where it is stored in logs and browser history.', ['Send credentials in the request body or an Authorization header instead.', 'Rotate any token that has already been sent this way.'], 'javascript', "fetch('/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token }) });")],
  [/^secrets\/console-leak$/, g('A secret is printed to the browser console, where anyone can read it.', ['Delete the console.log that prints it.', 'Rotate the value.'], 'javascript', '// remove: console.log(token)')],
  [/^secrets\/none$/, NOTHING('No exposed server secrets were found.')],
  // API QA
  [/^api\/cache-or-nosniff$/, g('API answers may be stored by shared caches or sniffed into the wrong type.', ['Send Cache-Control: no-store on private API responses.', 'Send X-Content-Type-Options: nosniff.'], 'http', 'Cache-Control: no-store\nX-Content-Type-Options: nosniff')],
  [/^api\/graphql-introspection$/, g('Anyone can download a full map of your GraphQL API, which helps attackers plan.', ['Turn introspection off in production.'], 'javascript', "new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== 'production' });")],
  [/^api\/(sensitive-field-leak)$/, g('An API response includes fields such as passwords or tokens.', ['Remove those fields from the response (select an allowed list).'], 'javascript', 'res.json({ id: user.id, name: user.name }); // never spread the whole record')],
  [/^api\/unauth-endpoint$/, g('A documented endpoint answers without signing in.', ['Require authentication on it, or mark it public on purpose in the spec.'], 'yaml', "security:\n  - bearerAuth: []")],
  [/^api\/spec-mismatch$/, g('The live API does not behave the way its documentation says.', ['Update the spec or fix the endpoint so they match.'], 'text', '# regenerate the OpenAPI document from the code')],
  [/^api\/(ok|not-tested)$/, NOTHING('The API checks found nothing to fix, or there was nothing to test.')],
  // Layout / QA
  [/^layout\/overflow-/, g('Content spills outside the screen on this device size, so part of the page is cut off or needs sideways scrolling.', ['Find the element wider than the screen (often an image or table).', 'Give it a maximum width of 100%.'], 'css', 'img, table, pre { max-width: 100%; }\nbody { overflow-x: hidden; }')],
  [/^layout\/obscured-/, g('Something covers important content or a button on this device size.', ['Find the fixed or absolutely positioned element and give the page room or move it.'], 'css', '.sticky-banner { position: sticky; top: 0; }\nmain { scroll-margin-top: 64px; }')],
  [/^layout\/broken-images-/, g('Some pictures do not load.', ['Fix the image address or upload the missing file.', 'Add alt text so a missing picture still makes sense.'], 'html', '<img src="/images/team.jpg" alt="The support team">')],
  [/^layout\/http-5xx-/, g('The site\'s own server returned an error while loading the page.', ['Look at the server logs for the failing request and fix it.'], 'text', '# check your server logs for 5xx responses')],
  [/^layout\/console-errors-/, g('The page throws errors in the browser, which often means something on it is broken.', ['Open the browser console, reproduce the error and fix the script that throws it.'], 'text', '# open DevTools > Console and fix the first error shown')],
  [/^layout\/ok-/, NOTHING('The layout looks fine at this screen size.')],
  [/^layout\/unmeasured-/, g('Bydor could not measure this page at this screen size, so layout results are missing.', ['Check that the page finishes loading and is not stuck behind a pop-up or login.'], 'text', '# re-run the scan once the page loads fully')],
  [/^perf\/compression$/, g('Pages take longer to load than they need to, and you pay for the extra bandwidth.', ['Turn on Brotli or gzip on your server or CDN.'], 'nginx', 'gzip on;\ngzip_types text/css application/javascript application/json image/svg+xml;')],
  [/^perf\/caching$/, g('Returning visitors download the same files again.', ['Let browsers keep files whose name changes when their content does.'], 'http', 'Cache-Control: public, max-age=31536000, immutable')],
  [/^perf\/images$/, g('Visitors, mostly on phones, download far more image than they see.', ['Resize the image to its shown size, or offer several sizes with srcset.'], 'html', '<img src="hero-800.webp" srcset="hero-800.webp 800w, hero-1600.webp 1600w" sizes="100vw" alt="...">')],
  [/^perf\/scripts$/, g('The page is slow to become usable, mostly on phones.', ['Load code only where it is used and drop what you do not need.'], 'js', 'const Chart = React.lazy(() => import("./Chart"));')],
  [/^perf\/repeated-calls$/, g('The same request is paid for more than once, which adds cost and delay.', ['Call once and share the result.', 'Check for effects that run on every render.'], 'js', 'useEffect(() => { load(); }, []); // once, not on every render')],
  [/^perf\/dev-build$/, g('Visitors get the slow development version, which also shows internal details.', ['Deploy the production build.'], 'text', 'NODE_ENV=production npm run build')],
  [/^(perf\/ok|scan\/performance-only)$/, NOTHING('Nothing to fix: this says what was checked.')],
  [/^layout\/access-refused$/, g('The signed-in account was refused this page, so it was not checked.', ['Nothing to do if this account should not open the page.', 'Otherwise fix the permission, or scan with an account that may open it.'], 'text', '# check which roles may open this address')],
  [/^layout\/main-status$/, g('The page itself did not load successfully, so other results may be incomplete.', ['Check the address, that the site is deployed, and any password or preview protection.', 'Pass extra headers or Basic auth if the site needs them.'], 'text', '# bydor https://staging.example.com --headers \'{"x-preview-token":"..."}\'')],
  [/^layout\/broken-link$/, g('A link on the page leads to a page that does not exist.', ['Fix the link, or add a redirect from the old address.'], 'nginx', 'rewrite ^/old-page$ /new-page permanent;')],
  [/^layout\/page-unreachable$/, g('A linked page could not be opened during the scan.', ['Open the link yourself; fix it or remove it.'], 'text', '# check the link target loads in a browser')],
  // Accessibility
  [/^a11y\/wcag-violation$/, g('Some people, such as screen-reader or keyboard users, cannot use part of this page.', ['Open the listed element and apply the fix axe describes.', 'Re-run the scan to confirm it is gone.'], 'html', '<button aria-label="Close dialog"><svg aria-hidden="true">...</svg></button>')],
  [/^a11y\/(ok|not-analyzed)$/, NOTHING('No automatic accessibility problems were found, or the page could not be checked.')],
  // Payments
  [/^payment\/insecure-checkout$/, g('A payment page sends or loads something without encryption.', ['Serve every checkout page and asset over HTTPS.', 'Change any http:// links on the page to https://.'], 'html', '<script src="https://cdn.example.com/lib.js"></script>')],
  [/^payment\/raw-card-input$/, g('Card numbers are typed into a field you control, which brings your whole site into card-data rules.', ['Use the payment provider\'s hosted fields or checkout page instead.'], 'html', '<div id="card-element"></div> <!-- provider-hosted field -->')],
  [/^payment\/checkout-csp-or-sri$/, g('The checkout page does not limit which scripts can run, or load outside scripts without integrity checks.', ['Add a Content-Security-Policy to the checkout page.', 'Add integrity attributes to third-party scripts.'], 'html', '<script src="https://cdn.example.com/pay.js" integrity="sha384-..." crossorigin="anonymous"></script>')],
  [/^payment\/(ok|not-analyzed)$/, NOTHING('No checkout problems were found, or there was no checkout to check.')],
  // Health data
  [/^hipaa\/phi-in-url-or-console$/, g('Patient-style details appear in a web address or the browser console, where they get logged.', ['Move identifiers out of URLs into a request body or session.', 'Remove console output that prints patient data.'], 'javascript', "fetch('/api/visit', { method: 'POST', body: JSON.stringify({ visitId }) });")],
  [/^hipaa\/third-party-tracker$/, g('Advertising or analytics tools run on a patient page and may receive health-related information.', ['Remove trackers from logged-in and patient pages, or sign a data agreement and configure them not to collect page data.'], 'html', '<!-- no third-party analytics on /patient/* pages -->')],
  [/^hipaa\/cacheable-portal-page$/, g('A page with private information can be stored in shared or browser caches.', ['Send Cache-Control: no-store on logged-in pages.'], 'http', 'Cache-Control: no-store')],
  [/^hipaa\/ok$/, NOTHING('No patient-portal problems were found.')],
  [/^gdpr\/pre-consent-tracker$/, g('Tracking tools start before the visitor agrees, which privacy law does not allow.', ['Load analytics and ad scripts only after the visitor accepts the consent banner.'], 'javascript', "consent.onAccept(() => { const s = document.createElement('script'); s.src = 'https://analytics.example.com/a.js'; document.head.append(s); });")],
  [/^gdpr\/ok$/, NOTHING('No tracking before consent was found.')],
  [/^scan\/failed$/, g('Bydor could not complete the scan.', ['Check the address is reachable from where the scan runs.', 'Check for a login wall, firewall or long-running page, then try again.'], 'text', '# re-run: bydor https://your-site.example.com')],
  [/^scan\/framework-not-named$/, g('The site looks like it uses something whose checks were not asked for, so those checks did not run.', ['Add the name to the framework setting and scan again.'], 'text', '# for example: --framework salesforce,ai')],
  [/^scan\/checks-off$/, g('Some checks were switched off, so this report does not cover them.', ['Remove the names from the disable-checks setting when the checks should run again.'], 'text', '# run again without --disable-checks')],
  // SAP Fiori
  [/^fiori\/unsafe-html-control$/, g('A Fiori control can run script that came from data, which lets an attacker act as the user.', ['Do not build HTML from data in controls; bind text properties instead.', 'Set sanitizeContent=true on sap.ui.core.HTML controls.'], 'javascript', "new sap.ui.core.HTML({ content: html, sanitizeContent: true });")],
  [/^fiori\/odata-csrf-or-exposure$/, g('An SAP data service accepts changes without a request token, or shows its structure or errors to anyone.', ['Require a valid X-CSRF-Token on every change request.', 'Require login on $metadata and the service document.', 'Return generic errors without client numbers or host names.'], 'text', '# SAP Gateway: enable CSRF protection and set the service to require authentication (transaction /IWFND/MAINT_SERVICE)')],
  [/^fiori\/odata-batch-error$/, g('A batched OData call fails inside a response that still says "OK", hiding the failure.', ['Return the real status for failed parts and fix the failing call.'], 'text', '# inspect the $batch response parts and fix the failing sub-request')],
  [/^fiori\/odata-anonymous-data$/, g('Data rows are returned to someone who is not logged in.', ['Require login on the OData service.', 'Remove personal fields from anything a public page needs.'], 'text', '# SAP Gateway: remove the anonymous user from the service, or restrict it with authorization objects')],
  [/^fiori\/odata-verbose-error$/, g('Error answers include internal technical details that help an attacker.', ['Switch off detailed error output in production.'], 'text', '# /IWFND/ERROR_LOG: set error detail level to minimal in production')],
  [/^fiori\/csrf-weak$/, g('The anti-forgery token is too short or too predictable.', ['Generate tokens with a secure random generator, at least 128 bits, new for each session.'], 'text', '# use the platform CSRF mechanism; do not replace it with a custom token')],
  [/^fiori\/debug-mode$/, g('The app is running in debug mode, which exposes source code and slows it down.', ['Remove sap-ui-debug and -dbg sources from production.', 'Turn component preload back on.'], 'html', '<script id="sap-ui-bootstrap" src="resources/sap-ui-core.js" data-sap-ui-async="true"></script>')],
  [/^fiori\/outdated-ui5$/, g('The SAPUI5 version is old and may no longer get security fixes.', ['Check SAP\'s version overview for the maintained releases.', 'Plan an upgrade to a maintained version.'], 'text', '# update the UI5 version in your launchpad or ui5.yaml')],
  [/^fiori\/session-(cache-hygiene|cookie-flags)$/, g('Session cookies or cached pages are less protected than they should be.', ['Set HttpOnly, Secure and SameSite on SAP session cookies.', 'Send Cache-Control: no-store on the launchpad.'], 'text', '# ICM profile: icm/HTTP/... set-cookie flags; add response header Cache-Control: no-store')],
  [/^fiori\/icon-button-no-label$/, g('Buttons that show only an icon cannot be understood by screen-reader users.', ['Give each icon button a tooltip and an accessible name.'], 'xml', '<Button icon="sap-icon://delete" tooltip="Delete item" ariaLabelledBy="deleteLabel"/>')],
  [/^fiori\/table-no-label$/, g('A table has no name that a screen reader can announce.', ['Add an accessible label or a headerText to the table.'], 'xml', '<Table headerText="Open orders" ariaLabelledBy="ordersTitle"/>')],
  [/^fiori\/stuck-blocklayer$/, g('A grey overlay covers the whole app and blocks every click.', ['Find the busy dialog or popup that never closes and fix the code that should close it.'], 'javascript', 'this._busyDialog.close(); // in the handler that finishes the load, including the error path')],
  [/^fiori\/(not-settled|ok)$/, NOTHING('The app finished loading, or the check could not wait longer.')],
  // Salesforce
  [/^salesforce\/apex-controller-exposure$/, g('Server code that guests can call is visible and may return more than intended.', ['Remove guest access to Apex classes that are not needed.', 'Use "with sharing" and check field access in every method.'], 'apex', 'public with sharing class SafeController {\n  @AuraEnabled(cacheable=true) public static List<Case> rows() {\n    return [SELECT Id, Subject FROM Case WITH USER_MODE LIMIT 20];\n  }\n}')],
  [/^salesforce\/self-registration-link$/, g('Anyone on the internet can create an account on this community.', ['Turn self-registration off if it is not meant to be public.', 'Review what a new user can see.'], 'text', '# Experience Builder > Administration > Login & Registration > uncheck self-registration')],
  [/^salesforce\/(public-record-surface|guest-record-payload)$/, g('Records are visible to guest (not logged-in) visitors.', ['Review the guest user profile and sharing rules.', 'Remove access to objects and fields the public page does not need.'], 'text', '# Setup > Sites > Public Access Settings: remove object and field permissions that guests do not need')],
  [/^salesforce\/verbose-error$/, g('Error answers reveal internal code names and stack traces.', ['Catch errors in Apex and return a short message.'], 'apex', "try { /* ... */ } catch (Exception e) { throw new AuraHandledException('Something went wrong.'); }")],
  [/^salesforce\/debug-mode$/, g('The site is running in debug mode.', ['Turn debug mode off for the guest user and in production.'], 'text', '# Setup > Session Settings and user debug mode: disable')],
  [/^salesforce\/csp-weak$/, g('The site does not limit which scripts can run.', ['Set Content Security Policy to strict in the site settings.'], 'text', '# Experience Builder > Settings > Security > Content Security Policy: Strict CSP')],
  [/^salesforce\/session-cache-hygiene$/, g('Signed-in pages may be saved in caches.', ['Send Cache-Control: no-store on authenticated pages.'], 'http', 'Cache-Control: no-store')],
  [/^salesforce\/id-leak-to-third-party$/, g('Record IDs are sent to outside services such as analytics.', ['Strip IDs from page addresses and analytics events.'], 'javascript', 'analytics.track("view", { page: "case" }); // not the record id')],
  [/^salesforce\/(not-settled|ok)$/, NOTHING('The site finished loading, or the check could not wait longer.')],
  // AI
  [/^ai\/endpoint-inventory$/, g('This lists the AI services the page talks to, so you can confirm each one is meant to be reachable.', ['Check each endpoint needs to be public.', 'Make sure each has sign-in or rate limits.'], 'text', '# review the listed endpoints')],
  [/^ai\/key-in-request$/, g('The page sends an AI provider key from the visitor\'s browser, so anyone can copy it and spend your money.', ['Revoke the key now.', 'Call the provider from your server, which holds the key.'], 'javascript', "// browser\nconst r = await fetch('/api/chat', { method: 'POST', body: JSON.stringify({ message }) });\n// server\nconst key = process.env.OPENAI_API_KEY;")],
  [/^ai\/key-in-storage$/, g('A key sits in browser storage where any script on the page can read it.', ['Stop writing the key to localStorage or sessionStorage.', 'For bring-your-own-key, hold it in memory only, or send it to your server once.'], 'javascript', "let apiKey = ''; // in memory for this tab only\ninput.addEventListener('change', (e) => { apiKey = e.target.value; });")],
  [/^ai\/key-in-bundle$/, g('A Google API key that can call Gemini ships to every visitor.', ['Restrict the key to the Generative Language API and your own sites, or move the call to your server.'], 'text', '# Google Cloud Console > Credentials > the key > API restrictions + HTTP referrers')],
  [/^ai\/open-proxy$/, g('Anyone can call your AI endpoint, which they could use to run up your bill.', ['Require sign-in or a signed token on the endpoint.', 'Allow only your own website in CORS.', 'Add rate limits per user and per IP, and a spending cap at the provider.'], 'javascript', "app.post('/api/chat', requireSession, rateLimit({ windowMs: 60_000, max: 20 }), handler);\napp.use(cors({ origin: 'https://app.example.com' }));")],
  [/^ai\/prompt-or-tools-exposed$/, g('Hidden instructions, tool definitions or document text that should stay private are visible to visitors.', ['Build the system prompt and tool list on the server.', 'Send the browser only the user\'s message.', 'Do not return retrieved text or store IDs.'], 'javascript', "// server\nconst messages = [{ role: 'system', content: SYSTEM_PROMPT }, { role: 'user', content: req.body.message }];")],
  [/^ai\/verbose-provider-error$/, g('Raw error messages from the AI provider reach visitors, revealing account or model details.', ['Catch provider errors on the server and return a short, friendly message.'], 'javascript', "try { /* call provider */ } catch (e) { log.error(e); res.status(502).json({ error: 'The assistant is unavailable right now.' }); }")],
  [/^ai\/unsafe-html-render$/, g('The AI\'s answer is put on the page as raw HTML, so a crafted answer could run a script in your visitor\'s session.', ['Show answers as plain text, or sanitise the HTML first.'], 'javascript', "el.innerHTML = DOMPurify.sanitize(marked.parse(answer)); // or: el.textContent = answer;")],
  [/^ai\/(not-settled|ok)$/, NOTHING('The AI checks finished, or an open stream was left alone.')],
];

const UNCHECKED_IMAGE = g('A picture hosted on another site could not be checked. It may well show for your visitors.', ['Open your page in a normal browser and look for the picture.', 'If it is missing, fix the link on your page.', 'To stop depending on the other site, host your own copy if you have the right to.'], 'html', '<img src="/images/camera.jpg" alt="Instant camera">');

/** True when this finding ID has real guidance (not the generic fallback). Used by verify:coverage. */
export const hasSpecificGuidance = (id: string): boolean => CODEBOOK.some(([re]) => re.test(id));

const sentences = (text: string): string[] => text.split(/(?<=[.!?])\s+/).map((s) => s.trim()).filter(Boolean).slice(0, 4);

/** Guidance for a finding. Falls back to its own remediation text, so every finding always gets all three parts. */
export function guidanceFor(f: Pick<Finding, 'id' | 'title' | 'detail' | 'remediation'> & Partial<Pick<Finding, 'severity'>>): Guidance {
  // An image another site refused to give the scanner may be fine for visitors, so it is not called broken.
  if (f.severity === 'info' && /^layout\/broken-images-/.test(f.id)) return UNCHECKED_IMAGE;
  const hit = CODEBOOK.find(([re]) => re.test(f.id));
  if (hit) return hit[1];
  const steps = sentences(f.remediation);
  return g(`${f.title}.`, steps.length ? steps : ['Review this finding and fix the cause shown in its details.'], 'text', `# ${(f.remediation || f.title).replace(/\n/g, ' ').slice(0, 200)}`);
}
