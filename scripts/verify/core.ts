/**
 * npm run verify:core [-- --scenario a,b] [-- --json file]
 *
 * Every feature that existed before the framework modules: security headers, cookies, exposed files, secrets, DOM XSS, CORS and
 * API data exposure, layout and runtime errors, WCAG, PCI / HIPAA / GDPR hygiene, API QA from an OpenAPI document, signed-in
 * scans, PHI/PAN masking, Markdown / HTML / PDF / JSON / webhook outputs, CLI flags and exit codes, and resilience to stalled
 * pages. Local harnesses only: no internet, no accounts. Hosts that would need the internet (trackers) are checked with the
 * same fake page context the unit tests use, and the scenario says so.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { checkPerformance } from '../../src/checks/performance';
import * as http from 'node:http';
import type { ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { checkCors } from '../../src/checks/cors';
import { possibleSecrets, scanText } from '../../src/checks/secrets';
import { compareVersions, detectLibraries, embeddedData, isPlatformScript, personalData, sourceMapReference, vulnerabilitiesFor } from '../../src/checks/exposure';
import { chromium } from 'playwright';
import { runScan as runScanApi, scanFailureReport } from '../../src/api';
import { hasSpecificGuidance } from '../../src/guidance';
import { startNetworkGuard, type GuardOptions } from '../../src/utils/network-guard';
import { checkDomSecurity } from '../../src/checks/dom-security';
import { checkHeaders } from '../../src/checks/headers';
import { checkLayout } from '../../src/checks/layout';
import { checkWcag } from '../../src/checks/wcag';
import { checkHipaaHygiene } from '../../src/checks/hipaa-hygiene';
import { checkPaymentHygiene } from '../../src/checks/payment-hygiene';
import { checkPrivacyA11y } from '../../src/checks/privacy-a11y';
import { generateCertificateHtml } from '../../src/pdf-reporter';
import { generateHtmlReport } from '../../src/html-reporter';
import { renderMarkdown, MARKER } from '../../src/reporter';
import { buildJsonPayload, buildSlackPayload, buildTeamsPayload } from '../../src/webhook-reporter';
import { refreshedSessionSecrets, runScan } from '../../src/scanner';
import type { ScanResult } from '../../src/types';
import { fakeContext, html, request } from '../../test/helpers';
import { session, twoUsersServer } from '../../test-fixture/two-users';
import { badSite, cleanSite, CONSOLE_SECRET, FAKE_EMAIL, PLANTED, SECRET_TAILS } from './fixtures/core';
import { config, FAST, main, runCli, runSuite, scan, scanRoutes, serve, serveRoutes, tempDir, type Handler, type Scenario, suiteFrameworks } from './lib';

// HIPAA is left out: named, it judges every page. The scenarios about it name it themselves.
suiteFrameworks('web', 'pci', 'gdpr', 'wcag');

/** Everything a user could see. `raw: false` leaves out the unmasked finding objects, to test that the reporters mask on their own. */
const everything = (r: ScanResult, raw = true) => (raw ? JSON.stringify(r.findings) : '') + renderMarkdown(r, 'critical') + generateHtmlReport(r, r.targetUrl, 'critical') + generateCertificateHtml(r, 'critical', {}) + JSON.stringify(buildJsonPayload(r, 'critical')) + JSON.stringify(buildSlackPayload(r, 'critical')) + JSON.stringify(buildTeamsPayload(r, 'critical'));
const gate = (r: ScanResult) => r.findings.filter((f) => f.severity === 'critical' || f.severity === 'warning').map((f) => `${f.id}:${f.severity}`);
const json = (res: ServerResponse, body: unknown, status = 200, headers: Record<string, string> = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(body)); };
const bearer = [{ bearer: [] }];

// ── Scenarios ────────────────────────────────────────────────────────────────────────────────────────────────

const scenarios: Scenario[] = [
  {
    name: 'bad-site',
    describe: 'a site that is wrong in every way: headers, cookies, exposed files, secrets, DOM XSS, CORS, layout, WCAG, crawl',
    async run(r) {
      const { result, fixture } = await scanRoutes(badSite(), '/', { maxPages: 4 });
      r.equal('maxPages: 4 scans exactly four pages, though more are linked', result.pages.length, 4, ['feature:crawl']);
      r.check('the crawler never leaves the site (an off-site link was on the page)', result.pages.every((p) => p.startsWith(`http://127.0.0.1:${new URL(fixture.origin).port}/`)) && !result.findings.some((f) => /offsite\.verify\.invalid/.test(JSON.stringify(f))), result.pages.join(', '), ['feature:crawl']);
      r.check('the report names the buttons and forms it did not use', /Not tested: buttons and forms/.test(renderMarkdown(result, 'critical')) && !!result.notClicked?.length, JSON.stringify(result.notClicked ?? []), ['feature:not-clicked']);
      const listed = (await scanRoutes(badSite(), '/', { pages: ['/?screen=1'] })).result;
      r.check('a listed address is scanned after the start address', listed.pages.length === 2 && /listed for this scan/.test(listed.pageSelection ?? ''), listed.pages.join(', '), ['feature:page-list']);
      r.check('no check crashed', !result.findings.some((f) => /check-error/.test(f.id)), result.findings.filter((f) => /check-error/.test(f.id)).map((f) => f.detail).join('; '));
      // headers
      r.has(result, 'headers/csp-missing', 'warning'); r.has(result, 'headers/xfo-missing', 'warning');
      r.has(result, 'headers/xcto-missing', 'warning'); r.has(result, 'headers/referrer-policy-missing', 'warning');
      r.has(result, 'headers/hsts-missing', 'info', 'on plain http');
      r.lacks(result, 'cors/unauth-pii', 'when the API request carried a session cookie (it is not anonymous)');
      const cookies = result.findings.filter((f) => f.id === 'headers/cookie-flags');
      r.check('cookie without HttpOnly and SameSite is a warning naming both', cookies.some((f) => /`sess`/.test(f.title) && /HttpOnly, SameSite/.test(f.title) && f.severity === 'warning'), JSON.stringify(cookies.map((f) => f.title)), ['headers/cookie-flags']);
      r.check('an HttpOnly cookie is only faulted for what it lacks', cookies.some((f) => /`prefs`/.test(f.title) && !/HttpOnly/.test(f.title)), JSON.stringify(cookies.map((f) => f.title)));
      // exposed files
      r.has(result, 'headers/exposed-env', 'critical'); r.has(result, 'headers/exposed-git', 'critical');
      r.has(result, 'headers/exposed-swagger', 'warning'); r.has(result, 'headers/exposed-openapi', 'warning');
      // secrets
      for (const id of Object.keys(PLANTED)) r.has(result, id, 'critical', '(planted in /app.js)');
      const doubt = r.has(result, 'secrets/possible-secret', 'info', '(a secret-sounding name in /app.js)');
      r.match('it names the variable', doubt?.detail ?? '', /`clientSecret` in /);
      r.excludes('the doubtful value is never in any report', everything(result), 'Pz2kLw9vBn4tRy6h', ['feature:redaction']);
      r.has(result, 'secrets/url-query-leak', 'critical'); r.has(result, 'secrets/console-leak', 'critical');
      const reported = new Set(result.findings.filter((f) => f.category === 'secrets' && f.severity !== 'pass').map((f) => f.id));
      r.check('only the planted rules plus the query and console leaks are reported (the Stripe publishable key and Supabase anon JWT are not)', reported.size === Object.keys(PLANTED).length + 3, [...reported].join(), ['feature:public-key-allowlist']);
      r.excludes('the publishable key is not echoed', everything(result), 'pk_live_51VerifySafe');
      // DOM XSS
      for (const id of ['dom/url-to-sink', 'dom/untrusted-script-or-iframe', 'dom/insecure-postmessage']) r.has(result, id, 'critical');
      r.has(result, 'dom/javascript-href', 'warning');
      // CORS
      r.has(result, 'cors/wildcard-credentials', 'critical'); r.has(result, 'cors/reflected-origin-credentials', 'critical');
      // API hygiene seen in traffic
      r.has(result, 'api/cache-or-nosniff', 'warning');
      // layout / runtime, both viewports
      const overflow = r.has(result, 'layout/overflow-desktop', 'warning');
      if (!r.fast) {
        r.match('the overflow is reported once, for both viewports', overflow?.title ?? '', /on desktop and mobile$/, ['layout/overflow-mobile']);
        r.match('and says where each was measured', overflow?.location ?? '', /desktop 1440x900[\s\S]*mobile 390x844/);
        r.lacks(result, 'layout/overflow-mobile', '(folded into the desktop finding)');
      }
      // The fixture breaks the same way at both sizes, so these are one finding each, naming both.
      for (const [name, severity] of [['obscured', 'warning'], ['broken-images', 'warning'], ['http-5xx', 'critical'], ['console-errors', 'warning']] as const) {
        const hit = r.has(result, `layout/${name}-desktop`, severity);
        if (r.fast) continue; // --fast scans the desktop viewport only
        r.match(`${name} is reported once for both viewports`, hit?.title ?? '', /on desktop and mobile$/);
        r.match(name + ' says where each was measured', hit?.location ?? '', /desktop 1440x900[\s\S]*mobile 390x844/);
        r.lacks(result, `layout/${name}-mobile`, '(folded into the desktop finding)');
      }
      r.has(result, 'layout/broken-link', 'warning', '(a linked page returned 404 while crawling)');
      // WCAG
      const wcag = result.findings.filter((f) => f.id === 'a11y/wcag-violation');
      for (const [rule, re] of [['contrast', /contrast/i], ['title', /<title>/i], ['lang', /lang attribute/i], ['alt text', /alternative text/i], ['form labels', /labels/i], ['link text', /discernible text/i]] as const) {
        r.check(`axe reports ${rule}`, wcag.some((f) => re.test(f.title)), wcag.map((f) => f.title).join(' | '), ['a11y/wcag-violation']);
      }
      r.check('missing alt text is critical', wcag.some((f) => f.severity === 'critical' && /alternative text/i.test(f.title)), 'no critical alt-text finding');
      r.has(result, 'a11y/wcag-violation', 'info');
      // crawl
      r.check('the crawl followed same-origin links (pages scanned)', result.pages.length >= 2, `pages: ${result.pages.length}`, ['feature:crawl']);
      // read-only + redaction
      r.check('Bydor sent no POST, PUT or DELETE', fixture.hits.every((h) => ['GET', 'HEAD', 'OPTIONS'].includes(h.method)), JSON.stringify(fixture.hits.filter((h) => !['GET', 'HEAD', 'OPTIONS'].includes(h.method)).map((h) => h.method + h.url)), ['feature:read-only']);
      const out = everything(result);
      for (const [id, tail] of Object.entries(SECRET_TAILS)) r.excludes(`${id}: the secret value is never in any report`, out, tail, ['feature:redaction']);
      r.excludes('the console secret value is never reported', out, CONSOLE_SECRET);
      r.excludes('the query-string token is never reported', out, 'abc123def');
      r.excludes('the personal email from the API is never reported', out, FAKE_EMAIL);
    },
  },
  {
    name: 'secret-lookalikes',
    describe: 'database URLs with a password are found; ordinary values that resemble service keys are not',
    async run(r) {
      const found = (text: string) => scanText(text).map((h) => h.ruleId);
      for (const url of [`mysql://app:${'Zk9qLm2xPw'}@db.internal:3306/shop`, `mariadb://app:${'Zk9qLm2xPw'}@db.internal/shop`, `redis://:${'Zk9qLm2xPw'}@cache.internal:6379`]) {
        const scheme = url.split(':')[0];
        r.equal(`a ${scheme} URL with a password is found`, found(`const u = "${url}";`), ['database-uri']);
        r.excludes(`the ${scheme} password is masked`, JSON.stringify(scanText(url)), 'Zk9qLm2xPw');
      }
      const harmless = [
        `cache-key-${'9c8d7e6f'.repeat(4)}`, `mailgun cache-key-${'9c8d7e6f'.repeat(4)}`, `key-${'9c8d7e6f'.repeat(4)}`, `TASK${'4e5f6a7b'.repeat(4)}`,
        'xoxo-gossip-girl', 'npm_config_registry', 'glpat-short', 'SG.example.value', 'redis://cache.internal:6379', 'https://hooks.slack.com/services/', 'sb_publishable_abcdefghij1234567890',
      ];
      const doubt = (name: string, value: string) => possibleSecrets(`var c = { ${name}: "${value}" };`);
      const random = 'Qx7m' + 'Pz2kLw9vBn4tRy6h';
      r.equal('a secret-sounding name with a random value is a doubt', [doubt('secretApiKey', random), doubt('CLIENT_SECRET', random), doubt('"db.password"', random)].map((x) => x.length), [1, 1, 1]);
      r.equal('public, unrelated, wordy and placeholder values are not', [
        doubt('publicApiKey', random), doubt('apiKey', random), doubt('Uo.stylesheetToken', 'lwc-' + '7c1bq2k9f3a'), doubt('token', 'f.concat(a1,b2);x9()'),
        possibleSecrets(`<script data-cf-beacon='{"version":"2024.11.0","token":"${random}"}'></script>`),
        doubt('csrfToken', random), doubt('nextPageToken', random), doubt('buildHash', random), doubt('passwordLabel', random),
        doubt('password', 'new-password'), doubt('apiKey', 'your_key_1234567890'), doubt('apiKey', 'AIza' + 'SyA1234567890abcdefghijklmnopqrstu'), doubt('token', '/api/v1/token/refresh2'),
      ].flat(), []);
      r.equal('look-alike values are not reported', harmless.filter((v) => found(`const v = "${v}";`).length), []);
    },
  },
  {
    name: 'exposure',
    describe: 'source maps, an old library, personal details in Next.js data and a tracker that ignores Global Privacy Control, and a site that does none of it',
    async run(r) {
      const fake: GuardOptions = { resolve: async () => ['93.184.216.34'], dial: (a) => (a === '93.184.216.34' ? '127.0.0.1' : a) };
      const signals: string[] = [];
      let port = 0;
      const js = (body: string) => (_q: unknown, res: ServerResponse) => { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end(body); };
      const hidden = `ghp_${'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3h2'}`;
      const people = [{ name: 'A', email: 'ann.lee@mail.invalid', phone: '+1 555 010 0001' }, { name: 'B', email: 'bo.kim@mail.invalid', phone: '+1 555 010 0002' }];
      const routes = (bad: boolean): Record<string, Handler> => ({
        '/': (q, res) => {
          html(res, `<!doctype html><html lang="en"><head><title>x</title></head><body><main><h1>x</h1></main>
            <script id="__NEXT_DATA__" type="application/json">${JSON.stringify({ props: { pageProps: bad ? { people } : { people: [{ name: 'A' }], contact: { email: 'support@shop.invalid' } } } })}</script>
            <script src="/vendor.js"></script><script src="/app.js"></script>
            ${bad ? `<script>fetch('http://www.clarity.ms:${port}/collect', { mode: 'no-cors' });</script>` : ''}</body></html>`);
        },
        '/vendor.js': js(`/*! jQuery v${bad ? '1.8.3' : '99.0.0'} | (c) */ window.x = 1;`),
        '/app.js': js(`window.y = 2;${bad ? '\n//# sourceMappingURL=app.js.map' : ''}`),
        '/app.js.map': (_q, res) => json(res, { version: 3, sources: ['src/app.ts'], sourcesContent: [`// deploy note\nconst t = "${hidden}";`], mappings: '' }),
        '/collect': (q, res) => { signals.push(String(q.headers['sec-gpc'] ?? '')); res.writeHead(204); res.end(); },
      });
      const scanSite = async (bad: boolean) => {
        const site = await serveRoutes(routes(bad));
        port = Number(new URL(site.origin).port);
        try {
          return await runScan({ targetUrl: `http://shop.test:${port}/`, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, fast: FAST, blockPrivateNetworks: true, networkGuard: fake, frameworks: ['gdpr'] });
        } finally { await site.close(); }
      };
      const result = await scanSite(true);
      const map = r.has(result, 'headers/exposed-sourcemap', 'warning');
      r.match('the source map finding says it may be intentional', map?.detail ?? '', /on purpose/);
      r.has(result, 'secrets/github-token', 'critical', '(only in the original source, not the bundle)');
      const lib = r.has(result, 'dom/vulnerable-library', 'warning');
      r.match('it names the library, version and what was not tested', `${lib?.title} ${lib?.detail} ${lib?.remediation}`, /jquery 1\.8\.3[\s\S]*CVE-[\s\S]*does not test[\s\S]*Upgrade jquery to/);
      const data = r.has(result, 'headers/private-data-in-page', 'info');
      r.match('the fields are named and counted', data?.detail ?? '', /email \(2 different\), phone \(2 different\)/);
      for (const value of ['ann.lee', '010 0002', hidden.slice(8)]) r.excludes('no embedded value is reported', everything(result), value, ['feature:redaction']);
      const gpc = r.has(result, 'gdpr/tracker-despite-gpc', 'info');
      r.match('it names the tracker and does not claim a broken law', gpc?.detail ?? '', /Microsoft Clarity[\s\S]*not proof/);
      r.check('the second load really sent Sec-GPC: 1', signals.includes('1') && signals.includes(''), JSON.stringify(signals), ['gdpr/tracker-despite-gpc']);
      r.check('the Markdown, HTML and certificate say what Info means', [renderMarkdown(result, 'critical'), generateHtmlReport(result, result.targetUrl, 'critical'), generateCertificateHtml(result, 'critical', {})].every((o) => o.includes('They never change the result')), 'a report has Info items without the note', ['feature:report-markdown']);
      const clean = await scanSite(false);
      for (const id of ['headers/exposed-sourcemap', 'dom/vulnerable-library', 'headers/private-data-in-page', 'gdpr/tracker-despite-gpc', 'secrets/github-token']) r.lacks(clean, id);

      r.equal('libraries shipped by Salesforce or SAP are told apart from the site\'s own', [
        'https://x.invalid/auraFW/javascript/abc/aura_prod.js', 'https://x.invalid/s/sfsites/auraFW/a.js', 'https://ui5.sap.com/1.96.0/resources/sap-ui-core.js',
        'https://x.invalid/sap/public/bc/ui5_ui5/resources/sap/ui/thirdparty/jquery.js', 'https://x.invalid/resource/1700000000000/jquery.js', 'https://x.invalid/js/jquery.js',
      ].map(isPlatformScript), [true, true, true, true, false, false]);

      // Detector details that do not need a browser.
      r.equal('versions compare as numbers, pre-releases first', [compareVersions('1.10.0', '1.9.1'), compareVersions('3.0.0-beta1', '3.0.0'), compareVersions('2.0', '2.0.0')], [1, -1, 0]);
      r.equal('a library is read from a CDN file name or path', [detectLibraries('https://cdn.invalid/ajax/libs/jquery/1.8.3/jquery.min.js', '').map((l) => `${l.name} ${l.version}`), detectLibraries('https://x.invalid/js/jquery-3.4.1.min.js', '').map((l) => l.version)], [['jquery 1.8.3'], ['3.4.1']]);
      r.equal('a current version has nothing listed', vulnerabilitiesFor('jquery', '99.0.0'), []);
      r.equal('only a real source map comment counts', [sourceMapReference('var a = "//# sourceMappingURL=no.map";', {}), sourceMapReference('x()\n//# sourceMappingURL=a.js.map\n', {}), sourceMapReference('x()', { sourcemap: 'h.map' })], [undefined, 'a.js.map', 'h.map']);
      const flight = `<script>self.__next_f.push([1,${JSON.stringify('5:' + JSON.stringify([{ passwordHash: '$2b$10$' + 'a'.repeat(40) }]))}])</script>`;
      r.equal('App Router data is read, and one password hash is enough', personalData(embeddedData(flight)), [{ label: 'password or password hash', count: 1 }]);
      r.equal('public structured data, one contact, a label and masked values are not flagged', [
        personalData(embeddedData('<script type="application/ld+json">[{"email":"a@x.invalid"},{"email":"b@x.invalid"}]</script>')),
        personalData('{"email":"owner@shop.invalid"}'), personalData('{"password":"Password"}'), personalData('[{"email":"a***@x.invalid"},{"phone":"hidden"}]'),
      ].flat(), []);
    },
  },
  {
    name: 'clean-site',
    describe: 'a correct site produces every pass and no warning or critical finding',
    async run(r) {
      const { result } = await scanRoutes(cleanSite(), '/', { maxPages: 2 });
      r.equal('no warnings or critical findings', gate(result).filter((x) => !/broken-images/.test(x)), []);
      for (const id of ['headers/ok', 'secrets/none', 'dom/ok', 'cors/none', 'a11y/ok', 'layout/ok-desktop', 'layout/ok-mobile', 'gdpr/ok']) r.has(result, id, 'pass');
      const hsts = result.findings.find((f) => f.id === 'headers/hsts-missing');
      r.check('HSTS is informational on plain http, never a warning', !hsts || hsts.severity === 'info', hsts?.severity ?? '');
    },
  },
  {
    name: 'unauth-api',
    describe: 'an anonymous API returning personal data (cookie-less visitor), and a protected API that passes',
    async run(r) {
      const open: Record<string, Handler> = {
        '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>x</title></head><body><main><h1>x</h1></main><script>fetch('/api/people', { headers: { 'x-fixture-page': '1' } }).then((r) => r.text());</script></body></html>`),
        '/api/people': (_q, res) => json(res, [{ id: 1, email: FAKE_EMAIL, phone: '+1-555-0100' }], 200, { 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' }),
      };
      const exposed = (await scanRoutes(open, '/')).result;
      const pii = r.has(exposed, 'cors/unauth-pii', 'warning');
      r.match('the fields are named', pii?.detail ?? '', /email, phone|phone, email/);
      r.excludes('the value is never reported', everything(exposed), FAKE_EMAIL, ['feature:redaction']);
      const guarded: Record<string, Handler> = {
        '/': open['/'],
        '/api/people': (_q, res) => json(res, { error: 'unauthorized' }, 401, { 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' }),
      };
      const safe = (await scanRoutes(guarded, '/')).result;
      r.has(safe, 'cors/ok', 'pass', 'for a protected API');
      r.lacks(safe, 'cors/unauth-pii');
      const dead = (await scanRoutes({ '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>x</title></head><body><main><h1>x</h1></main><script>fetch('/api/never', { headers: { 'x-fixture-page': '1' } });</script></body></html>`), '/api/never': () => { /* never answers */ } }, '/')).result;
      r.has(dead, 'cors/unreachable', 'info', '(an /api call that never answers)');
    },
  },
  {
    name: 'context-https',
    describe: 'HSTS, CORS secrets, payment and tracker checks that need an https site or third-party hosts (fake page context, no network)',
    async run(r) {
      const h = (mainHeaders: Record<string, string>) => checkHeaders(fakeContext('https://app.example/', { mainHeaders }));
      r.has(await h({}), 'headers/hsts-missing', 'warning', 'on https');
      const weak = r.has(await h({ 'strict-transport-security': 'max-age=3600' }), 'headers/hsts-weak', 'warning');
      r.match('the short max-age is reported', weak?.detail ?? '', /max-age=3600/);
      r.lacks(await h({ 'strict-transport-security': 'max-age=31536000; includeSubDomains', 'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' }), 'headers/hsts-weak', 'for a year-long max-age');

      const body = JSON.stringify({ user: { password: 'verify-fake-password-1', email: FAKE_EMAIL } });
      const third = await checkCors(fakeContext('https://app.example/', { resources: [{ url: 'https://api.thirdparty.example/api/me', method: 'GET', status: 200, resourceType: 'fetch', contentType: 'application/json', headers: {}, setCookies: [], requestHeaders: {}, body, viewport: 'desktop' }] as never }));
      const f = r.has(third, 'cors/unauth-secrets', 'critical', '(secret field on a third-party API)');
      r.excludes('the password value is not reported', JSON.stringify(f), 'verify-fake-password-1', ['feature:redaction']);

      const pay = await checkPaymentHygiene(fakeContext('https://shop.example/checkout', {}, { dom: { insecure: ['http://cdn.example/a.js'] } }));
      r.has(pay, 'payment/insecure-checkout', 'critical', '(mixed content on a checkout page)');
      const noSri = await checkPaymentHygiene(fakeContext('https://shop.example/checkout', { requests: [request('https://js.stripe.com/v3/')] }));
      r.has(noSri, 'payment/checkout-csp-or-sri', 'warning');
      const unread = fakeContext('https://shop.example/checkout');
      (unread.visits[0].page as unknown as { evaluate: () => Promise<never> }).evaluate = async () => { throw new Error('timeout'); };
      r.has(await checkPaymentHygiene(unread), 'payment/not-analyzed', 'info', '(an unreadable page does not pass)');
      r.has(await checkPaymentHygiene(fakeContext('https://shop.example/about', {}, { compliance: { auto: false, modules: ['pci'] } })), 'payment/ok', 'pass');

      const trackers = await checkPrivacyA11y(fakeContext('https://shop.example/', { requests: [request('https://www.google-analytics.com/g/collect'), request('https://connect.facebook.net/en_US/fbevents.js')] }));
      const g = r.has(trackers, 'gdpr/pre-consent-tracker', 'warning');
      r.match('trackers are named', g?.detail ?? '', /Google Analytics.*Meta Pixel|Meta Pixel.*Google Analytics/);
      r.has(await checkPrivacyA11y(fakeContext('https://shop.example/', { requests: [request('https://fonts.googleapis.com/css')] })), 'gdpr/ok', 'pass', '(fonts are not trackers)');
      r.equal('a signed-in scan skips GDPR unless named', (await checkPrivacyA11y(fakeContext('https://shop.example/', { requests: [request('https://www.google-analytics.com/a.js')] }, { authenticated: true }))).length, 0);

      const hip = await checkHipaaHygiene(fakeContext('https://clinic.example/patient/portal', { requests: [request('https://www.google-analytics.com/g/collect')] }, { authenticated: true }));
      r.has(hip, 'hipaa/third-party-tracker', 'warning', '(ad tracker on a patient page)');
    },
  },
  {
    name: 'pci',
    describe: 'a raw card field on the page is critical; hosted fields with CSP and SRI pass; --compliance gates the module',
    async run(r) {
      const CHECKOUT = (inner: string, extra = '') => `<!doctype html><html lang="en"><head><title>Checkout</title><style>input,button{min-height:32px;margin:6px 0;display:block}</style>${extra}</head><body><main><h1>Checkout</h1><form>${inner}</form></main></body></html>`;
      const raw = { '/checkout': (_q: unknown, res: ServerResponse) => html(res, CHECKOUT('<label for="n">Card number</label><input id="n" autocomplete="cc-number"><label for="c">CVC</label><input id="c" name="cvc">')) };
      const bad = (await scanRoutes(raw, '/checkout')).result;
      const f = r.has(bad, 'payment/raw-card-input', 'critical');
      r.match('the offending fields are named', f?.detail ?? '', /\bn, cvc\b/);
      const hosted = (await scanRoutes({
        '/checkout': (_q, res) => html(res, CHECKOUT('<iframe title="Secure card fields" src="/hosted" width="320" height="120"></iframe><button type="submit">Pay</button>', '<script src="/app.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script>'), { 'content-security-policy': "default-src 'self'; script-src 'self'; frame-src 'self'" }),
        '/hosted': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Hosted</title></head><body><label for="n">Card number</label><input id="n" autocomplete="cc-number"></body></html>'),
        '/app.js': (_q, res) => { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end('1;'); },
      }, '/checkout')).result;
      r.has(hosted, 'payment/ok', 'pass', 'for hosted fields');
      r.lacks(hosted, 'payment/raw-card-input');
      const off = (await scanRoutes(raw, '/checkout', { framework: ['gdpr'] })).result;
      r.check('--compliance gdpr alone skips the PCI module', !off.findings.some((x) => x.category === 'pci' || x.id.startsWith('payment/')), 'payment finding present', ['feature:compliance-flag']);
      const forced = (await scanRoutes(raw, '/checkout', { framework: ['pci'] })).result;
      r.has(forced, 'payment/raw-card-input', 'critical', 'when --compliance pci');
    },
  },
  {
    name: 'hipaa-phi',
    describe: 'a patient portal: PHI in the URL and console is critical and masked everywhere; responses are cacheable',
    async run(r) {
      const logs: string[] = [];
      const page = `<!doctype html><html lang="en"><head><title>Portal</title></head><body><main><h1>Patient portal</h1><script>console.log('SSN=123-45-6789'); fetch('/api/visit?mrn=987654').catch(() => {});</script></main></body></html>`;
      const { result } = await scanRoutes({
        '/patient/portal': (_q, res) => html(res, page),
        '/api/visit': (_q, res) => json(res, { ok: true }),
      }, '/patient/portal?ref=123-45-6789&mrn=987654', { framework: ['hipaa', 'wcag'], log: (m) => logs.push(m) });
      const phi = r.has(result, 'hipaa/phi-in-url-or-console', 'critical');
      r.has(result, 'hipaa/cacheable-portal-page', 'warning');
      r.match('the SSN is masked', phi?.detail ?? '', /ssn=\[REDACTED-PHI\]/i);
      r.match('the MRN is masked', phi?.detail ?? '', /mrn=\[REDACTED-PHI\]/);
      const out = everything(result) + logs.join('\n');
      for (const raw of ['123-45-6789', '987654']) r.excludes(`"${raw}" never reaches a finding, report, certificate, webhook or log`, out, raw, ['feature:phi-masking']);
      r.match('the scan log shows the masked target', logs.join('\n'), /REDACTED-PHI/);
    },
  },
  {
    name: 'api-qa',
    describe: 'an OpenAPI document drives read-only API QA: unauthenticated 200s, field leaks, GraphQL introspection, spec mismatch',
    async run(r) {
      const calls: { method: string; url: string }[] = [];
      const fx = await serve((req, res) => {
        calls.push({ method: req.method ?? '', url: req.url ?? '' });
        const url = (req.url ?? '').split('?')[0];
        const safe = { 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' };
        const authed = req.headers.authorization === 'Bearer verify-token-123';
        if (url === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return void res.end('<!doctype html><html lang="en"><head><title>t</title></head><body><main>ok</main></body></html>'); }
        if (url === '/api/open') return json(res, [{ id: 1, email: FAKE_EMAIL }]);
        if (url === '/api/guarded') return authed ? json(res, { user: { passwordHash: '$2b$10$verifyfakehashvalue' } }, 200, safe) : json(res, { error: 'no' }, 401, safe);
        if (url === '/api/public') return json(res, { plans: ['free'] }, 200, safe);
        if (url === '/graphql' && req.method === 'POST') return json(res, { data: { __schema: { queryType: { name: 'Query' } } } });
        json(res, {}, 404);
      });
      const dir = tempDir('api');
      try {
        const spec = path.join(dir, 'openapi.json');
        fs.writeFileSync(spec, JSON.stringify({ openapi: '3.0.0', security: bearer, paths: {
          '/api/open': { get: {}, post: {}, delete: {} }, '/api/guarded': { get: {} }, '/api/public': { get: { security: [] } }, '/graphql': { post: {} },
          '/api/item/{id}': { get: {} },
        } }));
        const result = await scan(`${fx.origin}/`, { extraHeaders: { Authorization: 'Bearer verify-token-123' }, openapi: spec });
        const unauth = r.has(result, 'api/unauth-endpoint', 'critical');
        r.equal('only /api/open is unauthenticated', unauth?.location, `${fx.origin}/api/open`);
        r.has(result, 'api/sensitive-field-leak', 'critical');
        r.has(result, 'api/graphql-introspection', 'warning');
        r.has(result, 'api/cache-or-nosniff', 'warning');
        r.has(result, 'api/not-tested', 'info', '(a path parameter without an example)');
        r.check('only reads were sent (plus the one GraphQL introspection POST)', calls.every((c) => c.method === 'GET' || (c.method === 'POST' && c.url === '/graphql')), JSON.stringify(calls.filter((c) => c.method !== 'GET')), ['feature:read-only']);
        r.excludes('field values are never reported', everything(result), 'verifyfakehashvalue', ['feature:redaction']);
        r.excludes('the bearer token is never reported', everything(result), 'verify-token-123');
        r.match('the API category appears in the Markdown report', renderMarkdown(result, 'critical'), /Security · API QA/);

        const mismatch = path.join(dir, 'ghost.json');
        fs.writeFileSync(mismatch, JSON.stringify({ openapi: '3.0.0', security: bearer, paths: { '/api/ghost': { get: {} } } }));
        r.has(await scan(`${fx.origin}/`, { openapi: mismatch }), 'api/spec-mismatch', 'warning', '(no endpoint in the document answers)');

        const all401 = path.join(dir, 'ok.json');
        fs.writeFileSync(all401, JSON.stringify({ openapi: '3.0.0', security: bearer, paths: { '/api/guarded': { get: {} } } }));
        r.has(await scan(`${fx.origin}/`, { openapi: all401 }), 'api/ok', 'pass', '(every endpoint answers 401)');
      } finally { fs.rmSync(dir, { recursive: true, force: true }); await fx.close(); }
    },
  },
  {
    name: 'auth',
    describe: 'form login and storageState scans reach pages behind a login, and the password and session never leave',
    async run(r) {
      const PASSWORD = 'Verify-Fake-Pw-77!'; const SESSION = 'sess_verify_9f8e7d6c5b4a';
      const page = (res: ServerResponse, body: string) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(`<!doctype html><html lang="en"><head><title>t</title></head><body>${body}</body></html>`); };
      const fx = await serve((req, res, body) => {
        if (req.url === '/login' && req.method === 'POST') {
          const form = new URLSearchParams(body);
          const ok = form.get('email') === 'qa@example.invalid' && form.get('password') === PASSWORD;
          res.writeHead(302, ok ? { location: '/dashboard', 'set-cookie': `session=${SESSION}; Path=/` } : { location: '/login' });
          return void res.end();
        }
        if (req.url === '/login') return page(res, '<main><form method="post" action="/login"><input name="email" type="email" aria-label="Email"><input name="password" type="password" aria-label="Password"><button>Sign in</button></form></main>');
        if (!req.headers.cookie?.includes(`session=${SESSION}`)) { res.writeHead(302, { location: '/login' }); return void res.end(); }
        if (req.url === '/dashboard') return page(res, `<main><h1>Dashboard</h1><a href="/settings">Settings</a></main><script>console.log("password: ${PASSWORD}", document.cookie)</script>`);
        if (req.url === '/settings') return page(res, `<main><h1>Settings</h1></main><script>console.error("sync failed for ${SESSION}")</script>`);
        res.writeHead(404); res.end();
      });
      const dir = tempDir('auth');
      try {
        const signedIn = await scan(`${fx.origin}/dashboard`, { auth: { login: { url: `${fx.origin}/login`, username: 'qa@example.invalid', password: PASSWORD } }, maxPages: 2 });
        r.has(signedIn, 'secrets/console-leak', 'critical', '(behind the login)');
        r.check('the page behind the login was scanned', signedIn.pages.some((p) => /dashboard/.test(p)), signedIn.pages.join(), ['feature:auth-login']);
        r.excludes('the password is never reported', everything(signedIn) + JSON.stringify(signedIn.pages), PASSWORD, ['feature:redaction']);
        r.excludes('the session value is never reported', everything(signedIn), SESSION);
        r.has(signedIn, 'gdpr/ok', 'pass', '(named, so it runs on signed-in scans too)');

        const bad = await scan(`${fx.origin}/dashboard`, { auth: { login: { url: `${fx.origin}/login`, username: 'qa@example.invalid', password: 'wrong-password-xyz' } } }).then(() => 'scanned', (e: Error) => e.message);
        r.check('a wrong password fails the scan without quoting it', bad !== 'scanned' && !String(bad).includes('wrong-password-xyz'), String(bad), ['feature:auth-login-error']);

        const state = path.join(dir, 'state.json');
        fs.writeFileSync(state, JSON.stringify({ cookies: [{ name: 'session', value: SESSION, domain: '127.0.0.1', path: '/', expires: -1, httpOnly: false, secure: false, sameSite: 'Lax' }], origins: [] }));
        const viaState = await scan(`${fx.origin}/dashboard`, { auth: { storageStatePath: state } });
        r.has(viaState, 'secrets/console-leak', 'critical', '(via --auth-state)');
        r.check('--auth-state reaches the protected page', viaState.pages.some((p) => /dashboard/.test(p)), viaState.pages.join(), ['feature:auth-state']);
      } finally { fs.rmSync(dir, { recursive: true, force: true }); await fx.close(); }
    },
  },
  {
    name: 'two-accounts',
    describe: 'a second signed-in user is handed the first one\'s records, or is refused them',
    async run(r) {
      const dir = tempDir('access');
      const started = async (fixed: boolean) => {
        const server = twoUsersServer({ fixed });
        const methods: string[] = [];
        server.on('request', (req) => methods.push(req.method ?? ''));
        await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
        const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const save = (who: 'alice' | 'bob') => { const file = path.join(dir, `${who}.json`); fs.writeFileSync(file, JSON.stringify(session(who, origin))); return file; };
        return { server, methods, origin, alice: save('alice'), bob: save('bob') };
      };
      try {
        const leaky = await started(false);
        try {
          const found = await scan(leaky.origin, { auth: { storageStatePath: leaky.alice }, secondAuth: { storageStatePath: leaky.bob }, maxPages: 3 });
          r.has(found, 'access/other-user-data', 'warning', '(three leaking addresses)');
          const places = found.findings.find((f) => f.id === 'access/other-user-data')?.detail ?? '';
          r.check('the unchecked order, note and profile are each listed', ['/api/orders/{id}', '/api/notes/{id}', '/profile/{id}'].every((p) => places.includes(p)), places, ['feature:two-accounts']);
          r.check('the checked invoice and the shared product are not', !/invoices|products|articles|shops/.test(places), places, ['feature:two-accounts']);
          r.check('neither account’s email is reported', !/(alice|bob)@example/.test(everything(found)), 'an email is in the output', ['feature:redaction']);
          r.check('only GET requests reached the app', leaky.methods.every((m) => m === 'GET'), leaky.methods.join(), ['feature:read-only']);

          const cli = await runCli([`${leaky.origin}/`, '--framework', 'web', '--auth-state', leaky.alice, '--second-auth-state', leaky.bob, '--fail-on', 'warning']);
          r.check('--second-auth-state runs the check from the command line', cli.code === 1 && /access\/other-user-data/.test(cli.stdout), cli.stdout.slice(0, 200) + cli.stderr.slice(0, 200), ['feature:two-accounts']);
          const alone = await runCli([`${leaky.origin}/`, '--framework', 'web', '--second-auth-state', leaky.bob]);
          r.check('a second session without a first is an error', alone.code === 2 && /second user needs a first/i.test(alone.stderr), alone.stderr.slice(0, 160), ['feature:two-accounts']);

          const twice = await scan(leaky.origin, { auth: { storageStatePath: leaky.alice }, secondAuth: { storageStatePath: leaky.alice } });
          r.has(twice, 'access/not-tested', 'info', '(the same user twice)');
        } finally { leaky.server.close(); }
        const safe = await started(true);
        try {
          const passed = await scan(safe.origin, { auth: { storageStatePath: safe.alice }, secondAuth: { storageStatePath: safe.bob }, maxPages: 3 });
          r.has(passed, 'access/ok', 'pass', '(every record checks its owner)');
          r.check('and nothing is reported as handed over', !passed.findings.some((f) => f.id === 'access/other-user-data'), 'a leak was reported');
        } finally { safe.server.close(); }
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    },
  },
  {
    name: 'resilience',
    slow: true,
    describe: 'a stalled image, a never-ending POST, a never-ending document and an unreachable host never hang or crash the scan',
    async run(r) {
      const t0 = Date.now();
      const stalled = (await scanRoutes({
        '/': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Slow</title></head><body><main><h1>Slow page</h1><img src="/never.gif" alt=""></main><script>fetch("/beacon", { method: "POST", body: "x", headers: { "x-fixture-page": "1" } });</script></body></html>'),
        '/never.gif': (_q, res) => { res.writeHead(200, { 'content-type': 'image/gif', 'content-length': '1000' }); res.write('GIF89a'); },
        '/beacon': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{'); },
      }, '/')).result;
      r.check(`a page with a stalled image and a never-ending POST finished (${((Date.now() - t0) / 1000).toFixed(0)}s)`, Date.now() - t0 < 140_000, 'too slow', ['feature:stalled-request-guard']);
      r.check('and still produced findings, with no crashed check', stalled.findings.length > 0 && !stalled.findings.some((f) => /check-error/.test(f.id)), 'no findings or a crashed check');

      const hang = await serve((_q, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.write('<html><body>'); });
      const t1 = Date.now();
      const failure = await runScan({ targetUrl: `${hang.origin}/`, extraHeaders: {}, config }).then(() => 'scanned', (e: Error) => e.message);
      await hang.close();
      r.check(`a document that never finishes is reported as an error, not a hang (${((Date.now() - t1) / 1000).toFixed(0)}s)`, failure !== 'scanned' && Date.now() - t1 < 120_000, String(failure), ['feature:stalled-request-guard']);

      const closed = await serve(() => undefined); const origin = closed.origin; await closed.close();
      const down = await runScan({ targetUrl: `${origin}/`, extraHeaders: {}, config }).then(() => 'scanned', (e: Error) => e.message);
      r.check('an unreachable host is an error with a readable message', down !== 'scanned' && /\S/.test(String(down)), String(down), ['scan/failed']);

      const crawl = (await scanRoutes({
        '/': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Home</title></head><body><main><h1>Home</h1><a href="/reset">Broken</a></main></body></html>'),
        '/reset': (q) => { q.socket.destroy(); },
      }, '/', { maxPages: 3 })).result;
      r.has(crawl, 'layout/page-unreachable', 'warning', '(a linked page whose connection is reset)');
    },
  },
  {
    name: 'session-state',
    describe: 'a slow or failing session-state read at the very end does not discard a finished scan',
    async run(r) {
      const slow = { storageState: () => new Promise<never>(() => undefined) };
      const broken = { storageState: () => Promise.reject(new Error('context closed')) };
      const good = { storageState: async () => ({ cookies: [{ name: 'sid', value: 'a-long-session-value', domain: 'a.test', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const }], origins: [] }) };
      const t0 = Date.now();
      const secrets = await refreshedSessionSecrets([slow, broken, good], 50).then((v) => v, (e: Error) => e);
      r.check('a stalled read and a failing read are skipped, not thrown', Array.isArray(secrets), String(secrets), ['feature:session-state-timeout']);
      r.check('the readable session still contributes its secrets for scrubbing', Array.isArray(secrets) && secrets.includes('a-long-session-value'), String(secrets), ['feature:session-state-timeout']);
      r.check('it gives up on the stalled read within the limit', Date.now() - t0 < 2_000, `${Date.now() - t0}ms`, ['feature:session-state-timeout']);
    },
  },
  {
    name: 'main-status',
    describe: 'an entry page that returns 500 is a critical finding, not a pass',
    async run(r) {
      const { result } = await scanRoutes({ '/': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Err</title></head><body><main>boom</main></body></html>', {}, 500) }, '/');
      r.has(result, 'layout/main-status', 'critical');
    },
  },
  {
    name: 'signed-in-refusal',
    describe: 'signed in, a 403 is a warning that says access was refused; a 401 still fails, as does a 403 when signed out',
    async run(r) {
      const at = (status: number, authenticated: boolean) => {
        const ctx = fakeContext('https://app.example/admin', { consoleErrors: [], pageErrors: [] }, { evaluate: () => ({ overflow: { scrollWidth: 0, clientWidth: 0, offenders: [] }, obscured: [], brokenImages: [] }) });
        ctx.authenticated = authenticated;
        for (const v of ctx.visits) { v.mainStatus = status; v.isEntry = true; }
        return checkLayout(ctx);
      };
      r.has(await at(403, true), 'layout/access-refused', 'warning');
      r.has(await at(401, true), 'layout/main-status', 'critical');
      r.has(await at(403, false), 'layout/main-status', 'critical');
    },
  },
  {
    name: 'baseline',
    describe: 'an old problem survives a rebuild on a new host and passes; a new or swapped one fails; a bad file gates normally',
    async run(r) {
      const key = PLANTED['secrets/stripe-secret-key'];
      const other = PLANTED['secrets/github-token'];
      /** One preview deployment: its own port, and file and class names that carry the build's hash. */
      const build = (hash: string, script: string, extra = '') => serveRoutes({
        '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Shop</title></head><body><main><h1>Shop</h1><img class="css-${hash.toLowerCase().slice(0, 6)}" src="/logo-${hash}.png"><a href="/about">About</a>${extra}</main><script src="/assets/index-${hash}.js"></script></body></html>`),
        '/about': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>About</title></head><body><main><h1>About</h1></main></body></html>'),
        [`/assets/index-${hash}.js`]: (_q, res) => { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end(script); },
      });
      const dir = tempDir('baseline');
      const file = path.join(dir, 'bydor-baseline.json');
      const first = await build('DiwrgTda', `window.k="${key}";`);
      try {
        const saved = await runCli([`${first.origin}/`, '--framework', 'web,wcag', '--max-pages', '2', '--save-baseline', file]);
        const text = fs.readFileSync(file, 'utf8');
        r.check('saving a baseline does not fail the run, though the site has a critical problem', saved.code === 0 && /secrets\/stripe-secret-key/.test(text), `exit ${saved.code}: ${saved.stderr.slice(-200)}`, ['feature:baseline']);
        r.check('the file holds no secret, host or file name', !text.includes(key.slice(12, 34)) && !text.includes('127.0.0.1') && !text.includes('index-'), text.slice(0, 200), ['feature:redaction']);
      } finally { await first.close(); }
      const args = (origin: string) => [`${origin}/`, '--framework', 'web,wcag', '--max-pages', '2', '--fail-on', 'warning', '--baseline', file];

      const rebuilt = await build('Qm3xYz9a', `window.k="${key}";`);
      try {
        const json = path.join(dir, 'report.json');
        const same = await runCli([...args(rebuilt.origin), '--report-json', json]);
        const report = JSON.parse(fs.readFileSync(json, 'utf8'));
        const fresh = report.findings.filter((f: { baseline?: string }) => f.baseline === 'new').map((f: { id: string; newPlaces?: string[] }) => `${f.id}: ${f.newPlaces}`);
        r.check('the same site rebuilt on another host has nothing new, even at fail-on warning', same.code === 0 && fresh.length === 0, `exit ${same.code}; new: ${fresh.join(' | ')}`, ['feature:baseline']);
        r.check('and the known problems are still listed, with the site judged on its own', report.verdict === 'fail' && report.baseline.known > 1, `${report.verdict} ${JSON.stringify(report.baseline)}`);
      } finally { await rebuilt.close(); }

      const added = await build('Zx81PoLq', `window.k="${key}";window.g="${other}";`);
      try {
        const run = await runCli(args(added.origin));
        r.check('a second secret fails the run', run.code === 1 && /1 new problem/.test(run.stderr), `exit ${run.code}: ${run.stderr.slice(-300)}`, ['feature:baseline']);
      } finally { await added.close(); }

      const covered = await build('Ht5RwqNm', `window.k="${key}";`, '<div style="position:fixed;inset:0;background:#fff">Overlay</div>');
      try {
        const run = await runCli(args(covered.origin));
        r.check('a newly covered link fails at fail-on warning', run.code === 1, `exit ${run.code}: ${run.stderr.slice(-300)}`);
        fs.writeFileSync(file, '{ broken');
        const bad = await runCli([...args(covered.origin), '--fail-on', 'critical']);
        r.check('a damaged baseline is refused and every finding counts', bad.code === 1 && /was not used/.test(bad.stderr), `exit ${bad.code}: ${bad.stderr.slice(-300)}`, ['feature:baseline']);
      } finally { await covered.close(); fs.rmSync(dir, { recursive: true, force: true }); }
    },
  },
  {
    name: 'folded-content',
    describe: 'links inside a closed section are not reported as covered; a link that really is covered still is',
    async run(r) {
      const doc = (body: string) => ({ '/': ((_q, res) => html(res, `<!doctype html><html lang="en"><head><title>x</title></head><body><main><h1>x</h1>${body}</main></body></html>`)) as Handler });
      const folded = (await scanRoutes(doc('<details><summary>More</summary><ul><li><a href="/a">First item</a></li><li><a href="/b">Second item</a></li></ul></details><section style="height:600px;background:#eee"><h2>Questions</h2><p style="font-size:40px">Text below the closed section</p></section>'), '/')).result;
      r.lacks(folded, 'layout/obscured-desktop', 'for links nobody can see');
      const covered = (await scanRoutes(doc('<a href="/a">Buy now</a><div style="position:fixed;inset:0;background:#fff">Overlay</div>'), '/')).result;
      r.has(covered, 'layout/obscured-desktop', 'warning');
      const popup = (await scanRoutes(doc('<a href="/a">Buy now</a><div style="position:fixed;inset:0;background:#0008"><div role="dialog" aria-modal="true" style="position:absolute;inset:20px;background:#fff"><button>Close</button></div></div>'), '/')).result;
      r.lacks(popup, 'layout/obscured-desktop', 'for the page behind an open pop-up window');
      const skip = (await scanRoutes(doc('<a href="#c" style="position:absolute;top:0;left:0;clip:rect(1px,1px,1px,1px)">Skip to Main</a><div style="position:absolute;top:0;left:0;width:300px;height:100px;background:#eee">Banner</div>'), '/')).result;
      r.lacks(skip, 'layout/obscured-desktop', 'for a link hidden until it gets the keyboard');
    },
  },
  {
    name: 'performance',
    describe: 'named alone, performance runs no other check and reports each planted delivery fault; with web, both run',
    async run(r) {
      // A stored (uncompressed) 600x400 PNG, shown at 60x40.
      const png = () => {
        const chunk = (type: string, data: Buffer) => { const out = Buffer.alloc(data.length + 12); out.writeUInt32BE(data.length, 0); out.write(type, 4); data.copy(out, 8); out.writeUInt32BE(zlib.crc32(out.subarray(4, data.length + 8)), data.length + 8); return out; };
        const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(600, 0); ihdr.writeUInt32BE(400, 4); ihdr[8] = 8; ihdr[9] = 2;
        return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.alloc((600 * 3 + 1) * 400), { level: 0 })), chunk('IEND', Buffer.alloc(0))]);
      };
      const send = (type: string, body: string | Buffer, headers: Record<string, string> = {}): Handler => (_q, res) => { res.writeHead(200, { 'content-type': type, ...headers }); res.end(body); };
      const routes = {
        '/': send('text/html', '<!doctype html><html lang="en"><head><title>p</title></head><body><main><img src="/hero.png" width="60" height="40" alt="h"></main><script src="/assets/index-C3z3r5X9.js"></script><script>for (let i = 0; i < 3; i++) fetch("/api/me")</script></body></html>'),
        '/assets/index-C3z3r5X9.js': send('application/javascript', '// filler line\n'.repeat(45_000)),
        '/hero.png': send('image/png', png()),
        '/api/me': send('application/json', '{}', { 'cache-control': 'no-store' }),
      };
      const alone = (await scanRoutes(routes, '/', { framework: ['performance'] })).result;
      for (const id of ['perf/compression', 'perf/caching', 'perf/images', 'perf/scripts', 'perf/repeated-calls']) r.has(alone, id, 'info');
      r.lacks(alone, 'perf/dev-build', 'on your own computer');
      r.has(alone, 'scan/performance-only', 'info');
      r.check('nothing but performance ran', alone.findings.every((f) => f.category === 'performance') && alone.performanceOnly === true, alone.findings.map((f) => f.id).join(), ['feature:performance-only']);
      for (const [name, text] of [['HTML', generateHtmlReport(alone, alone.targetUrl, 'critical')], ['certificate', generateCertificateHtml(alone, 'critical', {})], ['Markdown', renderMarkdown(alone, 'critical')]]) r.match(`the ${name} report says what was checked`, text, /Performance checks run: compression/);
      const sheet = generateCertificateHtml(alone, 'critical', {});
      r.check('its certificate is titled Performance Check and says security was not checked', /<h1>Performance Check<\/h1>/.test(sheet) && /Security not checked/.test(sheet) && !/Sign-Off Certificate/.test(sheet), 'wrong heading', ['feature:performance-only']);
      r.check('a full scan keeps the sign-off certificate', /Sign-Off Certificate/.test(generateCertificateHtml({ ...alone, performanceOnly: false }, 'critical', {})), 'heading changed', ['feature:performance-only']);
      r.match('the report does not call it ready to release', generateHtmlReport(alone, alone.targetUrl, 'critical'), /Only performance was checked/);
      const both = (await scanRoutes(routes, '/', { framework: ['web', 'perf-compression'] })).result;
      r.has(both, 'perf/compression', 'info'); r.has(both, 'headers/csp-missing', 'warning'); r.lacks(both, 'perf/images', 'when it was not named');
      const ctx = fakeContext('https://app.example/', { requests: [{ url: 'https://app.example/@vite/client' }] as never }, { framework: 'perf-dev-build' });
      r.has(await checkPerformance(ctx), 'perf/dev-build', 'info');
      r.has(await checkPerformance(fakeContext('https://app.example/', {}, { framework: 'perf-dev-build' })), 'perf/ok', 'pass');
      const fx = await serveRoutes(routes);
      try {
        const cli = await runCli(['perf', 'compression', `${fx.origin}/`, '--fast']);
        r.check('the CLI shortcut runs the one check', cli.code === 0 && /perf\/compression/.test(cli.stdout) && !/headers\//.test(cli.stdout), `exit ${cli.code}: ${cli.stderr.slice(0, 200)}`, ['feature:performance-only']);
      } finally { await fx.close(); }
    },
  },
  {
    name: 'failure-modes',
    describe: 'a page that cannot be read says so (info or warning) instead of passing, and a clean patient portal passes',
    async run(r) {
      const broken = (evaluate: () => never) => fakeContext('https://app.example/', { consoleErrors: [], pageErrors: [] }, { evaluate });
      const boom = () => { throw new Error('page frozen'); };
      r.has(await checkDomSecurity(broken(boom)), 'dom/not-analyzed', 'info', '(inline scripts could not be read)');
      r.has(await checkWcag(broken(boom)), 'a11y/not-analyzed', 'info', '(axe could not run)');
      const layout = await checkLayout(broken(boom));
      r.has(layout, 'layout/unmeasured-desktop', 'warning', '(a frozen page)');
      r.has(await checkLayout(fakeContext('https://app.example/', { name: 'mobile', consoleErrors: [], pageErrors: [] }, { evaluate: boom as never })), 'layout/unmeasured-mobile', 'warning', '(a frozen mobile page)');
      // A problem only the small screen has keeps its own mobile finding.
      const small = await checkLayout(fakeContext('https://app.example/', {
        name: 'mobile', consoleErrors: ['boom'], pageErrors: [], resources: [{ url: 'https://app.example/api', method: 'GET', status: 500, resourceType: 'fetch' }] as never,
        page: { waitForLoadState: async () => {}, evaluate: async () => ({ overflow: { scrollWidth: 0, clientWidth: 0, offenders: [] }, obscured: ['button covered by div'], brokenImages: ['https://app.example/x.png'] }) } as never,
      }));
      for (const [name, severity] of [['obscured', 'warning'], ['broken-images', 'warning'], ['http-5xx', 'critical'], ['console-errors', 'warning']] as const) r.has(small, `layout/${name}-mobile`, severity, '(on mobile only)');
      const quiet = await checkHipaaHygiene(fakeContext('https://clinic.example/patient/portal', { mainHeaders: { 'cache-control': 'no-store' }, resources: [] }, { authenticated: true }));
      r.has(quiet, 'hipaa/ok', 'pass', '(a patient route with nothing wrong)');
    },
  },
  {
    name: 'web-ui-contract',
    describe: 'runScan(config) returns a ScanReport with plain-language guidance on every finding; fast mode scans desktop only; the SSRF guard refuses private networks',
    async run(r) {
      const fx = await serveRoutes(badSite());
      try {
        const report = await runScanApi({ framework: 'web', targetUrl: `${fx.origin}/`, maxPages: 2, fast: true });
        r.equal('schema version', report.schemaVersion, 1, ['feature:scan-report']);
        r.equal('a site with critical findings has the verdict "fail"', report.verdict, 'fail');
        r.check('counts add up to the findings', Object.values(report.counts).reduce((a, b) => a + b, 0) === report.findings.length, JSON.stringify(report.counts));
        r.match('the plain summary is a sentence a non-engineer can read', report.plainSummary, /^Bydor scanned 2 pages of http:\/\/127\.0\.0\.1:\d+\/ in \d+ seconds without changing anything\. It found \d+ serious problems? and \d+ items? worth fixing\. Start with: /);
        const bare = report.findings.filter((f) => !f.plainSummary || !f.howToFix.length || !f.fixSnippet?.code || !f.area);
        r.check('every finding has a plain summary, ordered steps, a snippet and an area', bare.length === 0, bare.map((f) => f.id).join(', '), ['feature:scan-report']);
        r.check('and none of them fell through to the generic fallback', report.findings.every((f) => hasSpecificGuidance(f.id)), report.findings.filter((f) => !hasSpecificGuidance(f.id)).map((f) => f.id).join(', '));
        r.check('findings are sorted most serious first', report.findings.every((f, i) => i === 0 || ['critical', 'warning', 'info', 'pass'].indexOf(report.findings[i - 1].severity) <= ['critical', 'warning', 'info', 'pass'].indexOf(f.severity)), 'unsorted');
        r.excludes('no planted secret is in the report', JSON.stringify(report), PLANTED['secrets/stripe-secret-key']);
        r.check('fast mode scanned the desktop viewport only: no mobile findings', !report.findings.some((f) => /-mobile$/.test(f.id)) && report.findings.some((f) => /-desktop$/.test(f.id)), report.findings.map((f) => f.id).filter((id) => /layout/.test(id)).join(','), ['feature:fast-mode']);
      } finally { await fx.close(); }

      const ok = await serveRoutes(cleanSite());
      try {
        const clean = await runScanApi({ framework: 'web', targetUrl: `${ok.origin}/`, fast: true });
        r.check('a clean site is "pass" or "attention", never "fail"', clean.verdict !== 'fail', `${clean.verdict}: ${clean.findings.filter((f) => f.severity === 'critical').map((f) => f.id)}`);
        const dir = tempDir('report-json');
        try {
          const file = path.join(dir, 'report.json');
          const cli = await runCli([`${ok.origin}/`, '--fail-on', 'none', '--fast', '--framework', 'web', '--report-json', file]);
          const fromCli = JSON.parse(fs.readFileSync(file, 'utf8'));
          r.check('the CLI writes the same report with --report-json (and accepts --fast)', cli.code === 0 && fromCli.schemaVersion === 1 && fromCli.findings.every((f: { howToFix: string[] }) => f.howToFix.length), `exit ${cli.code}: ${cli.stderr.slice(0, 200)}`, ['feature:cli-report-json']);
        } finally { fs.rmSync(dir, { recursive: true, force: true }); }
        r.check('and still has guidance on its passing findings', clean.findings.every((f) => f.howToFix.length && f.fixSnippet.code), 'a passing finding had no guidance');
      } finally { await ok.close(); }

      await runScanApi({ framework: 'web', targetUrl: 'http://127.0.0.1:9/', blockPrivateNetworks: true }).then(
        () => r.check('blockPrivateNetworks refuses a loopback target', false, 'the scan ran'),
        (e) => r.match('blockPrivateNetworks refuses a loopback target', String((e as Error).message), /Refusing to scan 127\.0\.0\.1: it resolves to a private/, ['feature:ssrf-guard']),
      );
      await runScanApi({ framework: 'web', targetUrl: 'http://169.254.169.254/latest/meta-data/', blockPrivateNetworks: true }).then(
        () => r.check('and the cloud metadata address', false, 'the scan ran'),
        (e) => r.match('and the cloud metadata address', String((e as Error).message), /Refusing to scan 169\.254\.169\.254/),
      );
      r.match('a failed scan can still be shown as a report', scanFailureReport('https://x.example/', 'timed out').plainSummary, /serious problem/);

      // Nothing the page does (redirect, sub-request, WebSocket) may reach a private address.
      // "public.test" passes the check as a public address and is then dialled on loopback, where the fixtures listen.
      const inside: string[] = [];
      const target = http.createServer((req, res) => { inside.push(req.url ?? ''); res.writeHead(200, { 'access-control-allow-origin': '*' }); res.end('internal'); });
      target.on('upgrade', (req, socket) => { inside.push(`websocket ${req.url}`); socket.destroy(); });
      await new Promise<void>((done) => target.listen(0, '127.0.0.1', done));
      const port = (target.address() as AddressInfo).port;
      const site = await serve((req, res) => {
        const path = req.url ?? '/';
        if (path.startsWith('/r/')) { res.writeHead(302, { location: `http://127.0.0.1:${port}/${path.slice(3)}` }); return void res.end(); }
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<!doctype html><title>t</title><h1>hi</h1><script>
          fetch('http://127.0.0.1:${port}/direct').catch(() => {}); fetch('/r/sub-fetch').catch(() => {}); new Image().src = '/r/sub-image';
          fetch('http://internal.test:${port}/named').catch(() => {}); new WebSocket('ws://127.0.0.1:${port}/socket');
        </script>`);
      });
      const base = `http://public.test:${new URL(site.origin).port}`;
      const fake: GuardOptions = {
        resolve: async (host) => (host === 'internal.test' ? ['10.0.0.8'] : ['93.184.216.34']),
        dial: (address) => (address === '93.184.216.34' ? '127.0.0.1' : address),
      };
      const guard = await startNetworkGuard(fake);
      const browser = await chromium.launch({ headless: true });
      try {
        const context = await browser.newContext({ proxy: { server: guard.server } });
        const p = await context.newPage();
        const opened = await p.goto(`${base}/`, { timeout: 8_000 }).then((res) => res?.status(), (e) => String(e.message));
        r.equal('a public page still loads through the guard', opened, 200, ['feature:ssrf-guard']);
        await p.waitForTimeout(1_500);
        const redirected = await p.goto(`${base}/r/navigation`, { timeout: 8_000 }).then(() => 'loaded', () => 'refused');
        r.equal('a redirect to a private address is refused', redirected, 'refused', ['feature:ssrf-guard']);
        r.check('the private server received nothing: no direct, redirected or WebSocket request', inside.length === 0, inside.join(', '), ['feature:ssrf-guard']);
        r.check('the blocked hosts are recorded', guard.blocked.includes('127.0.0.1') && guard.blocked.includes('internal.test'), guard.blocked.join(','));
      } finally { await browser.close(); await guard.close(); }

      try {
        const scanned = await runScan({ targetUrl: `${base}/`, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, fast: true, blockPrivateNetworks: true, networkGuard: fake, frameworks: ['gdpr'] });
        r.check('a whole guarded scan of a public site completes', scanned.pages.length === 1 && scanned.findings.some((f) => f.id === 'headers/csp-missing'), scanned.findings.map((f) => f.id).join(','), ['feature:ssrf-guard']);
        r.check('and still reaches nothing private', inside.length === 0, inside.join(', '), ['feature:ssrf-guard']);
      } finally { await site.close(); target.closeAllConnections(); target.close(); }
    },
  },
  {
    name: 'reports',
    describe: 'Markdown, HTML, certificate, JSON, Slack and Teams outputs carry the findings and mask PAN, SSN, DOB and MRN',
    async run(r) {
      const { result } = await scanRoutes(badSite(), '/');
      const md = renderMarkdown(result, 'critical');
      r.check('Markdown starts with the PR-comment marker and a verdict', md.startsWith(MARKER) && /FAIL|PASS/.test(md), md.slice(0, 120), ['feature:report-markdown']);
      r.match('Markdown groups findings by area', md, /Security · Secrets/);
      const page = generateHtmlReport(result, result.targetUrl, 'critical');
      r.check('the HTML report is self-contained and lists findings', /<html/i.test(page) && /secrets\/stripe-secret-key/.test(page) && !/<script[^>]+src=/i.test(page), 'html report incomplete', ['feature:report-html']);
      const cert = generateCertificateHtml(result, 'critical', { sha: 'abc1234', branch: 'main' });
      r.check('the certificate shows the commit and the verdict', /abc1234/.test(cert) && /main/.test(cert), 'certificate incomplete', ['feature:report-pdf']);
      const payload = buildJsonPayload(result, 'critical');
      r.check('the JSON payload has verdict, counts and findings', payload.verdict === 'fail' && payload.counts.critical > 0 && payload.findings.length > 10, JSON.stringify(payload.counts), ['feature:report-json']);
      r.check('Slack and Teams payloads are built', JSON.stringify(buildSlackPayload(result, 'critical')).length > 50 && JSON.stringify(buildTeamsPayload(result, 'critical')).length > 50, 'empty payload', ['feature:webhooks']);
      const lax = buildJsonPayload(result, 'none');
      r.equal('--fail-on none never fails the verdict', lax.verdict, 'pass');
      // The global sanitiser is the safety net for a finding that forgot to mask.
      const dirty: ScanResult = { targetUrl: 'https://clinic.example/patient?mrn=987654', pages: ['https://clinic.example/patient?mrn=987654'], ignoredCount: 0, durationMs: 1, findings: [{
        id: 'secrets/console-leak', category: 'secrets', severity: 'critical', title: 'Logged ssn=123-45-6789',
        detail: 'patient 123-45-6789 card 4111111111111111 and 4111 1111 1111 1111, dob=1980-02-03, mrn=987654', remediation: 'Remove mrn=987654', location: 'https://clinic.example/p?mrn=987654',
      }] };
      const all = everything(dirty, false);
      for (const raw of ['123-45-6789', '4111111111111111', '4111 1111 1111 1111', '1980-02-03', '987654']) r.excludes(`"${raw}" is masked in every output`, all, raw, ['feature:pan-masking']);
    },
  },
  {
    name: 'cli',
    describe: 'the real CLI: outputs, exit codes, config, flags, webhooks, errors',
    async run(r) {
      const site = await serve((req, res, body) => { const h = badSite()[(req.url ?? '/').split('?')[0]]; if (h) h(req, res, body); else { res.writeHead(404); res.end(); } });
      const sink = await serve((_q, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); });
      const dir = tempDir('cli');
      try {
        const md = path.join(dir, 'report.md'); const htmlFile = path.join(dir, 'report.html'); const pdf = path.join(dir, 'cert.pdf');
        const full = await runCli([`${site.origin}/`, '--framework', 'pci,gdpr,wcag', '--fail-on', 'critical', '--output', md, '--html', htmlFile, '--pdf', pdf, '--slack-webhook', `${sink.origin}/slack`, '--teams-webhook', `${sink.origin}/teams`, '--webhook-url', `${sink.origin}/json`, '--notify-on', 'all', '--max-pages', '2']);
        r.equal('a site with critical findings exits 1', full.code, 1, ['feature:exit-code']);
        r.match('the Markdown report is printed', full.stdout, /Bydor Release Gate/, ['feature:cli']);
        r.check('--output wrote the Markdown file', fs.existsSync(md) && fs.readFileSync(md, 'utf8').startsWith(MARKER), 'missing', ['feature:cli-output']);
        r.check('--html wrote a self-contained HTML report', fs.existsSync(htmlFile) && /<html/i.test(fs.readFileSync(htmlFile, 'utf8')), 'missing', ['feature:cli-html']);
        r.check('--pdf wrote a real PDF certificate', fs.existsSync(pdf) && fs.readFileSync(pdf).subarray(0, 4).toString() === '%PDF', 'missing or not a PDF', ['feature:cli-pdf']);
        const sent = ['/slack', '/teams', '/json'].map((p) => sink.hits.find((h) => h.url === p));
        r.check('Slack, Teams and generic webhooks each received one JSON POST', sent.every((h) => h?.method === 'POST' && JSON.parse(h.body) !== null), JSON.stringify(sink.hits.map((h) => h.url)), ['feature:webhooks']);
        const generic = sent[2] ? JSON.parse(sent[2].body) : {};
        r.check('the generic payload says fail and lists findings', generic.verdict === 'fail' && Array.isArray(generic.findings) && generic.findings.length > 5, JSON.stringify(Object.keys(generic)));
        r.check('no webhook carried a planted secret', !sink.hits.some((h) => Object.values(SECRET_TAILS).some((v) => h.body.includes(v))), 'secret in webhook body', ['feature:redaction']);
        r.check('the CLI never sent a POST to the site', site.hits.every((h) => ['GET', 'HEAD', 'OPTIONS'].includes(h.method)), 'a write request reached the site', ['feature:read-only']);

        const ignoreFile = path.join(dir, 'ignore.json');
        fs.writeFileSync(ignoreFile, JSON.stringify({ ignoreRules: ['headers/csp-missing', 'headers/xfo-missing'], ignorePatterns: [] }));
        const lax = await runCli([`${site.origin}/`, '--fail-on', 'none', '--config', ignoreFile, '--framework', 'web', '--webhook-url', `${sink.origin}/lax`]);
        r.equal('--fail-on none exits 0 even with critical findings', lax.code, 0, ['feature:fail-on']);
        r.check('a passing run sends no webhook unless --notify-on all', !sink.hits.some((h) => h.url === '/lax'), 'a webhook was sent for a passing run');
        r.excludes('--config ignoreRules removes the finding', lax.stdout, /headers\/csp-missing/, ['feature:config-allowlist']);
        r.match('other findings remain', lax.stdout, /headers\/xcto-missing/);
        r.excludes('--compliance none skips WCAG', lax.stdout, /a11y\/wcag/, ['feature:compliance-flag']);

        const help = await runCli(['--help']);
        r.check('--help prints usage and exits 0', help.code === 0 && /Usage: bydor <url>/.test(help.stdout), help.stdout.slice(0, 80), ['feature:cli-help']);
        const noArgs = await runCli([]);
        r.equal('no URL exits 2', noArgs.code, 2);
        const badFlag = await runCli([`${site.origin}/`, '--framework', 'web', '--fail-on', 'nonsense']);
        r.check('an invalid --fail-on exits 2 with a message', badFlag.code === 2 && /fail-on|Invalid/i.test(badFlag.stderr), badFlag.stderr.slice(0, 120), ['feature:cli-validation']);
        const badFw = await runCli([`${site.origin}/`, '--framework', 'cobol']);
        r.equal('an invalid --framework exits 2', badFw.code, 2);
        const badComp = await runCli([`${site.origin}/`, '--framework', 'web', '--disable-checks', 'nope']);
        r.equal('an unknown --disable-checks name exits 2', badComp.code, 2);
        const down = await serve(() => undefined); const dead = down.origin; await down.close();
        sink.hits.length = 0;
        const unreachable = await runCli([`${dead}/`, '--framework', 'web', '--fail-on', 'none', '--webhook-url', `${sink.origin}/fail`, '--notify-on', 'all']);
        r.check('an unreachable target exits 2 with a clear error', unreachable.code === 2 && /\[bydor\] error/.test(unreachable.stderr), unreachable.stderr.slice(0, 160));
        const failure = sink.hits.find((h) => h.url === '/fail');
        r.check('the failure is sent to the webhook as scan/failed', !!failure && JSON.parse(failure.body).findings?.some((f: { id: string }) => f.id === 'scan/failed'), failure?.body.slice(0, 200) ?? 'no webhook call', ['scan/failed']);

        // --headers and --auth each get a scan through a site that demands them.
        const page = '<!doctype html><html lang="en"><head><title>In</title></head><body><main><h1>In</h1></main></body></html>';
        const needHeader = await serve((req, res) => { const ok = req.headers['x-verify'] === 'yes'; res.writeHead(ok ? 200 : 403, { 'content-type': 'text/html' }); res.end(ok ? page : 'no'); });
        const needBasic = await serve((req, res) => { const ok = req.headers.authorization === `Basic ${Buffer.from('qa:secret-pass').toString('base64')}`; res.writeHead(ok ? 200 : 401, { 'content-type': 'text/html', 'www-authenticate': 'Basic realm="v"' }); res.end(ok ? page : 'no'); });
        try {
          const blocked = await runCli([`${needHeader.origin}/`, '--fail-on', 'none', '--framework', 'web']);
          r.match('without --headers the guarded site is a main-status failure', blocked.stdout, /layout\/main-status/);
          const viaHeader = await runCli([`${needHeader.origin}/`, '--headers', '{"x-verify":"yes"}', '--fail-on', 'none', '--framework', 'web']);
          r.check('--headers lets the scan through', !/layout\/main-status/.test(viaHeader.stdout) && viaHeader.code === 0, viaHeader.stdout.slice(0, 200), ['feature:cli-headers']);
          const viaBasic = await runCli([`${needBasic.origin}/`, '--auth', 'qa:secret-pass', '--fail-on', 'none', '--framework', 'web']);
          r.check('--auth (HTTP Basic) lets the scan through', !/layout\/main-status/.test(viaBasic.stdout) && viaBasic.code === 0, viaBasic.stdout.slice(0, 200), ['feature:cli-basic-auth']);
          r.excludes('the basic-auth password is never printed', viaBasic.stdout + viaBasic.stderr, 'secret-pass');
        } finally { await needHeader.close(); await needBasic.close(); }
      } finally { fs.rmSync(dir, { recursive: true, force: true }); await site.close(); await sink.close(); }
    },
  },
];

main(() => runSuite('core', scenarios));
