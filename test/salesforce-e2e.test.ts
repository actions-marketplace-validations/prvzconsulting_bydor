/**
 * Salesforce Experience Cloud / LWC checks against SYNTHETIC fixtures: local servers whose responses follow the documented
 * Aura action envelope and UI API record shapes. No Salesforce org was involved; see the README's list of assumptions.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ServerResponse } from 'node:http';
import { chromium, type Page } from 'playwright';
import { checkHipaaHygiene } from '../src/checks/hipaa-hygiene';
import { checkSalesforceHygiene, idChecksum, prepareSalesforce, SF_SETTLE_TIMEOUT_MS } from '../src/checks/salesforce-hygiene';
import { generateHtmlReport } from '../src/html-reporter';
import { renderMarkdown } from '../src/reporter';
import { buildJsonPayload } from '../src/webhook-reporter';
import type { Visit } from '../src/types';
import { fakeContext, html, ids, noCheckErrors, ofCategory, request, scanRoutes as scanAs, serve, type Handler, type ScanOpts } from './helpers';

const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanAs(routes, path, { framework: ['salesforce', 'wcag'], ...opts });


const SECRET_ID15 = '003xx000004TmiQ';
const SECRET_ID = SECRET_ID15 + idChecksum(SECRET_ID15);
const SECRET_EMAIL = 'jane.doe.private@example.com';
const SECRET_PHONE = '555-0142-7788';
const GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';

const json = (res: ServerResponse, body: unknown, headers: Record<string, string> = {}, status = 200) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const js = (res: ServerResponse, body: string) => { res.writeHead(200, { 'content-type': 'application/javascript' }); res.end(body); };

/** An Aura community: shell markup, an Aura bundle naming Apex controllers, and an endpoint the page POSTs to itself. */
function auraSite(prefix = ''): Record<string, Handler> {
  const shell = `<!doctype html><html lang="en"><head><title>Support</title>
    <script>window.$A = {}; window.aura = { context: {"mode":"PROD","fwuid":"fixture","app":"siteforce:communityApp"} };</script>
    <script src="${prefix}/auraFW/javascript/fixture/aura_prod.js"></script>
    <script src="${prefix}/s/sfsites/l/bundle/app.js"></script></head>
    <body><main id="m"><h1>Support center</h1>
      <div id="sp" class="slds-spinner_container" style="display:block;width:20px;height:20px">loading</div>
      <a href="${prefix}/s/login/SelfRegister">Sign up</a>
      <a href="${prefix}/sfc/servlet.shepherd/document/download/069xx0000000001AAA">Brochure</a>
      <div id="host"></div>
    </main>
    <script>
      class LightningDatatable extends HTMLElement { constructor() { super(); this.attachShadow({ mode: 'open' }).innerHTML = '<table><tr><td>row</td></tr></table>'; } }
      customElements.define('lightning-datatable', LightningDatatable);
      document.getElementById('host').appendChild(document.createElement('lightning-datatable'));
      const call = (message) => fetch('${prefix}/s/sfsites/aura', { method: 'POST', headers: { 'x-fixture-page': '1', 'content-type': 'application/x-www-form-urlencoded' }, body: 'message=' + message }).then((r) => r.text());
      call('getContacts').then(() => call('boom'));
      setTimeout(() => {
        document.getElementById('sp').remove();
        const lwc = document.createElement('div'); lwc.attachShadow({ mode: 'open' }).innerHTML = '<img src="${GIF}">';
        document.getElementById('m').appendChild(lwc);
      }, 1200);
    </script></body></html>`;
  const page: Handler = (_req, res) => html(res, shell, {
    'content-security-policy': "script-src 'self' 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'self'",
    'set-cookie': ['sid=00Dxx0000001gPL!AQ; Path=/; SameSite=Lax', 'BrowserId=abc; Path=/; SameSite=Lax', 'oid=00Dxx0000001gPL; Path=/; SameSite=Lax'],
  });
  return {
    [`${prefix}/s/`]: page,
    [`${prefix}/auraFW/javascript/fixture/aura_prod.js`]: (_q, res) => js(res, '/* aura framework */ window.__aura = 1;'),
    [`${prefix}/s/sfsites/l/bundle/app.js`]: (_q, res) => js(res, [
      'var a = "apex://AccountController/ACTION$getAccounts"; var b = "apex://acme__Pkg/ACTION$run"; var c = "apex://aura.Core/ACTION$tick";',
      'var d = "forceCommunity:recordList"; var ctx = {"isDebugMode":true,"fwuid":"fixture"};',
    ].join('\n')),
    [`${prefix}/s/sfsites/aura`]: (_q, res, body) => {
      const cors = { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' };
      if (/boom/.test(body)) {
        return json(res, { actions: [{ id: '2;a', state: 'ERROR', error: [{ message: 'System.QueryException: List has no rows for assignment to SObject\nClass.AccountController.getAccounts: line 42, column 1' }] }], context: { mode: 'PROD' } }, cors);
      }
      json(res, 'while(1);\n' + JSON.stringify({
        actions: [{ id: '1;a', state: 'SUCCESS', returnValue: { records: [
          { record: { attributes: { type: 'Contact' }, Id: SECRET_ID, Email: SECRET_EMAIL, Phone: SECRET_PHONE } },
          { record: { attributes: { type: 'Contact' }, Id: SECRET_ID, Email: 'other.person@example.com' } },
        ] } }],
        context: { mode: 'PROD' },
      }), cors);
    },
    [`${prefix}/s/login/SelfRegister`]: (_q, res) => html(res, '<html><body>siteforce register</body></html>'),
  };
}

/** A Lightning Web Runtime site with a shadow-DOM component and, optionally, a UI API record fetched by the page. */
function lwrSite(csp: string, data: boolean): Record<string, Handler> {
  return {
    '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Portal</title><script>window.LWR = { define: function () {} };</script>
      <script type="module" src="/webruntime/module/app.js"></script></head><body><main><h1>Portal</h1><div id="host"></div></main>
      <script>
        const host = document.getElementById('host');
        class CContact extends HTMLElement { constructor() { super(); this.attachShadow({ mode: 'open' }).innerHTML = '<p>Contact card</p><img src="${GIF}">'; } }
        customElements.define('c-contact', CContact); host.appendChild(document.createElement('c-contact'));
        ${data ? "fetch('/webruntime/api/services/data/v60.0/ui-api/records/003xx000004TmiQ').then((r) => r.text());" : ''}
      </script></body></html>`, { 'content-security-policy': csp }),
    '/webruntime/module/app.js': (_q, res) => js(res, 'import c from "@salesforce/apex/ContactController.getContacts"; export default c;'),
    '/webruntime/api/services/data/v60.0/ui-api/records/003xx000004TmiQ': (_q, res) => json(res, {
      apiName: 'Contact', id: SECRET_ID, fields: { Email: { value: SECRET_EMAIL, displayValue: null }, Phone: { value: SECRET_PHONE, displayValue: null }, LastName: { value: 'Doe', displayValue: null } },
    }),
  };
}

// ── A full Aura scan ─────────────────────────────────────────────────────────

test('aura site: every passive finding fires, the spinner is awaited, and Bydor itself sends no POST', async () => {
  const { result, fixture } = await scanRoutes(auraSite(), '/s/');
  assert.deepEqual(noCheckErrors(result), []);
  const sf = ofCategory(result, 'salesforce');
  const byId = (id: string) => sf.filter((f) => f.id === id);
  assert.deepEqual(sf.filter((f) => f.severity === 'pass'), []);
  assert.equal(byId('salesforce/apex-controller-exposure').length, 1);
  assert.match(byId('salesforce/apex-controller-exposure')[0].detail, /AccountController\.getAccounts/);
  assert.match(byId('salesforce/apex-controller-exposure')[0].detail, /1 managed-package method/);
  assert.equal(byId('salesforce/apex-controller-exposure')[0].severity, 'info');
  assert.equal(byId('salesforce/self-registration-link')[0]?.severity, 'info');
  assert.equal(byId('salesforce/public-record-surface')[0]?.severity, 'info');
  assert.match(byId('salesforce/public-record-surface')[0].detail, /forceCommunity:recordList/);
  assert.match(byId('salesforce/public-record-surface')[0].detail, /1 lightning-datatable/);
  assert.match(byId('salesforce/public-record-surface')[0].detail, /1 file download link/);
  const payload = byId('salesforce/guest-record-payload')[0];
  assert.equal(payload.severity, 'warning');
  assert.match(payload.detail, /POST \/s\/sfsites\/aura returned 2 records \(Contact\)/);
  assert.match(payload.detail, /Email/);
  assert.match(byId('salesforce/verbose-error')[0].detail, /an Apex stack frame/);
  assert.match(byId('salesforce/verbose-error')[0].detail, /an Apex or system exception name/);
  assert.equal(byId('salesforce/debug-mode')[0]?.severity, 'warning');
  assert.equal(byId('salesforce/csp-weak')[0]?.severity, 'info', 'Aura: informational');
  assert.equal(byId('salesforce/not-settled').length, 0, 'the spinner cleared');
  assert.equal(byId('salesforce/session-cache-hygiene').length, 0, 'guest scan: public pages may be cached');
  // The spinner cleared at ~1.2s, then an <img> without alt was added inside a shadow root. axe saw it, so it waited and pierced shadow DOM.
  assert.ok(ofCategory(result, 'a11y').some((f) => /image-alt/.test(`${f.title} ${f.detail} ${f.remediation} ${f.location}`)), 'axe reached the shadow-DOM image after the spinner');
  // CORS discovery now covers the Aura endpoint.
  assert.ok(ids(result.findings, 'cors').some((x) => x.startsWith('cors/wildcard-credentials')), ids(result.findings, 'cors').join());
  // Every POST on the wire came from the page's own script; none came from Bydor.
  const posts = fixture.hits.filter((h) => h.method !== 'GET' && h.method !== 'HEAD' && h.method !== 'OPTIONS');
  assert.ok(posts.length >= 2);
  assert.ok(posts.every((h) => h.headers['x-fixture-page'] === '1' && h.url === '/s/sfsites/aura'), JSON.stringify(posts.map((h) => [h.method, h.url])));
  // Nothing was downloaded or opened.
  assert.ok(!fixture.hits.some((h) => /shepherd/.test(h.url)), 'file links are never fetched');
  // No other framework fired.
  assert.deepEqual(ofCategory(result, 'fiori'), []);
});

test('aura site: no ID, email, phone or field value ever reaches a finding or any report', async () => {
  const { result } = await scanRoutes(auraSite(), '/s/');
  const everything = [
    JSON.stringify(result.findings), renderMarkdown(result, 'critical'), generateHtmlReport(result, result.targetUrl, 'critical'),
    JSON.stringify(buildJsonPayload(result, 'critical', 'run-1')),
  ].join('\n');
  for (const secret of [SECRET_ID, SECRET_ID15, SECRET_EMAIL, SECRET_PHONE, 'other.person@example.com', '00Dxx0000001gPL!AQ']) {
    assert.ok(!everything.includes(secret), `leaked ${secret}`);
  }
  assert.ok(everything.includes('Salesforce'), 'but the area is labelled');
});

test('aura site: cookies get Salesforce-specific handling', async () => {
  const { result } = await scanRoutes(auraSite(), '/s/');
  const cookies = result.findings.filter((f) => f.id === 'headers/cookie-flags');
  const sid = cookies.find((f) => /`sid`/.test(f.title));
  assert.ok(sid, 'sid without HttpOnly is flagged');
  assert.equal(sid!.severity, 'warning');
  assert.match(sid!.remediation, /Session Settings/);
  assert.match(sid!.remediation, /Require HttpOnly attribute/);
  for (const name of ['BrowserId', 'oid']) {
    const f = cookies.find((c) => c.title.includes(`\`${name}\``));
    assert.ok(f, `${name} is reported`);
    assert.equal(f!.severity, 'info', `${name} is script-readable by design`);
  }
  assert.ok(!cookies.some((f) => f.severity === 'warning' && /BrowserId|`oid`/.test(f.title)));
});

test('aura site under a site prefix: detected, and the prefix is used', async () => {
  const { result } = await scanRoutes(auraSite('/support'), '/support/s/');
  assert.deepEqual(noCheckErrors(result), []);
  assert.ok(ofCategory(result, 'salesforce').some((f) => f.id === 'salesforce/guest-record-payload'));
  assert.ok(ofCategory(result, 'salesforce').some((f) => f.id === 'salesforce/self-registration-link'));
});

// ── Self-registration probe ──────────────────────────────────────────────────

const probeShell = (extraRoutes: Record<string, Handler>): Record<string, Handler> => ({
  '/s/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Help</title><script>window.$A = {};</script><script src="/auraFW/javascript/x/aura_prod.js"></script></head>
    <body><main><h1>Help</h1></main><script>fetch('/s/sfsites/aura', { method: 'POST', body: 'x', headers: { 'x-fixture-page': '1' } });</script></body></html>`),
  '/auraFW/javascript/x/aura_prod.js': (_q, res) => js(res, 'window.__a = 1;'),
  '/s/sfsites/aura': (_q, res) => json(res, { actions: [] }),
  ...extraRoutes,
});

test('self-registration: a page that answers SelfRegister but 404s other pages is reported, with GET only', async () => {
  const { result, fixture } = await scanRoutes(probeShell({ '/s/login/SelfRegister': (_q, res) => html(res, '<html>siteforce selfregister</html>') }), '/s/');
  const f = ofCategory(result, 'salesforce').find((x) => x.id === 'salesforce/self-registration-link');
  assert.ok(f, ids(result.findings, 'salesforce').join());
  assert.match(f!.detail, /answers 200 where an unknown page does not/);
  const probes = fixture.hits.filter((h) => h.url.startsWith('/s/login/'));
  assert.equal(probes.length, 2, 'the target and one control');
  assert.ok(probes.every((h) => h.method === 'GET'));
});

test('self-registration: a catch-all shell that answers every path is not evidence', async () => {
  const shell: Handler = (_q, res) => html(res, '<html>siteforce shell with fwuid</html>');
  const routes = probeShell({});
  const withCatchAll = new Proxy(routes, { get: (t, k: string) => (k in t ? t[k] : k.startsWith('/s/login/') ? shell : undefined) });
  const { result } = await scanRoutes(withCatchAll, '/s/');
  assert.ok(!ofCategory(result, 'salesforce').some((f) => f.id === 'salesforce/self-registration-link'));
});

test('self-registration: a 404 is not reported', async () => {
  const { result } = await scanRoutes(probeShell({}), '/s/');
  assert.ok(!ofCategory(result, 'salesforce').some((f) => f.id === 'salesforce/self-registration-link'));
});

// ── LWR ──────────────────────────────────────────────────────────────────────

test('lwr site: weak CSP is a warning, record payload and Apex import are found, shadow DOM is scanned', async () => {
  const { result } = await scanRoutes(lwrSite("script-src 'self' 'unsafe-inline' 'unsafe-eval'", true), '/');
  assert.deepEqual(noCheckErrors(result), []);
  const sf = ofCategory(result, 'salesforce');
  const csp = sf.find((f) => f.id === 'salesforce/csp-weak');
  assert.equal(csp?.severity, 'warning', 'LWR can run strict, so this is a warning');
  assert.match(csp!.detail, /unsafe-eval/);
  assert.match(sf.find((f) => f.id === 'salesforce/apex-controller-exposure')!.detail, /ContactController\.getContacts/);
  const payload = sf.find((f) => f.id === 'salesforce/guest-record-payload')!;
  assert.match(payload.detail, /returned 1 record \(Contact\)/, 'UI API { value, displayValue } fields are unwrapped');
  assert.match(payload.detail, /Email/);
  assert.ok(ofCategory(result, 'a11y').some((f) => /image-alt/.test(`${f.title} ${f.detail} ${f.remediation} ${f.location}`)), 'axe pierces the open shadow root of the LWC element');
  const text = JSON.stringify(result.findings);
  for (const secret of [SECRET_ID, SECRET_EMAIL, SECRET_PHONE]) assert.ok(!text.includes(secret), secret);
});

test('lwr site: a strict CSP and no data leaves only the informational Apex name list', async () => {
  const { result } = await scanRoutes(lwrSite("script-src 'self'; frame-ancestors 'self'", false), '/');
  const sf = ofCategory(result, 'salesforce');
  assert.deepEqual(sf.map((f) => `${f.id}:${f.severity}`), ['salesforce/apex-controller-exposure:info']);
});

// ── Dormancy and forcing ─────────────────────────────────────────────────────

const nextShop: Record<string, Handler> = {
  '/s/pricing': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Pricing</title></head><body><main><h1>Pricing</h1><a href="/s/login">Login</a></main></body></html>'),
};

test('dormant: a Next.js-style /s/ route is not mistaken for a community, and no Salesforce path is requested', async () => {
  const { result, fixture } = await scanRoutes(nextShop, '/s/pricing', { framework: 'web' });
  assert.deepEqual(ofCategory(result, 'salesforce'), []);
  assert.ok(!fixture.hits.some((h) => /SelfRegister|aura|webruntime|shepherd/i.test(h.url)), fixture.hits.map((h) => h.url).join());
  assert.ok(fixture.hits.every((h) => h.method === 'GET'));
});

test('dormant: a UI5 page triggers Fiori and not Salesforce', async () => {
  const routes: Record<string, Handler> = { '/': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Orders</title><script>window.sap = { ui: { version: "1.120.0" } };</script></head><body><main><h1>Orders</h1></main></body></html>') };
  const { result } = await scanRoutes(routes, '/', { framework: 'fiori' });
  assert.deepEqual(ofCategory(result, 'salesforce'), []);
  assert.ok(ofCategory(result, 'fiori').length > 0);
});

test('forced: --framework salesforce runs the checks on any page, and only those', async () => {
  const { result } = await scanRoutes(nextShop, '/s/pricing', { framework: 'salesforce' });
  const sf = ofCategory(result, 'salesforce');
  assert.deepEqual(sf.map((f) => `${f.id}:${f.severity}`), ['salesforce/ok:pass']);
  assert.deepEqual(ofCategory(result, 'fiori'), [], 'forcing one framework does not force the other');
});

// ── prepareSalesforce against a real page ────────────────────────────────────

async function onPage(body: string, fn: (page: Page, visit: Visit) => Promise<void>) {
  const fixture = await serve((_q, res) => html(res, `<!doctype html><html lang="en"><body>${body}</body></html>`));
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext();
    await context.addInitScript('window.__name = window.__name || ((f) => f);');
    const page = await context.newPage();
    await page.goto(`${fixture.origin}/s/`);
    await fn(page, { page, url: `${fixture.origin}/s/`, requests: [], resources: [] } as unknown as Visit);
  } finally { await browser.close(); await fixture.close(); }
}
const SPIN = (cls: string, ms: number | null) => `<div id="sp" class="${cls}" style="width:10px;height:10px;display:block"></div>
  ${ms === null ? '' : `<script>setTimeout(() => document.getElementById('sp').remove(), ${ms});</script>`}`;

test('prepareSalesforce: waits for every kind of spinner, then reports settled', async () => {
  for (const cls of ['slds-spinner_container', 'siteforceLoadingBalls', 'slds-spinner', 'forceLoadingSpinner']) {
    await onPage(SPIN(cls, 700), async (_p, visit) => {
      await prepareSalesforce(visit, true, 5_000);
      assert.equal(visit.salesforce?.settled, true, cls);
      assert.ok(visit.salesforce!.waitedMs >= 600 && visit.salesforce!.waitedMs < 4_000, `${cls}: ${visit.salesforce!.waitedMs}ms`);
    });
  }
});

test('prepareSalesforce: a spinner inside a shadow root (lightning-spinner) is awaited too', async () => {
  const body = `<div id="h"></div><script>const r = document.getElementById('h').attachShadow({ mode: 'open' }); r.innerHTML = '<lightning-spinner style="display:block;width:10px;height:10px"></lightning-spinner>';
    window.__sr = r; setTimeout(() => { r.innerHTML = ''; }, 1500);</script>`;
  await onPage(body, async (page, visit) => {
    await prepareSalesforce(visit, true, 5_000);
    assert.equal(visit.salesforce?.settled, true);
    assert.equal(await page.evaluate('window.__sr.innerHTML'), '', 'the shadow-root spinner was gone by the time the settle returned');
  });
});

test('prepareSalesforce: a spinner that never clears gives up at the limit and says so', async () => {
  await onPage(SPIN('slds-spinner_container', null), async (_p, visit) => {
    const t = Date.now();
    await prepareSalesforce(visit, true, 800);
    assert.equal(visit.salesforce?.settled, false);
    assert.ok(Date.now() - t < 5_000, 'bounded');
  });
  assert.equal(SF_SETTLE_TIMEOUT_MS, 10_000);
});

test('prepareSalesforce: hidden spinners (slds-hide, display:none) do not hold the scan up', async () => {
  await onPage('<div class="slds-spinner_container slds-hide" style="display:none"></div><lightning-spinner style="visibility:hidden"></lightning-spinner>', async (_p, visit) => {
    await prepareSalesforce(visit, true, 5_000);
    assert.equal(visit.salesforce?.settled, true);
    assert.ok(visit.salesforce!.waitedMs < 1_500);
  });
});

test('prepareSalesforce: not forced and no signals means not detected, with no waiting', async () => {
  await onPage('<h1>Plain</h1>', async (_p, visit) => {
    await prepareSalesforce(visit, false, 5_000);
    assert.deepEqual(visit.salesforce, { detected: false, prefix: '', settled: true, waitedMs: 0 });
  });
});

test('prepareSalesforce: Aura traffic plus the $A global is two signals; traffic alone is one', async () => {
  const aura = { url: 'http://x.test/s/sfsites/aura', method: 'POST', resourceType: 'xhr', isTarget: false, responded: true };
  await onPage('<script>window.$A = {};</script>', async (_p, visit) => {
    visit.requests = [aura];
    await prepareSalesforce(visit, false, 3_000);
    assert.equal(visit.salesforce?.detected, true);
    assert.equal(visit.salesforce?.surface, 'aura');
  });
  await onPage('<h1>Plain</h1>', async (_p, visit) => {
    visit.requests = [aura];
    await prepareSalesforce(visit, false, 3_000);
    assert.equal(visit.salesforce?.detected, false, 'one signal is not enough');
  });
  await onPage('<script>window.LWR = {};</script>', async (_p, visit) => {
    visit.requests = [{ ...aura, url: 'http://x.test/webruntime/a.js', method: 'GET', resourceType: 'script' }];
    await prepareSalesforce(visit, false, 3_000);
    assert.equal(visit.salesforce?.surface, 'lwr');
  });
});

// ── Fake-context checks: tracker hosts are never contacted ──────────────────

const sfVisit = (extra: Partial<Visit> = {}): Partial<Visit> => ({ salesforce: { detected: true, surface: 'aura', prefix: '', settled: true, waitedMs: 0 }, ...extra });
const res = (url: string, over: Record<string, unknown> = {}) => ({
  url, method: 'GET', status: 200, resourceType: 'document', contentType: 'text/html', headers: {}, setCookies: [], requestHeaders: {}, body: '', viewport: 'desktop', ...over,
});
const surface = { selfRegister: false, datatables: 0, fileLinks: 0 };

test('id leak: record IDs and emails in tracker URLs and Referer are counted by type, never repeated', async () => {
  const page = 'https://shop.example/s/';
  const detail = 'https://shop.example/s/case/' + SECRET_ID;
  const ctx = fakeContext(page, sfVisit({
    requests: [
      request(`https://www.google-analytics.com/collect?dl=${encodeURIComponent(detail)}&uid=${encodeURIComponent(SECRET_EMAIL)}`, 'image'),
      request('https://connect.facebook.net/en_US/fbevents.js?id=' + SECRET_ID, 'script'),
      request('https://shop.example/s/other?id=' + SECRET_ID, 'document'), // first-party: not a leak
    ],
    resources: [res('https://www.googletagmanager.com/gtm.js', { resourceType: 'script', requestHeaders: { referer: 'https://shop.example/s/contact/' + SECRET_ID + '?e=' + SECRET_EMAIL } })] as never,
  }), { evaluate: () => surface });
  const found = (await checkSalesforceHygiene(ctx)).find((f) => f.id === 'salesforce/id-leak-to-third-party');
  assert.ok(found);
  assert.equal(found!.severity, 'warning');
  assert.match(found!.detail, /Google Analytics: 1 record ID \(Contact\) and 1 email address via the request URL/);
  assert.match(found!.detail, /Meta Pixel: 1 record ID \(Contact\)/);
  assert.match(found!.detail, /googletagmanager\.com: 1 record ID \(Contact\) and 1 email address via the Referer header/);
  const text = JSON.stringify(found);
  for (const secret of [SECRET_ID, SECRET_ID15, SECRET_EMAIL, encodeURIComponent(SECRET_EMAIL)]) assert.ok(!text.includes(secret), secret);
});

test('id leak: ordinary tracker traffic and non-ID tokens are not flagged', async () => {
  const page = 'https://shop.example/s/';
  const ctx = fakeContext(page, sfVisit({
    requests: [
      request('https://www.google-analytics.com/collect?v=1&tid=UA-1&cid=Q7mZk2LpV9xT4aWc8N', 'image'),
      request('https://www.google-analytics.com/collect?dl=https%3A%2F%2Fshop.example%2Fs%2Fpricing', 'image'),
      request('https://cdn.example/lib.js?x=001xx000003DGb2', 'script'), // not a tracker
    ],
    resources: [res('https://www.google-analytics.com/a', { requestHeaders: { referer: 'https://shop.example/' } })] as never,
  }), { evaluate: () => surface });
  assert.ok(!(await checkSalesforceHygiene(ctx)).some((f) => f.id === 'salesforce/id-leak-to-third-party'));
});

test('id leak: the target URL the operator typed is not a finding', async () => {
  const page = 'https://shop.example/s/';
  const ctx = fakeContext(page, sfVisit({ requests: [{ ...request('https://www.google-analytics.com/collect?dl=' + SECRET_ID, 'image'), isTarget: true }] }), { evaluate: () => surface });
  assert.ok(!(await checkSalesforceHygiene(ctx)).some((f) => f.id === 'salesforce/id-leak-to-third-party'));
});

test('session cache: signed-in scans flag missing no-store once; guests do not', async () => {
  const page = 'https://shop.example/s/';
  const visit = sfVisit({
    url: page, mainStatus: 200, mainHeaders: { 'content-type': 'text/html' },
    resources: [res('https://shop.example/s/sfsites/aura', { method: 'POST', resourceType: 'xhr', contentType: 'application/json', body: '{"actions":[]}' })] as never,
  });
  const signedIn = await checkSalesforceHygiene(fakeContext(page, visit, { authenticated: true, evaluate: () => surface }));
  const cache = signedIn.filter((f) => f.id === 'salesforce/session-cache-hygiene');
  assert.equal(cache.length, 1);
  assert.equal(cache[0].severity, 'warning');
  assert.match(cache[0].detail, /GET \/s\/.*POST \/s\/sfsites\/aura/);
  const guest = await checkSalesforceHygiene(fakeContext(page, visit, { evaluate: () => surface }));
  assert.ok(!guest.some((f) => f.id === 'salesforce/session-cache-hygiene'));
  const protectedVisit = sfVisit({ url: page, mainStatus: 200, mainHeaders: { 'content-type': 'text/html', 'cache-control': 'no-store' } });
  assert.ok(!(await checkSalesforceHygiene(fakeContext(page, protectedVisit, { authenticated: true, evaluate: () => surface }))).some((f) => f.id === 'salesforce/session-cache-hygiene'));
});

test('session cache: the HIPAA cacheable-page warning is suppressed on Salesforce, and still fires elsewhere', async () => {
  const page = 'https://portal.example/s/';
  const base = { url: page, resources: [res(page)] as never };
  const sf = fakeContext(page, sfVisit(base), { authenticated: true });
  assert.ok(!(await checkHipaaHygiene(sf)).some((f) => f.id === 'hipaa/cacheable-portal-page'), 'no duplicate cache warning');
  const plain = fakeContext(page, base, { authenticated: true });
  assert.ok((await checkHipaaHygiene(plain)).some((f) => f.id === 'hipaa/cacheable-portal-page'), 'unchanged outside Salesforce');
});

test('secret fields: a guest response with a password-like field is critical; signed-in PII is expected', async () => {
  const page = 'https://shop.example/s/';
  const body = JSON.stringify({ actions: [{ state: 'SUCCESS', returnValue: { records: [{ record: { attributes: { type: 'User__c' }, password: 'hunter2hunter2' } }] } }] });
  const visit = sfVisit({ resources: [res('https://shop.example/s/sfsites/aura', { method: 'POST', resourceType: 'xhr', contentType: 'application/json', body })] as never });
  const f = (await checkSalesforceHygiene(fakeContext(page, visit, { evaluate: () => surface }))).find((x) => x.id === 'salesforce/guest-record-payload');
  assert.equal(f?.severity, 'critical');
  assert.ok(!JSON.stringify(f).includes('hunter2'));
  const piiBody = JSON.stringify({ records: [{ attributes: { type: 'Contact' }, Email: SECRET_EMAIL }] });
  const signed = sfVisit({ resources: [res('https://shop.example/s/sfsites/aura', { resourceType: 'xhr', contentType: 'application/json', body: piiBody })] as never });
  assert.ok(!(await checkSalesforceHygiene(fakeContext(page, signed, { authenticated: true, evaluate: () => surface }))).some((x) => x.id === 'salesforce/guest-record-payload'));
});

test('payload guard: harmless or non-record responses are not flagged', async () => {
  const page = 'https://shop.example/s/';
  const mk = (body: string, url = 'https://shop.example/s/sfsites/aura', status = 200) =>
    fakeContext(page, sfVisit({ resources: [res(url, { resourceType: 'xhr', contentType: 'application/json', body, status })] as never }), { evaluate: () => surface });
  const flagged = async (c: ReturnType<typeof mk>) => (await checkSalesforceHygiene(c)).filter((f) => f.severity !== 'pass' && /payload|verbose/.test(f.id));
  assert.deepEqual(await flagged(mk('{"actions":[{"state":"SUCCESS","returnValue":{"email":"x@y.io"}}]}')), [], 'an email field outside any record');
  assert.deepEqual(await flagged(mk('{"records":[{"attributes":{"type":"Account"},"Name":"Acme"}]}')), [], 'no personal fields');
  assert.deepEqual(await flagged(mk('<html>Email: x@y.io</html>')), [], 'not JSON');
  assert.deepEqual(await flagged(mk('{"records":[{"attributes":{"type":"Contact"},"Email":"x@y.io"}]}', 'https://shop.example/api/contacts')), [], 'not a Salesforce data endpoint');
  assert.deepEqual(await flagged(mk('{"message":"An internal server error has occurred. Error ID: 123"}', 'https://shop.example/s/sfsites/aura', 500)), [], 'generic error text');
  assert.deepEqual(await flagged(mk('{"records":[{"attributes":{"type":"Contact"},"Email":""}]}')), [], 'empty values');
});

test('csp: nonce-protected, strict and missing policies; the missing case belongs to headers/', async () => {
  const page = 'https://shop.example/s/';
  const run = async (csp: string | undefined, surfaceName: 'aura' | 'lwr' = 'aura') => (await checkSalesforceHygiene(fakeContext(page, {
    salesforce: { detected: true, surface: surfaceName, prefix: '', settled: true, waitedMs: 0 }, mainHeaders: csp ? { 'content-security-policy': csp } : {},
  }, { evaluate: () => surface }))).filter((f) => f.id === 'salesforce/csp-weak');
  assert.deepEqual(await run(undefined), []);
  assert.deepEqual(await run("script-src 'self' 'nonce-abc'", 'lwr'), []);
  assert.deepEqual((await run("script-src 'self' 'unsafe-inline'")).map((f) => f.severity), ['info']);
  assert.deepEqual((await run("script-src 'self' 'unsafe-inline'", 'lwr')).map((f) => f.severity), ['warning']);
  assert.deepEqual((await run('img-src *', 'lwr')).map((f) => [f.severity, f.detail.includes('platform default')]), [['info', true]], 'a missing script-src is the platform default');
  assert.deepEqual((await run("img-src *; script-src 'unsafe-eval'", 'lwr')).map((f) => f.severity), ['warning']);
});

test('a scan with nothing to report says so once', async () => {
  const page = 'https://shop.example/s/';
  const found = await checkSalesforceHygiene(fakeContext(page, sfVisit(), { evaluate: () => surface, probe: async () => null }));
  assert.deepEqual(found.map((f) => `${f.id}:${f.severity}`), ['salesforce/ok:pass']);
});

test('unsettled pages are reported as info, and the check survives a dead page', async () => {
  const page = 'https://shop.example/s/';
  const visit = sfVisit();
  visit.salesforce!.settled = false;
  const ctx = fakeContext(page, visit, { evaluate: () => { throw new Error('page closed'); } });
  const found = await checkSalesforceHygiene(ctx);
  assert.ok(found.some((f) => f.id === 'salesforce/not-settled' && f.severity === 'info'));
});
