/**
 * Regression tests modelled on ground truth captured from a real Developer Edition org (one Aura site, one LWR site):
 * plain Apex rows with no `attributes`, `__c` field names, the platform's default CSP (no script-src), its default cookies,
 * the `ApexAction.execute` and `/webruntime/api/apex/execute` envelopes, and a metrics beacon that never completes.
 * The values are fake; only the shapes are real.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ServerResponse } from 'node:http';
import { chromium } from 'playwright';
import { idChecksum, normalizeKeys, prepareSalesforce, recordObjects, waitQuiet } from '../src/checks/salesforce-hygiene';
import { runScan } from '../src/scanner';
import type { Visit } from '../src/types';
import { html, noCheckErrors, ofCategory, scanRoutes as scanAs, serve, type Handler, type ScanOpts } from './helpers';

const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanAs(routes, path, { framework: ['salesforce', 'wcag'], ...opts });

const id18 = (id15: string) => id15 + idChecksum(id15);
const ROW_IDS = ['a015000000AbCdE', 'a015000000AbCdF', 'a015000000AbCdG'].map(id18);
const ROWS = ROW_IDS.map((Id, i) => ({ Id, Name: `Fake ${i + 1}`, Email__c: `fake${i + 1}@example.invalid` }));
const GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';
// What a default Experience Cloud site sends (captured): frame-ancestors only, no script-src.
const DEFAULT_CSP = "frame-ancestors 'self'; report-uri /_/commcsp?disposition=enforce";
const DEFAULT_COOKIES = ['CookieConsentPolicy=0:1; Path=/; Secure; SameSite=None; Max-Age=31536000', 'LSKey-c$CookieConsentPolicy=0; Path=/; Secure; SameSite=None; Max-Age=31536000'];
const json = (res: ServerResponse, body: unknown, status = 200) => { res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-cache,must-revalidate,max-age=0,no-store,private' }); res.end(JSON.stringify(body)); };
const js = (res: ServerResponse, body: string) => { res.writeHead(200, { 'content-type': 'application/javascript' }); res.end(body); };
const STACK = 'Class.BydorProbe.boom: line 11, column 1';

const lwrReal = (): Record<string, Handler> => ({
  '/BydorLWR/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Home</title><script>window.LWR = { define: function () {} };</script>
    <script src="/BydorLWR/webruntime/view/h1/prod/en-US/home_view"></script></head><body><main><h1>Home</h1><div id="host"></div></main>
    <script>
      // A beacon that never completes, as on a real LWR site.
      fetch('/BydorLWR/webruntime/log/metrics?o11y=1', { method: 'POST', body: 'x', headers: { 'x-fixture-page': '1' } });
      const post = (m) => fetch('/BydorLWR/webruntime/api/apex/execute?language=en-US&asGuest=true&htmlEncode=false', { method: 'POST', headers: { 'x-fixture-page': '1' }, body: JSON.stringify({ namespace: '', classname: '@udd/01p5000000AbCdE', method: m, isContinuation: false, cacheable: false }) });
      post('getRows').then((r) => r.json()).then(() => {
        const el = document.createElement('c-bydor-probe'); el.attachShadow({ mode: 'open' }).innerHTML = '<p>rows</p><img src="${GIF}">';
        document.getElementById('host').appendChild(el);
      });
      post('boom').then((r) => r.text());
    </script></body></html>`, { 'content-security-policy': DEFAULT_CSP, 'set-cookie': DEFAULT_COOKIES, 'cache-control': 'max-age=0,must-revalidate,private' }),
  '/BydorLWR/webruntime/view/h1/prod/en-US/home_view': (_q, res) => js(res, '(function() { LWR.define("@salesforce/apex/BydorProbe.getRows",["exports","lwc"],function(e){}); LWR.define("@salesforce/apex/BydorProbe.boom",["exports","lwc"],function(e){}); })();'),
  '/BydorLWR/webruntime/log/metrics': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{'); }, // never ends
  '/BydorLWR/webruntime/api/apex/execute': (_q, res, body) => {
    if (/boom/.test(body)) return json(res, { error: [{ exceptionType: 'System.QueryException', isUserDefinedException: false, message: 'List has no rows for assignment to SObject', stackTrace: STACK }] }, 400);
    setTimeout(() => json(res, { returnValue: ROWS, cacheable: false }), 700); // renders late
  },
});

let auraSeq = 0; // real Aura responses differ per call (action ids, context), so desktop and mobile bodies are not byte-identical
const auraReal = (): Record<string, Handler> => ({
  '/bydoraura/s/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Home</title><script>window.$A = {}; window.Aura = {};</script></head><body class="loading">
    <div class="loadingCon global siteforceLoadingBalls" id="balls" style="display:block;width:10px;height:10px"></div>
    <main id="m" data-aura-rendered-by="1:0"><h1 data-aura-class="forceCommunityRichText">Home</h1></main>
    <script>
      const call = () => fetch('/bydoraura/s/sfsites/aura?r=3&aura.ApexAction.execute=1', { method: 'POST', headers: { 'x-fixture-page': '1', 'content-type': 'application/x-www-form-urlencoded' }, body: 'message=x&aura.token=tok' }).then((r) => r.json());
      call().then(() => setTimeout(() => {
        document.getElementById('balls').remove(); document.body.classList.remove('loading');
        const el = document.createElement('div'); el.attachShadow({ mode: 'open' }).innerHTML = '<img src="${GIF}">'; document.getElementById('m').appendChild(el);
      }, 300));
    </script></body></html>`, { 'content-security-policy': "upgrade-insecure-requests, frame-ancestors 'self'; report-uri /_/commcsp?disposition=enforce", 'set-cookie': [...DEFAULT_COOKIES, 'renderCtx=%7B%22pageId%22%3A%22x%22%7D; Path=/; Secure; SameSite=None'] }),
  '/bydoraura/s/sfsites/aura': (_q, res) => json(res, { actions: [
    { id: `${++auraSeq};a`, state: 'SUCCESS', returnValue: { returnValue: ROWS, cacheable: false }, error: [] },
    { id: '2;a', state: 'ERROR', returnValue: { cacheable: false }, error: [{ exceptionType: 'System.QueryException', isUserDefinedException: false, message: 'List has no rows for assignment to SObject', stackTrace: STACK }] },
  ], context: { mode: 'PROD', app: 'siteforce:communityApp' } }),
});

for (const [name, routes, path] of [['LWR', lwrReal(), '/BydorLWR/'], ['Aura', auraReal(), '/bydoraura/s/']] as const) {
  test(`real shapes (${name}): plain Apex rows with __c fields are a guest-record-payload, and the stack trace is a verbose-error`, { timeout: 120_000 }, async () => {
    const started = Date.now();
    const { result, fixture } = await scanRoutes(routes, path);
    assert.deepEqual(noCheckErrors(result), []);
    assert.ok(Date.now() - started < 100_000, 'a never-ending beacon must not stall the scan');
    const sf = ofCategory(result, 'salesforce');
    const payload = sf.find((f) => f.id === 'salesforce/guest-record-payload');
    assert.ok(payload, sf.map((f) => f.id).join());
    assert.equal(payload!.severity, 'warning');
    assert.match(payload!.detail, /returned 3 records \(custom object\) with Email populated/, 'the same 3 rows seen on desktop and mobile are not 6');
    assert.ok(!JSON.stringify(result.findings).includes('example.invalid'), 'no field values');
    assert.ok(!JSON.stringify(result.findings).includes(ROW_IDS[0]), 'no IDs');
    const err = sf.find((f) => f.id === 'salesforce/verbose-error');
    assert.match(err!.detail, /an Apex stack frame/);
    assert.match(err!.detail, /an Apex or system exception name/);
    const csp = sf.find((f) => f.id === 'salesforce/csp-weak');
    assert.equal(csp?.severity, 'info', 'a missing script-src is the platform default, even on LWR');
    assert.match(csp!.detail, /platform default/);
    if (name === 'LWR') assert.match(sf.find((f) => f.id === 'salesforce/apex-controller-exposure')?.detail ?? '', /BydorProbe\.boom; BydorProbe\.getRows/);
    assert.ok(!sf.some((f) => f.id === 'salesforce/not-settled'));
    // The late-rendered shadow-DOM image was seen, so the scanner waited for the Apex call and the DOM before running axe.
    assert.ok(ofCategory(result, 'a11y').some((f) => /image-alt/.test(`${f.title} ${f.detail} ${f.remediation} ${f.location}`)), 'axe saw the late-rendered component');
    // Real default cookies: script-readable by design, so Info, never a warning.
    const cookieFlags = result.findings.filter((f) => f.id === 'headers/cookie-flags');
    assert.ok(cookieFlags.length >= 2 && cookieFlags.every((f) => f.severity === 'info'), JSON.stringify(cookieFlags.map((f) => [f.title, f.severity])));
    assert.ok(cookieFlags.some((f) => /LSKey-c\$CookieConsentPolicy/.test(f.title)));
    // Bydor itself sent nothing but GETs; every POST came from the page.
    const own = fixture.hits.filter((h) => h.method !== 'GET' && h.method !== 'HEAD');
    assert.ok(own.every((h) => h.headers['x-fixture-page'] === '1'), JSON.stringify(own.map((h) => [h.method, h.url])));
  });
}

test('real shapes: a stalled asset (no load event) and a beacon that never ends do not fail the scan', { timeout: 150_000 }, async () => {
  const routes: Record<string, Handler> = {
    '/': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Slow</title></head><body><main><h1>Slow page</h1><img src="/never.gif" alt=""></main><script>fetch("/beacon", { method: "POST", body: "x", headers: { "x-fixture-page": "1" } });</script></body></html>'),
    '/never.gif': (_q, res) => { res.writeHead(200, { 'content-type': 'image/gif', 'content-length': '1000' }); res.write('GIF89a'); },
    '/beacon': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{'); },
  };
  const started = Date.now();
  const { result } = await scanRoutes(routes, '/');
  assert.ok(Date.now() - started < 140_000, `took ${Date.now() - started}ms`);
  assert.ok(!result.findings.some((f) => /check-error|page-unreachable/.test(f.id)), result.findings.map((f) => f.id).join());
});

test('runScan still reports a document that never loads, rather than hanging', { timeout: 120_000 }, async () => {
  const fx = await serve((_q, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.write('<html><body>'); }); // never ends
  try {
    await assert.rejects(runScan({ targetUrl: fx.origin + '/', extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] } }), /Could not load|deadline|Timeout|timeout/i);
  } finally { await fx.close(); }
});

// ── Unit tests for the new pieces ────────────────────────────────────────────

test('normalizeKeys: custom-field suffixes and namespaces are stripped, values and shape are untouched', () => {
  assert.deepEqual(normalizeKeys({ Email__c: 'a', 'ns__Phone__c': 'b', Name: 'c', Owner__r: { Email__c: 'd' }, list: [{ Password__c: 'e' }] }),
    { Email: 'a', Phone: 'b', Name: 'c', Owner: { Email: 'd' }, list: [{ Password: 'e' }] });
  assert.deepEqual(normalizeKeys({ __proto__: 1, a__: 2, __c: 3 }), { a__: 2, __c: 3 }, 'odd keys survive');
  assert.equal(normalizeKeys(null), null);
  assert.equal(normalizeKeys('text'), 'text');
});

test('recordObjects: plain Apex rows count when they carry a checksum-valid Id, and not otherwise', () => {
  assert.deepEqual(recordObjects({ returnValue: ROWS }), { count: 3, types: ['custom object'] });
  assert.deepEqual(recordObjects({ rows: [{ Id: id18('003xx000004TmiQ'), Name: 'x' }] }), { count: 1, types: ['Contact'] });
  assert.deepEqual(recordObjects({ rows: [{ Id: '003xx000004TmiQAAA', Name: 'x' }] }), { count: 0, types: [] }, 'bad checksum');
  assert.deepEqual(recordObjects({ rows: [{ Id: id18('003xx000004TmiQ') }] }), { count: 0, types: [] }, 'an Id alone is not a record');
  assert.deepEqual(recordObjects({ id: id18('003xx000004TmiQ'), apiName: 'Contact', fields: { Name: {} } }), { count: 1, types: ['Contact'] }, 'UI API records are not counted twice');
  assert.deepEqual(recordObjects({ error: [{ exceptionType: 'x', message: 'y' }] }), { count: 0, types: [] });
});

// ── waitQuiet and the LWR settle, against a real page ────────────────────────

async function livePage(routes: Record<string, string>, fn: (visit: Visit) => Promise<void>) {
  const fx = await serve((req, res) => {
    const p = (req.url ?? '/').split('?')[0];
    if (p === '/slow') return void setTimeout(() => json(res, { ok: true }), 900);
    if (p === '/forever' || /\/log\/metrics/.test(p)) return; // never answered, not even headers
    const body = routes[p];
    if (body === undefined) { res.writeHead(404); res.end(); } else html(res, body);
  });
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext();
    await context.addInitScript('window.__name = window.__name || ((f) => f);');
    const page = await context.newPage();
    const visit = { page, url: `${fx.origin}/`, requests: [], resources: [] } as unknown as Visit;
    page.on('request', (r) => visit.requests.push({ url: r.url(), method: r.method(), resourceType: r.resourceType(), isTarget: false, responded: false }));
    page.on('response', (r) => { const e = visit.requests.find((x) => x.url === r.url() && !x.responded); if (e) e.responded = true; });
    await page.goto(`${fx.origin}/`, { waitUntil: 'domcontentloaded' });
    await fn(visit);
  } finally { await browser.close(); await fx.close(); }
}
const APP = '<main id="m"><script>fetch("/slow").then(() => { document.getElementById("m").appendChild(document.createElement("p")).textContent = "rendered"; });</script></main>';

test('LWR settle: waits for an in-flight request and the render it triggers, ignoring a beacon that never ends', async () => {
  await livePage({ '/': `<!doctype html><html lang="en"><body>${APP}<script>fetch("/webruntime/log/metrics", { method: "POST", body: "x" }); </script></body></html>`, }, async (visit) => {
    await prepareSalesforce(visit, true, 6_000);
    assert.equal(visit.salesforce?.settled, true);
    assert.equal(await visit.page.evaluate('document.querySelector("#m p") ? document.querySelector("#m p").textContent : null'), 'rendered', 'the render that follows the slow call happened before checks would run');
  });
});

test('waitQuiet: true once idle, false if something real stays in flight, and bounded', async () => {
  await livePage({ '/': '<!doctype html><html lang="en"><body><main>idle</main></body></html>' }, async (visit) => {
    assert.equal(await waitQuiet(visit, 5_000), true);
  });
  await livePage({ '/': '<!doctype html><html lang="en"><body><script>fetch("/forever");</script></body></html>' }, async (visit) => {
    const t = Date.now();
    assert.equal(await waitQuiet(visit, 1_500), false, 'a request that never answers is not quiet');
    assert.ok(Date.now() - t < 4_000);
  });
  await livePage({ '/': '<!doctype html><html lang="en"><body><script>fetch("/webruntime/log/metrics", { method: "POST", body: "x" });</script></body></html>' }, async (visit) => {
    assert.equal(await waitQuiet(visit, 3_000), true, 'beacons are ignored');
  });
});

test('spinners seen on a real Aura site: body.loading and .auraLoadingBox are awaited', async () => {
  const boot = '<!doctype html><html lang="en"><body class="loading"><main>app</main><script>setTimeout(() => { document.body.className = ""; }, 800);</script></body></html>';
  await livePage({ '/': boot }, async (visit) => {
    await prepareSalesforce(visit, true, 6_000);
    assert.equal(visit.salesforce?.settled, true);
    assert.ok(visit.salesforce!.waitedMs >= 700, `waited ${visit.salesforce!.waitedMs}ms`);
  });
  const box = '<!doctype html><html lang="en"><body><div class="auraMsgBox auraLoadingBox" style="width:10px;height:10px;display:block"></div><script>setTimeout(() => document.querySelector(".auraLoadingBox").remove(), 800);</script></body></html>';
  await livePage({ '/': box }, async (visit) => {
    await prepareSalesforce(visit, true, 6_000);
    assert.equal(visit.salesforce?.settled, true);
    assert.ok(visit.salesforce!.waitedMs >= 700, `waited ${visit.salesforce!.waitedMs}ms`);
  });
});
