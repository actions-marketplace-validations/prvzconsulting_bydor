import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ServerResponse } from 'node:http';
import { chromium, type Page } from 'playwright';
import { prepareUi5 } from '../src/checks/fiori-hygiene';
import { generateHtmlReport } from '../src/html-reporter';
import { renderMarkdown } from '../src/reporter';
import { buildJsonPayload } from '../src/webhook-reporter';
import type { Visit } from '../src/types';
import { html, ids, noCheckErrors, ofCategory, scanRoutes as scanAs, serve, type Handler, type ScanOpts } from './helpers';

const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanAs(routes, path, { framework: 'fiori', ...opts });

const SRV = '/sap/opu/odata/sap/ZORDER_SRV';
const EDMX = '<?xml version="1.0"?><edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx"><edmx:DataServices><Schema Namespace="ZORDER_SRV"/></edmx:DataServices></edmx:Edmx>';
const GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';

const shell = (head: string, body: string) => `<!doctype html><html lang="en"><head><title>App</title>${head}</head><body><main id="m"><h1>Orders</h1>${body}</main></body></html>`;
const MOCK = "window.__dirty = false; window.sap = { ui: { version: '1.120.0', getCore: function () { return { getUIDirty: function () { return window.__dirty; } }; } } };";
const json = (res: ServerResponse, body: string, status = 200) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(body); };

// ── prepareUi5 against a real page ───────────────────────────────────────────────

async function onPage(routes: Record<string, string>, fn: (page: Page, visit: Visit, hits: string[]) => Promise<void>) {
  const fixture = await serve((req, res) => {
    const body = routes[(req.url ?? '/').split('?')[0]];
    if (body === undefined) { res.writeHead(404); res.end(); } else html(res, body);
  });
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext();
    await context.addInitScript('window.__name = window.__name || ((f) => f);');
    const page = await context.newPage();
    await page.goto(`${fixture.origin}/`);
    await fn(page, { page, requests: [] } as unknown as Visit, fixture.hits.map((h) => h.url));
  } finally {
    await browser.close();
    await fixture.close();
  }
}

const BUSY = (ms: number | null) => shell('', `<div id="layer" class="sapUiBlockLayer" style="position:fixed;top:0;left:0;width:100%;height:100%;display:block"></div>
  <script>window.__dirty = true; ${MOCK.replace('window.__dirty = false; ', '')}
  ${ms === null ? '' : `setTimeout(function () { document.getElementById('layer').remove(); window.__dirty = false;
    var d = document.createElement('div'); d.id = 'rendered'; d.setAttribute('data-sap-ui', '__v'); d.textContent = 'ready'; document.getElementById('m').appendChild(d); }, ${ms});`}</script>`);

test('ui5: a delayed busy indicator is awaited before anything is judged', async () => {
  await onPage({ '/': BUSY(1200) }, async (page, visit) => {
    assert.equal(await page.$('#rendered'), null, 'the view is not rendered yet');
    await prepareUi5(visit, false);
    assert.deepEqual([visit.ui5?.detected, visit.ui5?.settled, visit.ui5?.version], [true, true, '1.120.0']);
    assert.ok(visit.ui5!.waitedMs >= 700, `waited ${visit.ui5!.waitedMs}ms`);
    assert.ok(visit.ui5!.waitedMs < 5_000);
    assert.ok(await page.$('#rendered'), 'the view is rendered once the scan proceeds');
  });
});

test('ui5: a page that never settles is released after the time limit and says so', async () => {
  await onPage({ '/': BUSY(null) }, async (_page, visit) => {
    const t0 = Date.now();
    await prepareUi5(visit, false, 900);
    assert.equal(visit.ui5?.settled, false);
    assert.equal(visit.ui5?.detected, true);
    assert.ok(Date.now() - t0 < 5_000, `took ${Date.now() - t0}ms`);
  });
});

test('ui5: idle pages settle quickly, and the official RecordReplay wait is used when present', async () => {
  const idle = shell('', `<script>${MOCK}</script>`);
  await onPage({ '/': idle }, async (_p, visit) => {
    await prepareUi5(visit, false);
    assert.equal(visit.ui5?.settled, true);
    assert.ok(visit.ui5!.waitedMs < 1_500, `${visit.ui5!.waitedMs}ms`);
  });
  const rr = shell('', `<script>${MOCK}
    window.sap.ui.require = function (a, cb) { if (typeof a === 'string') return undefined; setTimeout(function () { cb({ waitForUI5: function (o) { window.__rrOpts = o; return new Promise(function (r) { setTimeout(r, 700); }); } }); }, 20); };</script>`);
  await onPage({ '/': rr }, async (page, visit) => {
    await prepareUi5(visit, false);
    assert.ok(visit.ui5!.waitedMs >= 600, `${visit.ui5!.waitedMs}ms`);
    const opts = await page.evaluate(() => (window as unknown as { __rrOpts: { timeout: number } }).__rrOpts);
    assert.ok(typeof opts.timeout === 'number' && opts.timeout > 0 && opts.timeout <= 4_000, JSON.stringify(opts));
    assert.equal(visit.ui5?.settled, true);
  });
});

test('ui5: a broken or silent RecordReplay never hangs the scan', async () => {
  const throwing = shell('', `<script>${MOCK} window.sap.ui.require = function () { throw new Error('nope'); };</script>`);
  await onPage({ '/': throwing }, async (_p, visit) => { await prepareUi5(visit, false); assert.equal(visit.ui5?.settled, true); });
  const silent = shell('', `<script>${MOCK} window.sap.ui.require = function () {};</script>`);
  await onPage({ '/': silent }, async (_p, visit) => {
    const t0 = Date.now();
    await prepareUi5(visit, false, 1_500);
    assert.equal(visit.ui5?.settled, true, 'the DOM confirmation still gets its turn');
    assert.ok(Date.now() - t0 < 4_000, `${Date.now() - t0}ms`);
  });
});

test('ui5: detection by sap-ui-core.js tag, by window.sap.ui, by traffic, and never on ordinary pages', async () => {
  await onPage({ '/': shell('<script id="sap-ui-bootstrap" src="/resources/sap-ui-core.js"></script>', '') }, async (_p, visit) => {
    await prepareUi5(visit, false);
    assert.equal(visit.ui5?.detected, true, 'a script tag is enough even if the file failed to load');
    assert.equal(visit.ui5?.version, undefined);
  });
  await onPage({ '/': shell('', `<script>${MOCK}</script>`) }, async (_p, visit) => { await prepareUi5(visit, false); assert.equal(visit.ui5?.detected, true); });
  await onPage({ '/': shell('', '<p>plain</p>') }, async (page, visit) => {
    (visit as { requests: unknown[] }).requests.push({ url: 'https://erp.test/resources/sap-ui-core.js' });
    let evaluated = 0;
    const real = page.evaluate.bind(page);
    (page as unknown as { evaluate: unknown }).evaluate = (...a: unknown[]) => { evaluated++; return (real as (...x: unknown[]) => unknown)(...a); };
    await prepareUi5(visit, false);
    assert.equal(visit.ui5?.detected, true, 'seen in traffic');
    assert.ok(evaluated >= 1);
  });
  // A React/Next page: dormant, nothing else happens.
  const next = '<!doctype html><html lang="en"><head><title>x</title></head><body><div id="__next"><main><h1>Next</h1></main></div><script id="__NEXT_DATA__" type="application/json">{"props":{}}</script></body></html>';
  await onPage({ '/': next }, async (_p, visit, hits) => {
    const t0 = Date.now();
    await prepareUi5(visit, false);
    assert.deepEqual(visit.ui5, { detected: false, settled: true, waitedMs: 0 });
    assert.ok(Date.now() - t0 < 1_500);
    assert.deepEqual(hits.filter((u) => u.startsWith('/sap') || u.includes('sap-ui')), []);
  });
});

test('ui5: --framework fiori forces detection on a non-SAP page without waiting long', async () => {
  await onPage({ '/': '<!doctype html><html lang="en"><head><title>x</title></head><body><p>plain</p></body></html>' }, async (_p, visit) => {
    await prepareUi5(visit, true);
    assert.equal(visit.ui5?.detected, true);
    assert.equal(visit.ui5?.settled, true);
    assert.ok(visit.ui5!.waitedMs < 2_000);
  });
});

// ── full scans ───────────────────────────────────────────────────────────────────

test('e2e: a React/Next.js page keeps fiori-hygiene dormant (no SAP requests, no fiori findings)', async () => {
  const next = '<!doctype html><html lang="en"><head><title>Next</title></head><body><div id="__next"><main><h1>Next app</h1><p>Hello</p></main></div><script id="__NEXT_DATA__" type="application/json">{"props":{}}</script></body></html>';
  const { result, fixture } = await scanRoutes({ '/': (_q, res) => html(res, next) }, '/', { framework: 'web' });
  assert.deepEqual(noCheckErrors(result), []);
  assert.deepEqual(ofCategory(result, 'fiori'), [], 'not even a pass entry');
  assert.deepEqual(fixture.hits.map((h) => h.url).filter((u) => /^\/sap|sap-ui|\$metadata|\$batch/.test(u)), [], 'no SAP traffic of any kind');
});

test('e2e: --framework fiori runs the checks on any page', async () => {
  const { result } = await scanRoutes({ '/': (_q, res) => html(res, shell('', '<p>plain</p>')) }, '/', { framework: 'fiori' });
  assert.deepEqual(ofCategory(result, 'fiori').map((f) => [f.id, f.severity]), [['fiori/ok', 'pass']]);
});

const COOKIE = 'SAP_SESSIONID_ZEC_800=ok';
const hasSession = (cookie: string | undefined) => !!cookie && cookie.includes(COOKIE);
const batchOk = (parts: string) => `--batch_1\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n${parts}\r\n--batch_1--\r\n`;

const CLEAN_UI5: Record<string, Handler> = {
  '/': (_q, res) => html(res, shell('<script id="sap-ui-bootstrap" src="/resources/sap-ui-core.js" data-sap-ui-theme="sap_horizon"></script>',
    `<div data-sap-ui="__page0"><p>Orders loaded safely</p><a href="/orders">Orders</a></div><script>
      fetch('${SRV}/OrderSet', { credentials: 'same-origin' }).catch(function () {});
      fetch('${SRV}/$metadata', { credentials: 'same-origin' }).catch(function () {});
      fetch('${SRV}/$batch', { method: 'POST', credentials: 'same-origin', headers: { 'x-csrf-token': 'tok123', 'content-type': 'multipart/mixed; boundary=batch_1' }, body: '--batch_1--' }).catch(function () {});
    </script>`), { 'set-cookie': `${COOKIE}; Path=/; HttpOnly; SameSite=Lax` }),
  '/resources/sap-ui-core.js': (_q, res) => { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end(MOCK); },
  [`${SRV}/OrderSet`]: (q, res) => (hasSession(q.headers.cookie) ? json(res, '{"d":{"results":[]}}') : json(res, '{}', 401)),
  [`${SRV}/$metadata`]: (q, res) => { if (!hasSession(q.headers.cookie)) return json(res, '{"error":"unauthorized"}', 401); res.writeHead(200, { 'content-type': 'application/xml' }); res.end(EDMX); },
  [`${SRV}/$batch`]: (q, res) => {
    if (!q.headers['x-csrf-token']) return json(res, '{"error":"csrf"}', 403);
    res.writeHead(200, { 'content-type': 'multipart/mixed; boundary=batch_1' });
    res.end(batchOk('{"d":{}}'));
  },
};

test('e2e: a clean OpenUI5 app passes with zero fiori findings and Bydor stays read-only', async () => {
  const { result, fixture } = await scanRoutes(CLEAN_UI5, '/');
  assert.deepEqual(noCheckErrors(result), []);
  const fiori = ofCategory(result, 'fiori');
  assert.deepEqual(ids(fiori), []);
  assert.deepEqual(fiori.map((f) => f.id), ['fiori/ok']);
  assert.match(fiori[0].detail, /1\.120\.0/);
  // Passive: the only POST is the page's own; Bydor's probe is an anonymous GET of $metadata.
  assert.equal(fixture.hits.filter((h) => h.method === 'POST').length, 2, 'one POST per viewport, both made by the page itself');
  assert.ok(fixture.hits.every((h) => h.method === 'GET' || h.url.includes('/$batch')));
  const probes = fixture.hits.filter((h) => h.url.includes('$metadata') && !h.headers.cookie);
  assert.ok(probes.length >= 1, 'an anonymous metadata probe was made');
  assert.ok(probes.every((h) => h.method === 'GET'));
});

const VULN = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, shell('', `<script>
      var layer = document.createElement('div'); layer.className = 'sapUiBlockLayer'; layer.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;display:block'; document.body.appendChild(layer);
      window.__dirty = true;
      window.sap = { ui: { version: '1.120.0', getCore: function () { return { getUIDirty: function () { return window.__dirty; } }; } } };
      fetch('${SRV}/$metadata').catch(function () {});
      fetch('${SRV}/$batch', { method: 'POST', headers: { 'content-type': 'multipart/mixed; boundary=batch_9' }, body: '--batch_9--' }).catch(function () {});
      fetch('${SRV}/Fail').catch(function () {});
      setTimeout(function () {
        layer.remove(); window.__dirty = false;
        var d = document.createElement('div'); d.setAttribute('data-sap-ui', '__html0');
        d.innerHTML = '<img alt="" src="x" onerror="window.__xss=1"><script>window.__s=1<\\/script>';
        document.getElementById('m').appendChild(d);
      }, 600);
    </script>`)),
  [`${SRV}/$metadata`]: (_q, res) => { res.writeHead(200, { 'content-type': 'application/xml' }); res.end(EDMX); },
  [`${SRV}/$batch`]: (_q, res) => {
    res.writeHead(200, { 'content-type': 'multipart/mixed; boundary=batch_9' });
    res.end('--batch_9\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\nHTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n'
      + '{"error":{"code":"SY/530","message":{"lang":"en","value":"Short dump in ZCL_ORDER=>GET(ZCL_ORDER.abap:12) client sap-client=800 host vhcalnplci.corp"}}}\r\n--batch_9--\r\n');
  },
  [`${SRV}/Fail`]: (_q, res) => { res.writeHead(500, { 'content-type': 'text/plain' }); res.end('RFC to vhcalnplci.corp failed (sap-client=800)'); },
});

test('e2e: unsafe HTML control, exposed $metadata, a 500 hidden in a 200 $batch, all found after the busy layer clears', async () => {
  const { result, fixture } = await scanRoutes(VULN(), '/');
  assert.deepEqual(noCheckErrors(result), []);
  const fiori = ofCategory(result, 'fiori');
  assert.deepEqual(ids(fiori), [
    'fiori/odata-batch-error:critical',
    'fiori/odata-csrf-or-exposure:critical',
    'fiori/odata-csrf-or-exposure:warning',
    'fiori/odata-csrf-or-exposure:warning',
    'fiori/unsafe-html-control:critical',
  ]);
  const by = (id: string, severity: string, re: RegExp) => fiori.find((f) => f.id === id && f.severity === severity && re.test(f.title + f.detail));
  assert.ok(by('fiori/unsafe-html-control', 'critical', /inline <script>/), 'the control only exists after the busy layer clears');
  assert.ok(by('fiori/unsafe-html-control', 'critical', /onerror= handler/));
  assert.ok(by('fiori/odata-csrf-or-exposure', 'critical', /without an X-CSRF-Token/));
  assert.ok(by('fiori/odata-csrf-or-exposure', 'warning', /\$metadata is readable without credentials/));
  assert.ok(by('fiori/odata-csrf-or-exposure', 'warning', /reveal internal SAP details/));
  assert.ok(by('fiori/odata-batch-error', 'critical', /500 Internal Server Error/));
  assert.ok(by('fiori/odata-batch-error', 'critical', /stack trace/));

  // Landscape details are described, never repeated, in findings or in any report.
  const raw = /sap-client=800|vhcalnplci/;
  assert.doesNotMatch(JSON.stringify(fiori), raw);
  for (const text of [renderMarkdown(result, 'critical'), generateHtmlReport(result, result.targetUrl, 'critical'), JSON.stringify(buildJsonPayload(result, 'critical'))]) {
    assert.doesNotMatch(text, raw);
    assert.match(text, /fiori\/odata-batch-error/);
  }
  assert.match(renderMarkdown(result, 'critical'), /Framework · Fiori\/UI5/);
  // Read-only: Bydor's own requests were GETs.
  assert.equal(fixture.hits.filter((h) => h.method !== 'GET').every((h) => h.url.includes('/$batch')), true);
});

const LAUNCHPAD = '/sap/bc/ui5_ui5/ui2/ushell/shells/abap/FioriLaunchpad.html';
const lp = (q: { url?: string }, res: ServerResponse) => {
  const safe = (q.url ?? '').includes('safe=1');
  html(res, shell(`<script>${MOCK}</script>`, '<p>Launchpad</p>'), {
    ...(safe ? { 'cache-control': 'no-store' } : {}),
    'set-cookie': `SAP_SESSIONID_ZEC_800=abc; Path=/; SameSite=Lax${safe ? '; HttpOnly' : ''}`,
  });
};

test('e2e: a launchpad without no-store and with a script-readable session cookie is flagged; a hardened one passes', async () => {
  const bad = (await scanRoutes({ [LAUNCHPAD]: lp }, LAUNCHPAD)).result;
  const badFindings = ofCategory(bad, 'fiori');
  assert.deepEqual(ids(badFindings), ['fiori/session-cache-hygiene:warning']);
  assert.match(badFindings[0].detail, /no `Cache-Control: no-store`/);
  assert.match(badFindings[0].detail, /without HttpOnly: SAP_SESSIONID_ZEC_800/);
  assert.doesNotMatch(badFindings[0].detail, /without Secure/, 'Secure is not demanded on loopback http');
  const good = (await scanRoutes({ [LAUNCHPAD]: lp }, `${LAUNCHPAD}?safe=1`)).result;
  assert.deepEqual(ids(ofCategory(good, 'fiori')), []);
  assert.deepEqual(ofCategory(good, 'fiori').map((f) => f.id), ['fiori/ok']);
});

test('e2e: scans of one fixture agree with each other (no flakiness in settle or detection)', async () => {
  const runs = await Promise.all([1, 2, 3].map(() => scanRoutes(VULN(), '/')));
  const sets = runs.map((r) => JSON.stringify(ids(ofCategory(r.result, 'fiori'))));
  assert.equal(new Set(sets).size, 1, sets.join('\n'));
});

test('e2e: a UI5 page scanned as web is warned about, and no SAP check runs', async () => {
  const { result } = await scanRoutes(VULN(), '/', { framework: 'web' });
  assert.deepEqual(ofCategory(result, 'fiori'), []);
  assert.deepEqual(result.findings.filter((f) => f.id === 'scan/framework-not-named').map((f) => [f.severity, f.title]), [['warning', 'SAP Fiori was seen but its checks did not run']]);
});

test('e2e: a switched-off check does not run and the report says so', async () => {
  const { result } = await scanRoutes(VULN(), '/', { disabledChecks: ['fiori-hygiene', 'headers'] });
  assert.deepEqual(ofCategory(result, 'fiori'), []);
  assert.deepEqual(ofCategory(result, 'headers'), []);
  const off = result.findings.find((f) => f.id === 'scan/checks-off')!;
  assert.equal(off.severity, 'info');
  assert.match(off.detail, /fiori-hygiene, headers/);
  assert.ok(!result.findings.some((f) => f.id === 'scan/framework-not-named'), 'a named framework is not warned about');
});
