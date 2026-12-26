/**
 * npm run verify:fiori [-- --live <url>] [-- --scenario a,b] [-- --json file]
 *
 * Boots local SAP Fiori / SAPUI5 harnesses (a mock UI5 runtime plus mock OData V2 and V4 services), runs the real scanner and
 * asserts every Fiori finding, in both directions: the vulnerable app must trigger it, the hardened app must not.
 * Nothing here needs SAP, the internet or an account. `--live <url>` instead scans a system you own, read-only.
 */
import type { ServerResponse } from 'node:http';
import { generateHtmlReport } from '../../src/html-reporter';
import { renderMarkdown } from '../../src/reporter';
import { buildJsonPayload } from '../../src/webhook-reporter';
import type { ScanResult } from '../../src/types';
import { main, runSuite, scan, scanRoutes, type Handler, type Scenario, suiteFrameworks } from './lib';
import { html } from '../../test/helpers';
import { ui5VersionStatus, weakTokenReasons } from '../../src/checks/fiori-hygiene';

suiteFrameworks('fiori', 'wcag');

const R = '/sap/opu/odata/sap/ZORDER_SRV';
const R4 = '/sap/opu/odata4/sap/zapi';
const EDMX = '<?xml version="1.0"?><edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx"><edmx:DataServices><Schema Namespace="ZORDER_SRV"/></edmx:DataServices></edmx:Edmx>';
const SERVICE_DOC = JSON.stringify({ d: { EntitySets: ['OrderSet', 'CustomerSet', 'UserSet'] } });
const FAKE = { email: 'fiori.fake1@example.invalid', phone: '555-0142', password: 'Fake-Passw0rd-Value', tx: 'TXN-FAKE-0123456789', component: 'FAKECOMP-ZZ' };
const TOKEN = 'abc123'; // deliberately short and identical for every visitor
const GOOD_TOKEN = 'Xk3-9fQz_1LmN7pRtUvW';
const MARK = "{ 'x-fixture-page': '1' }";

const json = (res: ServerResponse, body: unknown, status = 200, headers: Record<string, string> = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const css = '<style>body{font-family:sans-serif;margin:16px}</style>';
const page = (head: string, body: string, script: string, bodyAttrs = '') =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Orders</title>${css}${head}</head><body ${bodyAttrs}><main id="m"><h1>Orders</h1>${body}</main><script>${script}</script></body></html>`;
const runtime = (version: string, extra = '') => `window.sap = { ui: { version: '${version}', getCore: function () { return { getUIDirty: function () { return false; } }; } }${extra} };`;
const STUB_JS: Handler = (_q, res) => { res.writeHead(200, { 'content-type': 'application/javascript' }); res.end('/* ui5 bootstrap stub */'); };
const BOOT = (q = '', attrs = '') => `<script id="sap-ui-bootstrap" src="/resources/sap-ui-core.js${q}" data-sap-ui-theme="sap_horizon" ${attrs}></script>`;
const nonPass = (r: ScanResult, category = 'fiori') => r.findings.filter((f) => f.category === category && f.severity !== 'pass').map((f) => `${f.id}:${f.severity}`).sort();
const text = (r: ScanResult) => JSON.stringify(r.findings);
const allPostsAreFromPage = (hits: { method: string; headers: Record<string, unknown> }[]) => hits.filter((h) => !['GET', 'HEAD'].includes(h.method)).every((h) => h.headers['x-fixture-page'] === '1');

// ── The hardened app: authentication everywhere, labelled controls, hardened cookies ──────────────────────────

const hardened = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, page(BOOT(), `<div data-sap-ui="__view0">
      <button class="sapMBtn sapMBtnBase" id="__button1" aria-label="Delete order" style="width:32px;height:32px"><span class="sapUiIcon sapMBtnIcon" style="display:inline-block;width:16px;height:16px"></span></button>
      <div class="sapMList sapMListTbl" id="__table1"><table class="sapMListTbl" aria-label="Open orders"><thead><tr><th>Order</th></tr></thead><tbody><tr><td>1</td></tr></tbody></table></div></div>`,
    `${runtime('1.136.1')} fetch('${R}/OrderSet', { headers: ${MARK} });`),
  { 'set-cookie': ['SAP_SESSIONID_ZEC_800=abc; Path=/; HttpOnly; SameSite=Lax', 'sap-usercontext=sap-client=800; Path=/; SameSite=Lax'], 'cache-control': 'no-store' }),
  '/resources/sap-ui-core.js': STUB_JS,
  [`${R}/OrderSet`]: (_q, res) => json(res, { error: { message: 'Unauthorized' } }, 401, { 'www-authenticate': 'Basic realm="SAP"' }),
  [`${R}/$metadata`]: (_q, res) => json(res, { error: 'Unauthorized' }, 401),
  [`${R}/`]: (_q, res) => json(res, { error: 'Unauthorized' }, 401),
});

// ── The vulnerable app: every Fiori finding has a trigger here ────────────────────────────────────────────────

const vulnerable = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, page(BOOT('?sap-ui-debug=true', 'data-sap-ui-xx-componentpreload="off"'), `<div data-sap-ui="__xmlview0">
      <button class="sapMBtn sapMBtnBase" id="__button3" style="width:32px;height:32px"><span class="sapUiIcon sapMBtnIcon" style="display:inline-block;width:16px;height:16px"></span></button>
      <div class="sapMList sapMListTbl" id="__table0"><table class="sapMListTbl"><thead><tr><th>Order</th></tr></thead><tbody><tr><td>1</td></tr></tbody></table></div>
      <div data-sap-ui="__html0"><img src="x" alt="" onerror="void 0"></div></div>
      <div id="sap-ui-blocklayer-popup" class="sapUiBLy" style="position:fixed;top:0;left:0;width:100%;height:100%;display:block;background:rgba(0,0,0,.15)"></div>`,
    `${runtime('1.71.60')}
    var H = ${MARK};
    fetch('${R}/', { headers: H });
    fetch('${R}/$metadata', { headers: H });
    fetch('${R}/CustomerSet', { headers: H });
    fetch('${R}/UserSet', { headers: H });
    fetch("${R}/OrderSet('X999')", { headers: H });
    fetch('${R}/OrderSet', { headers: Object.assign({ 'x-csrf-token': 'Fetch' }, H) }).then(function () {
      fetch('${R}/OrderSet', { method: 'POST', headers: Object.assign({ 'x-csrf-token': 'Fetch', 'content-type': 'application/json' }, H), body: '{"Id":"1"}' });
    });
    fetch('${R}/$batch', { method: 'POST', headers: Object.assign({ 'x-csrf-token': 'Fetch', 'content-type': 'multipart/mixed; boundary=batch_1' }, H), body: '--batch_1--' });
    fetch('/resources/sap/ui/core/library-dbg.js', { headers: H });`),
  { 'set-cookie': ['SAP_SESSIONID_ZEC_800=abc; Path=/', 'sap-usercontext=sap-client=800; Path=/'] }),
  '/resources/sap-ui-core.js': STUB_JS,
  '/resources/sap/ui/core/library-dbg.js': STUB_JS,
  [`${R}/`]: (_q, res) => json(res, SERVICE_DOC),
  [`${R}/$metadata`]: (_q, res) => { res.writeHead(200, { 'content-type': 'application/xml' }); res.end(EDMX); },
  [`${R}/CustomerSet`]: (_q, res) => json(res, { d: { results: [{ __metadata: {}, Id: '1', Email: FAKE.email, Telephone: FAKE.phone, Name: 'Fake One' }, { Id: '2', Email: 'fiori.fake2@example.invalid' }] } }),
  [`${R}/UserSet`]: (_q, res) => json(res, { d: { results: [{ Id: '1', Password: FAKE.password }] } }),
  [`${R}/OrderSet('X999')`]: (_q, res) => json(res, { error: { code: 'SY/530', message: { value: 'Backend failure on erp01.corp for sap-client=800' }, innererror: { application: { component_id: FAKE.component, service_id: 'ZORDER_SRV' }, transactionid: FAKE.tx, errordetails: [] } } }, 500),
  [`${R}/OrderSet`]: (q, res) => {
    if (q.method === 'POST') return json(res, { d: { Id: '1' } }, 201);
    json(res, { d: { results: [] } }, 200, { 'x-csrf-token': TOKEN });
  },
  [`${R}/$batch`]: (_q, res) => {
    res.writeHead(200, { 'content-type': 'multipart/mixed; boundary=batch_1', 'x-csrf-token': TOKEN });
    res.end('--batch_1\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\nHTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n{"error":{"message":{"value":"ABAP runtime error CX_SY_ZERODIVIDE in ZCL_ORDER=>CALC"}}}\r\n--batch_1--\r\n');
  },
});

// ── The launchpad ────────────────────────────────────────────────────────────────────────────────────────────

const LAUNCHPAD = '/sap/bc/ui5_ui5/ui2/ushell/shells/abap/FioriLaunchpad.html';
const launchpad = (): Record<string, Handler> => ({
  [LAUNCHPAD]: (q, res) => {
    const safe = (q.url ?? '').includes('safe=1');
    html(res, page(BOOT(), '<p>Launchpad</p>', `${runtime('1.120.5', ', ushell: { Container: {} }')}`),
      { ...(safe ? { 'cache-control': 'no-store' } : {}), 'set-cookie': `MYSAPSSO2=abc; Path=/${safe ? '; HttpOnly; SameSite=Lax' : ''}` });
  },
  '/resources/sap-ui-core.js': STUB_JS,
});

// ── OData V4 ─────────────────────────────────────────────────────────────────────────────────────────────────

const v4 = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, page(BOOT(), '<p>Orders V4</p>', `${runtime('1.120.2')} var H = ${MARK};
    fetch('${R4}/$metadata', { headers: H }); fetch('${R4}/', { headers: H }); fetch('${R4}/Orders', { headers: H });`)),
  '/resources/sap-ui-core.js': STUB_JS,
  [`${R4}/$metadata`]: (_q, res) => { res.writeHead(200, { 'content-type': 'application/xml' }); res.end('<edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx"><edmx:DataServices><Schema Namespace="zapi"/></edmx:DataServices></edmx:Edmx>'); },
  [`${R4}/`]: (_q, res) => json(res, { '@odata.context': '$metadata', value: [{ name: 'Orders', kind: 'EntitySet', url: 'Orders' }] }),
  [`${R4}/Orders`]: (_q, res) => json(res, { '@odata.context': '$metadata#Orders', value: [{ ID: 1, SmtpAddr: FAKE.email, Status: 'open' }] }),
});

// ── Readiness: a slow OData call and a stalled one ───────────────────────────────────────────────────────────

/** OData only: no spinner at all, so only the pending-request wait can hold the scan for the view. */
const slowApp = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, page(BOOT(), '<div id="view" data-sap-ui="__view0"></div>',
    `${runtime('1.120.5')} fetch('/sap/opu/odata/sap/ZSLOW_SRV/Items', { headers: ${MARK} }).then(function (r) { return r.json(); }).then(function () {
      document.getElementById('view').innerHTML = '<img id="late" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7">';
    });`)),
  '/resources/sap-ui-core.js': STUB_JS,
  '/sap/opu/odata/sap/ZSLOW_SRV/Items': (_q, res) => { setTimeout(() => json(res, { d: { results: [] } }, 200, { 'x-csrf-token': GOOD_TOKEN }), 2_200); },
});
/** A UI5 busy indicator only: no OData, so only the DOM wait can hold the scan for the view. */
const spinnerApp = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, page(BOOT(), '<div id="busy" class="sapUiBusy" style="width:40px;height:40px;display:block"></div><div id="view" data-sap-ui="__view0"></div>',
    `${runtime('1.120.5')} setTimeout(function () { document.getElementById('busy').remove();
      document.getElementById('view').innerHTML = '<img id="late" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7">'; }, 5000);`)),
  '/resources/sap-ui-core.js': STUB_JS,
});
const stalledApp = (): Record<string, Handler> => ({
  '/': (_q, res) => html(res, page(BOOT(), '<p>Stalled</p>', `${runtime('1.120.5')} fetch('/sap/opu/odata/sap/ZHANG_SRV/Never', { headers: ${MARK} }); fetch('/sap/opu/odata/sap/ZHANG_SRV/Partial', { headers: ${MARK} });`)),
  '/resources/sap-ui-core.js': STUB_JS,
  '/sap/opu/odata/sap/ZHANG_SRV/Never': () => { /* never answers, not even headers */ },
  '/sap/opu/odata/sap/ZHANG_SRV/Partial': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{"d":{"results":['); }, // headers, then the body never ends
});

// ── Detection: one signal at a time ──────────────────────────────────────────────────────────────────────────

const signalPage = (name: string, head: string, bodyAttrs: string, script: string): [string, Record<string, Handler>] => [name, {
  '/': (_q, res) => html(res, page(head, '<p>x</p>', script, bodyAttrs)),
  '/resources/sap-ui-core.js': STUB_JS,
}];
const SIGNALS: [string, Record<string, Handler>][] = [
  signalPage('sap.ui.getCore()', '', '', "window.sap = { ui: { getCore: function () { return {}; } } };"),
  signalPage('sap.ui.version', '', '', "window.sap = { ui: { version: '1.120.5' } };"),
  // type=text/plain: the tag is in the DOM but the browser never requests it, so only the markup identifies UI5.
  signalPage('sap-ui-core.js script tag', '<script type="text/plain" src="/resources/sap-ui-core.js"></script>', '', ''),
  signalPage('data-sap-ui-* attribute', '', 'data-sap-ui-theme="sap_horizon"', ''),
  signalPage('sap.ushell.Container', '', '', "window.sap = { ushell: { Container: {} } };"),
];

const scenarios: Scenario[] = [
  {
    name: 'framework-named',
    describe: 'SAP checks run only when fiori is named; otherwise a warning says so, and a switched-off check is listed',
    async run(r) {
      const web = (await scanRoutes(hardened(), '/', { framework: 'web' })).result;
      r.has(web, 'scan/framework-not-named', 'warning', 'for a UI5 app scanned as web');
      r.check('no SAP check ran', !web.findings.some((f) => f.category === 'fiori'), 'fiori findings on a web scan', ['feature:framework-flag']);
      const off = (await scanRoutes(hardened(), '/', { disabledChecks: ['fiori-hygiene', 'headers'] })).result;
      r.has(off, 'scan/checks-off', 'info');
      r.check('the switched-off check did not run', !off.findings.some((f) => f.category === 'fiori'), 'fiori findings although switched off');
      r.check('a switched-off basic check did not run either', !off.findings.some((f) => f.category === 'headers'), 'header findings although switched off');
    },
  },
  {
    name: 'hardened',
    describe: 'a protected, labelled, hardened UI5 app has no Fiori findings',
    async run(r) {
      const { result, fixture } = await scanRoutes(hardened(), '/');
      r.has(result, 'fiori/ok', 'pass', 'for a hardened app');
      r.equal('no Fiori warnings or errors', nonPass(result), []);
      r.check('Bydor sent only GETs itself', allPostsAreFromPage(fixture.hits), JSON.stringify(fixture.hits.filter((h) => h.method !== 'GET').map((h) => h.method + h.url)), ['feature:read-only']);
      r.check('anonymous probes were GETs for metadata and the service document', fixture.hits.some((h) => h.url === `${R}/$metadata`) && fixture.hits.some((h) => h.url === `${R}/`), 'probes missing');
    },
  },
  ...SIGNALS.map(([name, routes]): Scenario => ({
    name: `detect-${name.replace(/[^a-z]+/gi, '-').replace(/^-|-$/g, '').toLowerCase()}`,
    describe: `UI5 is detected from ${name} alone`,
    async run(r) {
      const { result } = await scanRoutes(routes, '/');
      r.check(`${name} activates the Fiori module (fiori/ok or a finding)`, result.findings.some((f) => f.category === 'fiori'), `no fiori category in ${[...new Set(result.findings.map((f) => f.id))].join(',')}`, ['feature:ui5-detection']);
    },
  })),
  {
    name: 'detect-none',
    describe: 'a non-SAP page stays dormant: no Fiori findings, no OData probes',
    async run(r) {
      const { result, fixture } = await scanRoutes({ '/': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Shop</title></head><body><main><h1>Shop</h1></main></body></html>') }, '/', { framework: 'web' });
      r.equal('no Fiori findings on a plain page', result.findings.filter((f) => f.category === 'fiori').length, 0);
      r.lacks(result, 'scan/framework-not-named', 'for a plain page');
      r.check('no OData URL was requested', !fixture.hits.some((h) => /\/sap\/opu\/odata|\$metadata/.test(h.url)), 'an OData probe was sent');
    },
  },
  {
    name: 'vulnerable-v2',
    describe: 'every Fiori finding fires on the vulnerable V2 app, with no values leaked',
    async run(r) {
      const { result, fixture } = await scanRoutes(vulnerable(), '/');
      const f = result.findings;
      r.has(f, 'fiori/unsafe-html-control', 'critical', '(onerror handler in a UI5 control)');
      r.check('metadata exposure reported', f.some((x) => x.id === 'fiori/odata-csrf-or-exposure' && /\$metadata is readable/.test(x.title)), 'missing', ['fiori/odata-csrf-or-exposure']);
      r.check('service document exposure reported', f.some((x) => x.id === 'fiori/odata-csrf-or-exposure' && /service document/.test(x.title)), 'missing');
      r.check('landscape leak (sap-client, internal host) reported', f.some((x) => x.id === 'fiori/odata-csrf-or-exposure' && /internal SAP details/.test(x.title)), 'missing');
      r.check('unprotected change request reported (POST with only "Fetch")', f.some((x) => x.id === 'fiori/odata-csrf-or-exposure' && x.severity === 'critical'), 'missing');
      r.has(f, 'fiori/odata-batch-error', 'critical');
      r.has(f, 'fiori/odata-verbose-error', 'warning');
      const rows = f.find((x) => x.id === 'fiori/odata-anonymous-data' && x.severity === 'critical');
      r.check('anonymous rows with a password field are critical', !!rows, `got ${f.filter((x) => x.id === 'fiori/odata-anonymous-data').map((x) => x.severity)}`, rows ? ['fiori/odata-anonymous-data'] : []);
      r.match('the personal fields are named, with row counts', rows?.detail ?? '', /CustomerSet \(2 rows\)/);
      r.match('Email and Telephone named as personal fields', rows?.detail ?? '', /personal fields: .*Email/);
      const weak = r.has(f, 'fiori/csrf-weak', 'warning');
      r.match('the token is reported as too short', weak?.detail ?? '', /shorter than 16/);
      if (!r.fast) r.match('and as identical in two separate sessions', weak?.detail ?? '', /identical in two separate sessions/); // needs the desktop and mobile sessions to compare
      r.match('verbose errors name the gateway transaction id and application component', f.find((x) => x.id === 'fiori/odata-verbose-error')?.detail ?? '', /application component[\s\S]*transaction id|transaction id[\s\S]*application component/);
      const dbg = r.has(f, 'fiori/debug-mode', 'warning');
      r.match('debug mode lists the URL parameter and the loaded -dbg sources', dbg?.detail ?? '', /sap-ui-debug[\s\S]*-dbg\.js/);
      r.match('switched-off component preload is mentioned', dbg?.detail ?? '', /componentPreload/);
      r.has(f, 'fiori/outdated-ui5', 'warning');
      const ck = r.has(f, 'fiori/session-cookie-flags', 'warning');
      r.match('SAP_SESSIONID is named for HttpOnly', ck?.detail ?? '', /without HttpOnly: SAP_SESSIONID_ZEC_800/);
      r.excludes('sap-usercontext is not faulted for HttpOnly (scripts read it by design)', ck?.detail ?? '', /HttpOnly: [^;]*sap-usercontext/);
      r.match('sap-usercontext is faulted for SameSite', ck?.detail ?? '', /SameSite: [^;]*sap-usercontext/);
      r.has(f, 'fiori/icon-button-no-label', 'warning');
      r.has(f, 'fiori/table-no-label', 'warning');
      r.has(f, 'fiori/stuck-blocklayer', 'warning');
      r.has(f, 'fiori/not-settled', 'info');
      r.lacks(f, 'fiori/ok', 'when there are findings');
      const out = text(result);
      for (const [k, v] of Object.entries(FAKE)) r.excludes(`${k} value is never in a finding`, out, v, ['feature:redaction']);
      r.excludes('the CSRF token is never in a finding', out, TOKEN);
      r.excludes('the sap-client number is masked in details', out, /sap-client=800/);
      r.check('Bydor itself sent no POST, PUT, PATCH or DELETE', allPostsAreFromPage(fixture.hits), JSON.stringify(fixture.hits.filter((h) => h.method !== 'GET' && h.headers['x-fixture-page'] !== '1').map((h) => h.method + h.url)), ['feature:read-only']);

      // Reports: Markdown, HTML and JSON all carry the Fiori findings and none carries a value.
      const md = renderMarkdown(result, 'critical');
      const htmlReport = generateHtmlReport(result, result.targetUrl, 'critical');
      const payload = JSON.stringify(buildJsonPayload(result, 'critical'));
      for (const [name, body] of [['Markdown', md], ['HTML', htmlReport], ['JSON payload', payload]] as const) {
        r.match(`${name} lists Fiori findings`, body, /fiori\/odata-anonymous-data/, [`feature:report-${name === 'JSON payload' ? 'json' : name.toLowerCase()}`]);
        r.excludes(`${name} has no personal values`, body, FAKE.email);
        r.excludes(`${name} has no password value`, body, FAKE.password);
      }
    },
  },
  {
    name: 'v4',
    describe: 'an anonymous OData V4 service: metadata, service document and rows',
    async run(r) {
      const { result } = await scanRoutes(v4(), '/');
      r.check('V4 metadata exposure', result.findings.some((f) => f.id === 'fiori/odata-csrf-or-exposure' && /\$metadata/.test(f.title)), 'missing');
      r.check('V4 service document exposure', result.findings.some((f) => /service document/.test(f.title)), 'missing');
      const rows = r.has(result, 'fiori/odata-anonymous-data', 'warning', '(SmtpAddr is personal)');
      r.match('V4 rows counted by entity set', rows?.detail ?? '', /Orders \(1 row\)/);
      r.excludes('no email in the report', text(result), FAKE.email);
    },
  },
  {
    name: 'launchpad',
    describe: 'the Fiori Launchpad shell: Cache-Control and session cookie hygiene',
    async run(r) {
      const bad = (await scanRoutes(launchpad(), LAUNCHPAD)).result;
      const f = r.has(bad, 'fiori/session-cache-hygiene', 'warning');
      r.match('missing no-store reported', f?.detail ?? '', /no-store/);
      r.match('missing HttpOnly reported for MYSAPSSO2', f?.detail ?? '', /MYSAPSSO2/);
      r.has(bad, 'fiori/session-cookie-flags', 'info', '(SameSite only, the shell check covers HttpOnly)');
      const good = (await scanRoutes(launchpad(), `${LAUNCHPAD}?safe=1`)).result;
      r.equal('a hardened launchpad has no Fiori findings', nonPass(good), []);
    },
  },
  {
    name: 'readiness',
    slow: true,
    describe: 'a slow OData call is awaited so the view is judged after it renders; a never-answered call cannot stall the scan',
    async run(r) {
      const slow = (await scanRoutes(slowApp(), '/')).result;
      r.check('the view rendered after the 2s call was scanned (late image seen by WCAG)', slow.findings.some((f) => f.category === 'a11y' && /image-alt|alt/.test(`${f.title} ${f.detail} ${f.remediation}`)), 'axe did not see the late-rendered image', ['feature:ui5-readiness']);
      r.lacks(slow, 'fiori/not-settled', 'when the slow call completes');
      const spin = (await scanRoutes(spinnerApp(), '/')).result;
      r.check('a .sapUiBusy indicator is awaited: the late image was scanned', spin.findings.some((f) => f.category === 'a11y' && /image-alt|alt/.test(`${f.title} ${f.detail} ${f.remediation}`)), 'axe ran before the busy indicator cleared', ['feature:ui5-readiness']);

      const t0 = Date.now();
      const stalled = (await scanRoutes(stalledApp(), '/')).result;
      const took = Date.now() - t0;
      r.check(`a never-ending OData response did not stall the scan (${(took / 1000).toFixed(0)}s)`, took < 90_000, `took ${took}ms`, ['feature:stalled-request-guard']);
      const ns = r.has(stalled, 'fiori/not-settled', 'info', 'for the stalled call');
      r.match('the unanswered OData requests are named in the finding', ns?.detail ?? '', /OData request\(s\) had not answered/);
      r.check('no check crashed', !stalled.findings.some((f) => /check-error/.test(f.id)), 'check-error present');
    },
  },
  {
    name: 'edge-cases',
    describe: 'thresholds and boundaries: version bands, low-variety CSRF token, a small overlay, rows that arrive only inside $batch',
    async run(r) {
      const E = '/sap/opu/odata/sap/ZEDGE_SRV';
      const app = (version: string, body: string, script: string, handlers: Record<string, Handler> = {}): Record<string, Handler> => ({
        '/': (_q, res) => html(res, page(BOOT(), body, `${runtime(version)} ${script}`)),
        '/resources/sap-ui-core.js': STUB_JS,
        ...handlers,
      });
      // Version bands
      const band = async (v: string) => nonPass((await scanRoutes(app(v, '', ''), '/')).result).filter((x) => x.startsWith('fiori/outdated-ui5'));
      r.equal('1.84 is out of maintenance (warning)', await band('1.84.30'), ['fiori/outdated-ui5:warning']);
      r.equal('1.100 is due for review (info)', await band('1.100.3'), ['fiori/outdated-ui5:info']);
      r.equal('1.120 is current (nothing)', await band('1.120.5'), []);
      r.equal('ui5VersionStatus agrees', [ui5VersionStatus('1.95.9'), ui5VersionStatus('1.96.0'), ui5VersionStatus('1.107.9'), ui5VersionStatus('1.108.0'), ui5VersionStatus('x')], ['old', 'review', 'review', 'ok', undefined]);
      // CSRF token variety: long enough, but only two distinct characters
      const lowVariety = app('1.120.5', '', `fetch('${E}/Things', { headers: { 'x-csrf-token': 'Fetch', 'x-fixture-page': '1' } });`, {
        [`${E}/Things`]: (_q, res) => json(res, { d: { results: [] } }, 200, { 'x-csrf-token': 'abababababababababab' }),
      });
      const weak = (await scanRoutes(lowVariety, '/')).result.findings.find((f) => f.id === 'fiori/csrf-weak');
      r.check('a 20-character token with two distinct characters is weak', !!weak && /distinct/.test(weak.detail) && !/shorter than 16/.test(weak.detail), weak?.detail ?? 'not reported', ['fiori/csrf-weak']);
      r.excludes('and the token is not printed', JSON.stringify(weak), 'abababab');
      r.equal('weakTokenReasons: strong token', weakTokenReasons('Zq3vK9xT1mWb7LcR2YdH'), []);
      // A small block layer (a spinner chip, not a page cover) is not "stuck"
      const small = app('1.120.5', '<div id="sap-ui-blocklayer-popup" class="sapUiBLy" style="position:fixed;top:0;left:0;width:60px;height:40px;display:block"></div>', '');
      r.lacks((await scanRoutes(small, '/')).result, 'fiori/stuck-blocklayer', 'for a 60x40 overlay');
      // Rows that exist only inside a $batch response
      const batch = app('1.120.5', '', `fetch('${E}/$batch', { method: 'POST', headers: { 'x-csrf-token': 'Zq3vK9xT1mWb7LcR2YdH', 'content-type': 'multipart/mixed; boundary=b1', 'x-fixture-page': '1' }, body: '--b1--' });`, {
        [`${E}/$batch`]: (_q, res) => {
          res.writeHead(200, { 'content-type': 'multipart/mixed; boundary=b1' });
          res.end(`--b1\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"d":{"results":[{"Id":"1","Email":"${FAKE.email}"}]}}\r\n--b1--\r\n`);
        },
      });
      const viaBatch = (await scanRoutes(batch, '/')).result;
      r.has(viaBatch, 'fiori/odata-anonymous-data', 'warning', '(personal rows seen only in a $batch part)');
      r.excludes('the email inside the batch is not printed', JSON.stringify(viaBatch.findings), FAKE.email);
    },
  },
  {
    name: 'consistency',
    describe: 'repeated scans of the vulnerable app agree (no flaky detection)',
    async run(r) {
      const runs = await Promise.all([1, 2].map(() => scanRoutes(vulnerable(), '/')));
      r.equal('identical finding sets', nonPass(runs[0].result), nonPass(runs[1].result));
    },
  },
];

async function live(url: string): Promise<Scenario[]> {
  return [{
    name: 'live',
    describe: `read-only scan of ${new URL(url).host}`,
    async run(r) {
      const result = await scan(url, { frameworks: ['fiori'] });
      r.check('the scan completed without a crashed check', !result.findings.some((f) => /check-error|scan\/failed/.test(f.id)), 'check-error or scan/failed present');
      console.log(`    Fiori findings: ${nonPass(result).join(', ') || '(none)'}`);
      console.log(renderMarkdown(result, 'none').split('\n').filter((l) => /Fiori/.test(l)).map((l) => `    ${l.slice(0, 200)}`).join('\n'));
    },
  }];
}

main(async () => {
  const argv = process.argv.slice(2);
  const liveUrl = argv.indexOf('--live') >= 0 ? argv[argv.indexOf('--live') + 1] : undefined;
  if (argv.includes('--live') && !/^https?:\/\//i.test(liveUrl ?? '')) { console.error('--live needs an http(s) URL of a system you own.'); return 2; }
  return runSuite('fiori', liveUrl ? await live(liveUrl) : scenarios, argv);
});
