import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkFioriHygiene, hasStackTrace, internalLeaks, isODataUrl, parseODataBatch, scanControllerSource, serviceRoot } from '../src/checks/fiori-hygiene';
import type { CapturedResponse, Finding, ProbeResult, Ui5State, Visit } from '../src/types';
import { fakeContext, ids } from './helpers';

const ORIGIN = 'https://erp.test';
const ODATA = `${ORIGIN}/sap/opu/odata/sap/ZORDER_SRV`;
const EDMX = '<?xml version="1.0"?><edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx"><edmx:DataServices><Schema Namespace="ZORDER_SRV"/></edmx:DataServices></edmx:Edmx>';
const UI5: Ui5State = { detected: true, version: '1.120.0', settled: true, waitedMs: 0 };

const res = (url: string, over: Partial<CapturedResponse> = {}): CapturedResponse => ({
  url, method: 'GET', status: 200, resourceType: 'fetch', contentType: 'application/json', headers: {}, setCookies: [], requestHeaders: {}, viewport: 'desktop', ...over,
});

const MIXED = (boundary: string, nl = '\r\n') => (parts: string[]) =>
  parts.map((p) => `--${boundary}${nl}${p}`).join(nl) + `${nl}--${boundary}--${nl}`;

const inner = (status: string, body: string, nl = '\r\n') =>
  `Content-Type: application/http${nl}Content-Transfer-Encoding: binary${nl}${nl}HTTP/1.1 ${status}${nl}Content-Type: application/json${nl}${nl}${body}`;

async function run(resources: CapturedResponse[], options: { probe?: (path: string) => Promise<ProbeResult | null>; visit?: Partial<Visit>; ui5?: Ui5State | undefined; unsafe?: unknown[] } = {}): Promise<Finding[]> {
  const probe = options.probe ?? (async () => null);
  return checkFioriHygiene(fakeContext(`${ORIGIN}/app`, { resources, ui5: 'ui5' in options ? options.ui5 : UI5, ...options.visit },
    { evaluate: () => options.unsafe ?? [], probe: (p, h, o) => probe(p, h as never, o as never) as never }));
}
const fiori = (f: Finding[]) => ids(f.filter((x) => x.category === 'fiori'));

test('fiori: OData url helpers', () => {
  for (const u of [`${ODATA}/OrderSet`, `${ODATA}/$metadata`, `${ORIGIN}/sap/opu/odata4/sap/api/srv/Orders`, `${ORIGIN}/odata/v4/Shop/$batch`, `${ORIGIN}/sap/opu/odata/IWFND/CATALOGSERVICE;v=2/ServiceCollection`]) assert.ok(isODataUrl(u), u);
  for (const u of [`${ORIGIN}/api/orders`, `${ORIGIN}/resources/sap-ui-core.js`, `${ORIGIN}/sap/bc/ping`, 'not a url']) assert.ok(!isODataUrl(u), u);
  assert.equal(serviceRoot(`${ODATA}/$metadata`), '/sap/opu/odata/sap/ZORDER_SRV');
  assert.equal(serviceRoot(`${ODATA}/$batch?sap-client=800`), '/sap/opu/odata/sap/ZORDER_SRV');
  assert.equal(serviceRoot(`${ODATA}/OrderSet('1')/Items`), '/sap/opu/odata/sap/ZORDER_SRV');
  assert.equal(serviceRoot(`${ORIGIN}/sap/opu/odata/ZCUSTOM_SRV/Things`), '/sap/opu/odata/ZCUSTOM_SRV');
  assert.equal(serviceRoot(`${ORIGIN}/odata/v4/Shop/$metadata`), '/odata/v4/Shop');
  assert.equal(serviceRoot(`${ORIGIN}/other`), undefined);
});

test('fiori: $batch parsing with change sets, CRLF and LF, quoted boundaries', () => {
  const body = MIXED('batch_1')([
    inner('200 OK', '{"d":{}}'),
    `Content-Type: multipart/mixed; boundary=changeset_1\r\n\r\n--changeset_1\r\n${inner('204 No Content', '')}\r\n--changeset_1\r\n${inner('500 Internal Server Error', '{"error":{"message":{"value":"boom"}}}')}\r\n--changeset_1--\r\n`,
  ]);
  const parts = parseODataBatch(body, 'multipart/mixed; boundary=batch_1');
  assert.deepEqual(parts.map((p) => [p.status, p.statusText]), [[200, 'OK'], [204, 'No Content'], [500, 'Internal Server Error']]);
  assert.match(parts[2].body, /boom/);
  const lf = parseODataBatch(MIXED('b', '\n')([inner('404 Not Found', '{}', '\n')]), 'multipart/mixed;boundary="b"');
  assert.deepEqual(lf.map((p) => p.status), [404]);
  const odd = parseODataBatch(MIXED('a.b+c')([inner('200 OK', 'x')]), 'multipart/mixed; boundary=a.b+c');
  assert.deepEqual(odd.map((p) => p.status), [200], 'regex characters in the boundary');
  // A boundary that prefixes another does not split it.
  const prefix = parseODataBatch(`--b\r\n${inner('200 OK', 'x')}\r\n--b1\r\n${inner('500 X', 'y')}\r\n--b--\r\n`, 'multipart/mixed; boundary=b');
  assert.deepEqual(prefix.map((p) => p.status), [200], '--b1 is not a delimiter for boundary b');
});

test('fiori: $batch parsing never throws or loops on garbage', () => {
  for (const [body, type] of [['', 'multipart/mixed; boundary=x'], ['--x\r\n', 'multipart/mixed; boundary=x'], ['no delimiters', 'multipart/mixed; boundary=x'], ['--x\r\n\r\n\r\n--x--', 'multipart/mixed; boundary=x'],
    ['--x\r\nContent-Type: application/http\r\n\r\nnot http\r\n--x--', 'multipart/mixed; boundary=x'], ['--x\r\n\r\nHTTP/1.1 abc\r\n--x--', 'multipart/mixed; boundary=x'], ['--x\r\n', 'multipart/mixed'], ['{"d":1}', 'application/json']] as const) {
    assert.deepEqual(parseODataBatch(body, type), []);
  }
  // Nested change sets are bounded.
  let nested = inner('500 Deep', 'x');
  for (let i = 0; i < 8; i++) nested = `Content-Type: multipart/mixed; boundary=n${i}\r\n\r\n--n${i}\r\n${nested}\r\n--n${i}--\r\n`;
  assert.ok(parseODataBatch(`--top\r\n${nested}\r\n--top--`, 'multipart/mixed; boundary=top').length <= 1);
  const t0 = Date.now();
  parseODataBatch(`--x\r\n${'a\r\n'.repeat(200_000)}`, 'multipart/mixed; boundary=x');
  assert.ok(Date.now() - t0 < 2_000);
});

test('fiori: stack traces and landscape leaks', () => {
  for (const t of ['Error at ZCL_ORDER=>GET(ZCL_ORDER.abap:12)', 'ABAP runtime error CX_SY_ZERODIVIDE', 'CX_SY_OPEN_SQL_DB', 'SAPSQL_ARRAY_INSERT_DUPREC', 'at com.sap.Foo.bar(Foo.java:88)', '/usr/sap/ERP/D00/work', 'Traceback (most recent call last):', 'callstack follows', 'stack trace:']) assert.ok(hasStackTrace(t), t);
  for (const t of ['Order 4711 not found', 'Entity set does not exist', '{"error":{"code":"005056A509B11EE1B9A8FEC11C21578E","message":{"value":"Not found"}}}', 'The stack is empty']) assert.ok(!hasStackTrace(t), t);
  assert.deepEqual(internalLeaks('failed: sap-client=800 on vhcalnplci.corp').sort(), ['SAP client number (sap-client)', 'internal hostname (*.corp)']);
  assert.deepEqual(internalLeaks('{"sap-client":"100"}'), ['SAP client number (sap-client)']);
  assert.deepEqual(internalLeaks('host s4h.dummy.nodomain refused'), ['internal hostname (*.nodomain)']);
  for (const t of ['example.com is public', 'sap-client header missing', 'client 800', 'see https://help.sap.com', 'email me@company.com']) assert.deepEqual(internalLeaks(t), [], t);
  const raw = internalLeaks('sap-client=800 vhcalnplci.corp').join(' ');
  assert.doesNotMatch(raw, /800|vhcalnplci/, 'the description never repeats the value');
});

test('fiori: unsafe code patterns in first-party controllers', () => {
  const ui5 = (body: string) => `sap.ui.define(["sap/ui/core/mvc/Controller"], function (C) { return C.extend("x", { onInit: function () { ${body} } }); });`;
  assert.deepEqual(scanControllerSource(ui5('this.byId("a").getDomRef().innerHTML = oData.name;')), ['innerHTML/outerHTML assigned from a non-literal value']);
  assert.deepEqual(scanControllerSource(ui5('el.innerHTML += "<b>" + user + "</b>";')), ['innerHTML/outerHTML assigned from a non-literal value']);
  assert.deepEqual(scanControllerSource(ui5('el.insertAdjacentHTML("beforeend", html);')), ['insertAdjacentHTML with a non-literal value']);
  assert.deepEqual(scanControllerSource(ui5('new HTML({ content: sTemplate + sUser });')), ['sap.ui.core.HTML with dynamic content and no sanitizeContent']);
  assert.deepEqual(scanControllerSource(ui5('new sap.ui.core.HTML({ content: s });')), ['sap.ui.core.HTML with dynamic content and no sanitizeContent']);
  // Safe.
  for (const body of ['el.innerHTML = "<b>static</b>";', "el.innerHTML = '';", 'el.textContent = oData.name;', 'new HTML({ content: s, sanitizeContent: true });', 'new HTML({ content: "<p>static</p>" });', 'el.insertAdjacentHTML("beforeend", "<i></i>");']) {
    assert.deepEqual(scanControllerSource(ui5(body)), [], body);
  }
  // Not UI5 code: not this check's business.
  assert.deepEqual(scanControllerSource('el.innerHTML = userInput;'), []);
});

test('fiori: dormant when the page is not UI5 (no probes, no page evaluation, no findings)', async () => {
  let probes = 0;
  let evaluations = 0;
  const ctx = fakeContext(`${ORIGIN}/app`, { resources: [res(`${ODATA}/$metadata`, { body: EDMX })], ui5: { detected: false, settled: true, waitedMs: 0 } },
    { probe: async () => { probes++; return null; }, evaluate: () => { evaluations++; return []; } });
  assert.deepEqual(await checkFioriHygiene(ctx), []);
  assert.deepEqual(await checkFioriHygiene(fakeContext(`${ORIGIN}/app`, { ui5: undefined })), []);
  assert.equal(probes + evaluations, 0);
});

test('fiori: change requests without a CSRF token', async () => {
  const w = (method: string, status: number, headers: Record<string, string> = {}) => res(`${ODATA}/OrderSet`, { method, status, requestHeaders: headers });
  for (const method of ['POST', 'PUT', 'PATCH', 'MERGE', 'DELETE', 'post']) {
    assert.deepEqual(fiori(await run([w(method, 204)])), ['fiori/odata-csrf-or-exposure:critical'], method);
  }
  assert.deepEqual(fiori(await run([w('POST', 200, { cookie: 'SAP_SESSIONID_X=1' })])), ['fiori/odata-csrf-or-exposure:critical']);
  assert.deepEqual(fiori(await run([w('POST', 200, { 'x-csrf-token': 'abc' })])), []);
  assert.deepEqual(fiori(await run([w('POST', 403)])), [], 'rejected by the server');
  assert.deepEqual(fiori(await run([w('POST', 500)])), [], 'failed request is not an accepted one');
  assert.deepEqual(fiori(await run([w('POST', 200, { authorization: 'Bearer x' })])), [], 'bearer-only calls are not CSRF-able');
  assert.deepEqual(fiori(await run([w('GET', 200)])), []);
  assert.deepEqual(fiori(await run([res(`${ORIGIN}/api/orders`, { method: 'POST', status: 200 })])), [], 'not OData');
  const batch = res(`${ODATA}/$batch`, { method: 'POST', status: 200, requestHeaders: {} });
  assert.deepEqual(fiori(await run([batch])), ['fiori/odata-csrf-or-exposure:critical']);
  const [f] = await run([w('POST', 204)]);
  assert.match(f.detail, /POST \/sap\/opu\/odata\/sap\/ZORDER_SRV\/OrderSet/);
  assert.match(f.detail, /only observed/);
});

test('fiori: $metadata exposure, observed or probed, and never a false alarm for protected services', async () => {
  const anonymous = res(`${ODATA}/$metadata`, { contentType: 'application/xml', body: EDMX });
  assert.deepEqual(fiori(await run([anonymous])), ['fiori/odata-csrf-or-exposure:warning']);
  assert.deepEqual(fiori(await run([{ ...anonymous, requestHeaders: { cookie: 'SAP_SESSIONID_X=1' } }])), [], 'seen with a session, protected when probed');
  assert.deepEqual(fiori(await run([{ ...anonymous, requestHeaders: { authorization: 'Basic x' } }])), []);
  assert.deepEqual(fiori(await run([{ ...anonymous, body: '<html>Please log in</html>' }])), [], 'a login page is not metadata');
  assert.deepEqual(fiori(await run([{ ...anonymous, status: 401 }])), []);

  const calls: string[] = [];
  const authed = res(`${ODATA}/OrderSet`, { requestHeaders: { cookie: 'S=1' } });
  const exposed = await run([authed], { probe: async (p) => { calls.push(p); return { url: p, status: 200, headers: {}, body: EDMX }; } });
  assert.deepEqual(fiori(exposed), ['fiori/odata-csrf-or-exposure:warning']);
  assert.deepEqual(calls, ['/sap/opu/odata/sap/ZORDER_SRV/$metadata', '/sap/opu/odata/sap/ZORDER_SRV/'], 'the metadata and the service document are probed, anonymously, and nothing else');
  assert.deepEqual(fiori(await run([authed], { probe: async (p) => ({ url: p, status: 401, headers: {}, body: '' }) })), []);
  assert.deepEqual(fiori(await run([authed], { probe: async (p) => ({ url: p, status: 200, headers: {}, body: '<html>login</html>' }) })), []);
  assert.deepEqual(fiori(await run([authed], { probe: async () => { throw new Error('other origin'); } })), []);

  const many = Array.from({ length: 12 }, (_, i) => res(`${ORIGIN}/sap/opu/odata/sap/Z${i}_SRV/Set`, { requestHeaders: { cookie: 'S=1' } }));
  const probed: string[] = [];
  await run(many, { probe: async (p) => { probed.push(p); return null; } });
  assert.equal(probed.length, 10, 'probe count is capped: at most 5 services, each probed for $metadata and the service document');
  const other = res('https://cdn.other.test/sap/opu/odata/sap/ZX_SRV/Set', { requestHeaders: { cookie: 'S=1' } });
  const none: string[] = [];
  await run([other], { probe: async (p) => { none.push(p); return null; } });
  assert.deepEqual(none, [], 'other origins are never probed');
});

test('fiori: error responses that reveal the SAP landscape, values never repeated', async () => {
  const body = 'Error in RFC to vhcalnplci.corp (sap-client=800)';
  const out = await run([res(`${ODATA}/OrderSet`, { status: 500, body, contentType: 'text/plain' })]);
  assert.deepEqual(fiori(out), ['fiori/odata-csrf-or-exposure:warning']);
  assert.match(out[0].detail, /SAP client number/);
  assert.match(out[0].detail, /internal hostname \(\*\.corp\)/);
  assert.doesNotMatch(JSON.stringify(out), /800|vhcalnplci/);
  assert.deepEqual(fiori(await run([res(`${ODATA}/OrderSet`, { status: 200, body })])), [], 'a success response is not an error leak');
  assert.deepEqual(fiori(await run([res(`${ODATA}/OrderSet`, { status: 404, body: 'Not found' })])), []);
  assert.deepEqual(fiori(await run([res(`${ODATA}/OrderSet`, { status: 403, body: '{"sap-client":"100"}' })])), ['fiori/odata-csrf-or-exposure:warning']);
});

test('fiori: a 200 $batch hiding a failed sub-request', async () => {
  const batch = (body: string, over: Partial<CapturedResponse> = {}) =>
    res(`${ODATA}/$batch`, { method: 'POST', requestHeaders: { 'x-csrf-token': 't' }, contentType: 'multipart/mixed; boundary=batch_9', body, ...over });
  const trace = '{"error":{"code":"X","message":{"lang":"en","value":"Division by zero at ZCL_ORDER=>GET(ZCL_ORDER.abap:12) sap-client=800 on vh1.corp"}}}';
  const failing = MIXED('batch_9')([inner('200 OK', '{}'), inner('500 Internal Server Error', trace)]);
  const out = await run([batch(failing)]);
  assert.deepEqual(fiori(out), ['fiori/odata-batch-error:critical', 'fiori/odata-csrf-or-exposure:warning'], 'the error also leaks landscape details');
  const f = out.find((x) => x.id === 'fiori/odata-batch-error')!;
  assert.match(f.detail, /1 of 2 sub-request\(s\)/);
  assert.match(f.detail, /500 Internal Server Error/);
  assert.match(f.detail, /stack trace/);
  assert.match(f.detail, /sap-client=\*\*\*/);
  assert.doesNotMatch(JSON.stringify(out), /sap-client=800|vh1\.corp/);

  assert.deepEqual(fiori(await run([batch(MIXED('batch_9')([inner('200 OK', '{}'), inner('201 Created', '{}')]))])), []);
  assert.deepEqual(fiori(await run([batch(MIXED('batch_9')([inner('404 Not Found', '{"error":{"message":{"value":"missing"}}}')]))])), [], 'a plain 4xx is not hidden-failure noise');
  assert.deepEqual(fiori(await run([batch(MIXED('batch_9')([inner('200 OK', 'ABAP runtime error CX_SY_ZERODIVIDE')]))])), ['fiori/odata-batch-error:critical']);
  assert.deepEqual(fiori(await run([batch(failing, { status: 500 })])), ['fiori/odata-csrf-or-exposure:warning'], 'an honest outer 500 is no hidden batch error (the layout check reports it), but its leaks still count');
  assert.deepEqual(fiori(await run([batch(failing, { contentType: 'application/json' })])), []);
  assert.deepEqual(fiori(await run([batch(failing, { body: undefined })])), []);
  const nested = MIXED('batch_9')([`Content-Type: multipart/mixed; boundary=cs\r\n\r\n--cs\r\n${inner('500 Boom', '{}')}\r\n--cs--\r\n`]);
  assert.deepEqual(fiori(await run([batch(nested)])), ['fiori/odata-batch-error:critical']);
});

test('fiori: launchpad cache and session cookie hygiene', async () => {
  const shell = (over: Partial<Visit> = {}) => ({ url: `${ORIGIN}/sap/bc/ui5_ui5/ui2/ushell/shells/abap/FioriLaunchpad.html`, ...over });
  const a = await run([], { visit: shell({ mainHeaders: {}, mainSetCookies: ['SAP_SESSIONID_ERP_800=abc; Path=/; HttpOnly'] }) });
  assert.deepEqual(fiori(a), ['fiori/session-cache-hygiene:warning', 'fiori/session-cookie-flags:info'], 'SameSite is reported separately, as info');
  assert.match(a[0].detail, /no `Cache-Control: no-store`/);
  assert.match(a[0].detail, /without Secure: SAP_SESSIONID_ERP_800/);
  assert.doesNotMatch(a[0].detail, /HttpOnly/);
  const b = await run([], { visit: shell({ mainHeaders: { 'cache-control': 'private, no-cache, no-store' }, mainSetCookies: ['MYSAPSSO2=x; Path=/; Secure'] }) });
  assert.match(b[0].detail, /without HttpOnly: MYSAPSSO2/);
  assert.doesNotMatch(b[0].detail, /Cache-Control|without Secure/);
  assert.deepEqual(fiori(await run([], { visit: shell({ mainHeaders: { 'cache-control': 'no-store' }, mainSetCookies: ['SAP_SESSIONID_ERP_800=abc; Path=/; HttpOnly; Secure; SameSite=Lax', 'theme=dark; Path=/', 'sap-usercontext=sap-client=800; Secure; SameSite=Lax'] }) })), []);
  // Loopback http: Secure cannot be required, HttpOnly still can.
  const local = await run([], { visit: { url: 'http://127.0.0.1:8080/sap/bc/ui5_ui5/ui2/ushell/shells/abap/FioriLaunchpad.html', mainHeaders: { 'cache-control': 'no-store' }, mainSetCookies: ['SAP_SESSIONID_X=1; HttpOnly; SameSite=Lax'] } });
  assert.deepEqual(fiori(local), []);
  // Cookies set by same-site XHRs count; third-party ones do not.
  const xhr = await run([res(`${ORIGIN}/sap/opu/odata/sap/A_SRV/Set`, { setCookies: ['SAP_SESSIONID_Y=1; Path=/'] }), res('https://other.test/x', { setCookies: ['SESSION=1'] })],
    { visit: shell({ mainHeaders: { 'cache-control': 'no-store' } }) });
  assert.match(xhr[0].detail, /SAP_SESSIONID_Y/);
  assert.doesNotMatch(xhr[0].detail, /SESSION=|other/);
  // Shell recognised from the page body; ordinary UI5 apps are not shell pages.
  const bodyShell = res(`${ORIGIN}/app`, { resourceType: 'document', contentType: 'text/html', body: '<script>window["sap-ushell-config"]={}</script>' });
  assert.deepEqual(fiori(await run([bodyShell], { visit: { url: `${ORIGIN}/app`, mainHeaders: {} } })), ['fiori/session-cache-hygiene:warning']);
  assert.deepEqual(fiori(await run([], { visit: { url: `${ORIGIN}/app`, mainHeaders: {}, mainSetCookies: ['SAP_SESSIONID_X=1'] } })), ['fiori/session-cookie-flags:warning'], 'an ordinary UI5 app is held to the same session cookie rules');
});

test('fiori: unsafe controls from the rendered DOM and an unsettled page are reported', async () => {
  const out = await run([], { unsafe: [{ id: '__html0', reasons: ['inline <script>', 'onerror= handler'] }] });
  assert.deepEqual(fiori(out), ['fiori/unsafe-html-control:critical']);
  assert.match(out[0].detail, /`__html0` \(inline <script>, onerror= handler\)/);
  const busy = await run([], { ui5: { ...UI5, settled: false } });
  assert.deepEqual(busy.map((f) => [f.id, f.severity]), [['fiori/not-settled', 'info']]);
  const clean = await run([]);
  assert.deepEqual(clean.map((f) => [f.id, f.severity]), [['fiori/ok', 'pass']]);
  assert.match(clean[0].detail, /1\.120\.0/);
});

test('fiori: first-party controller code is scanned, UI5 library code is not', async () => {
  const code = 'sap.ui.define([], function () { return { render: function (el, v) { el.innerHTML = v; } }; });';
  const out = await run([res(`${ORIGIN}/controller/Main.controller.js`, { resourceType: 'script', body: code })]);
  assert.deepEqual(fiori(out), ['fiori/unsafe-html-control:warning']);
  assert.match(out[0].detail, /\/controller\/Main\.controller\.js: innerHTML/);
  assert.deepEqual(fiori(await run([res(`${ORIGIN}/resources/sap/ui/core/Core.js`, { resourceType: 'script', body: code })])), []);
  assert.deepEqual(fiori(await run([res(`${ORIGIN}/sap-ui-core.js`, { resourceType: 'script', body: code })])), []);
  assert.deepEqual(fiori(await run([res('https://cdn.other.test/Main.controller.js', { resourceType: 'script', body: code })])), []);
});
