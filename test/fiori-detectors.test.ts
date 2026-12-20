/** Unit tests for the Fiori detectors added after the first release: anonymous rows, service documents, innererror, CSRF tokens, debug mode, versions, cookies and rendered-DOM accessibility. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkFioriHygiene, hasUsableToken, innererrorKinds, odataRows, sapPiiFieldNames, ui5VersionStatus, weakTokenReasons } from '../src/checks/fiori-hygiene';
import type { CapturedResponse, Finding, ProbeResult, Ui5State, Visit } from '../src/types';
import { fakeContext, ids } from './helpers';

const ORIGIN = 'https://erp.test';
const ODATA = `${ORIGIN}/sap/opu/odata/sap/ZORDER_SRV`;
const UI5: Ui5State = { detected: true, version: '1.120.0', settled: true, waitedMs: 0 };
const res = (url: string, over: Partial<CapturedResponse> = {}): CapturedResponse => ({
  url, method: 'GET', status: 200, resourceType: 'fetch', contentType: 'application/json', headers: {}, setCookies: [], requestHeaders: {}, viewport: 'desktop', ...over,
});
const V2 = (rows: object[]) => JSON.stringify({ d: { results: rows } });

async function run(resources: CapturedResponse[], o: { ui5?: Partial<Ui5State>; dom?: unknown; authenticated?: boolean; probe?: (p: string) => Promise<ProbeResult | null>; visits?: Partial<Visit>[]; visit?: Partial<Visit> } = {}): Promise<Finding[]> {
  const probe = o.probe ?? (async () => null);
  const ctx = fakeContext(`${ORIGIN}/app`, { resources, ui5: { ...UI5, ...o.ui5 }, ...o.visit },
    { authenticated: o.authenticated, evaluate: () => o.dom ?? [], probe: (p, h, op) => probe(p, h as never, op as never) as never });
  if (o.visits) ctx.visits = o.visits.map((v) => ({ ...ctx.visits[0], ...v }) as Visit);
  return checkFioriHygiene(ctx);
}
const fiori = (f: Finding[]) => ids(f.filter((x) => x.category === 'fiori'));
const text = (f: Finding[]) => JSON.stringify(f);

test('odataRows: V2 and V4 rows are found, service documents and metadata are not, values never leave', () => {
  assert.deepEqual(odataRows(V2([{ __metadata: {}, Id: '1', Email: 'a@example.invalid' }, { Id: '2', Email: '' }])), { count: 2, fields: ['Id', 'Email'], populated: ['Id', 'Email'], secrets: [] });
  assert.equal(odataRows(JSON.stringify({ value: [{ ID: 1, Name: 'x' }] }))?.count, 1);
  assert.equal(odataRows(JSON.stringify({ d: { __metadata: {}, Id: '1' } }))?.count, 1, 'a single V2 entity');
  assert.equal(odataRows(JSON.stringify({ d: { EntitySets: ['A', 'B'] } })), undefined, 'a V2 service document');
  assert.equal(odataRows(JSON.stringify({ '@odata.context': '$metadata', value: [{ name: 'Orders', kind: 'EntitySet', url: 'Orders' }] })), undefined, 'a V4 service document');
  assert.equal(odataRows(JSON.stringify({ d: { results: [] } })), undefined);
  assert.equal(odataRows('<edmx/>'), undefined);
  assert.equal(odataRows('null'), undefined);
  assert.deepEqual(odataRows(V2([{ Id: '1', Password: 'hunter2' }]))?.secrets, ['Password']);
  assert.deepEqual(odataRows(V2([{ Id: '1', Password: '****' }]))?.secrets, [], 'masked values are not secrets');
  const nested = odataRows(V2([{ Id: '1', Items: { results: [{ X: 1 }] }, __deferred: {} }]));
  assert.deepEqual(nested?.fields, ['Id'], 'nested navigation properties and metadata are not fields');
});

test('sapPiiFieldNames: SAP and generic personal fields, nothing else', () => {
  assert.deepEqual(sapPiiFieldNames(['SmtpAddr', 'Telephone', 'Email', 'LastName', 'Street', 'IBAN', 'OrderId', 'Status']), ['SmtpAddr', 'Telephone', 'Email', 'LastName', 'Street', 'IBAN']);
});

test('fiori: anonymous entity rows - personal data warns, secrets are critical, plain data is info, signed-in scans are silent', async () => {
  const pii = res(`${ODATA}/CustomerSet`, { body: V2([{ Id: '1', Email: 'jane.doe@example.invalid', Name: 'Jane Doe' }, { Id: '2', Email: 'x@example.invalid' }]) });
  const f = await run([pii]);
  assert.deepEqual(fiori(f), ['fiori/odata-anonymous-data:warning']);
  assert.match(f[0].detail, /\/sap\/opu\/odata\/sap\/ZORDER_SRV\/CustomerSet \(2 rows\)/);
  assert.match(f[0].detail, /personal fields: Email/);
  assert.ok(!text(f).includes('example.invalid') && !text(f).includes('Jane'), 'no values');
  assert.deepEqual(fiori(await run([res(`${ODATA}/UserSet`, { body: V2([{ Id: '1', Password: 'hunter2hunter2' }]) })])), ['fiori/odata-anonymous-data:critical']);
  const plain = await run([res(`${ODATA}/ProductSet('HT-1000')`, { body: V2([{ Id: '1', Name: 'Notebook' }]) })]);
  assert.deepEqual(fiori(plain), ['fiori/odata-anonymous-data:info']);
  assert.match(plain[0].detail, /ProductSet\(…\)/, 'key predicates are removed from the name');
  assert.ok(!text(plain).includes('HT-1000'));
  assert.deepEqual(fiori(await run([pii], { authenticated: true })), [], 'a signed-in scan expects rows');
  assert.deepEqual(fiori(await run([{ ...pii, requestHeaders: { authorization: 'Bearer x' } }])), [], 'a request that carried credentials is not anonymous');
  assert.deepEqual(fiori(await run([{ ...pii, status: 401 }])), []);
  assert.deepEqual(fiori(await run([{ ...pii, method: 'POST', requestHeaders: { 'x-csrf-token': 'Xk3-9fQz_1LmN7pRtUvW' } }])), [], 'only reads count as rows served');
  assert.deepEqual(fiori(await run([res(`${ODATA}/$metadata`, { body: V2([{ Id: '1', Email: 'a@example.invalid' }]), requestHeaders: { cookie: 'a=b' } })])), [], '$metadata is not a row source');
});

test('fiori: anonymous rows inside a $batch response are found', async () => {
  const part = `--b\r\nContent-Type: application/http\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n${V2([{ Id: '1', Telephone: '555-0100' }])}\r\n--b--\r\n`;
  const batch = res(`${ODATA}/$batch`, { method: 'POST', contentType: 'multipart/mixed; boundary=b', body: part, requestHeaders: { 'x-csrf-token': 'Xk3-9fQz_1LmN7pRtUvW' } });
  const f = await run([batch]);
  assert.deepEqual(fiori(f), ['fiori/odata-anonymous-data:warning']);
  assert.match(f[0].detail, /\$batch \(1 row\)/);
  assert.ok(!text(f).includes('555-0100'));
});

test('fiori: a service document readable without credentials, observed or probed', async () => {
  const doc = JSON.stringify({ d: { EntitySets: ['OrderSet', 'CustomerSet'] } });
  const seen = await run([res(`${ODATA}/`, { body: doc })]);
  assert.ok(seen.some((x) => /service document/.test(x.title)), 'observed');
  const calls: string[] = [];
  const probed = await run([res(`${ODATA}/OrderSet`, { requestHeaders: { cookie: 'S=1' }, body: '{}' })], { probe: async (p) => { calls.push(p); return p.endsWith('/') ? { url: p, status: 200, headers: {}, body: doc } : null; } });
  assert.ok(probed.some((x) => /service document/.test(x.title)), 'probed');
  assert.ok(calls.includes('/sap/opu/odata/sap/ZORDER_SRV/'));
  const xml = await run([res(`${ODATA}/OrderSet`, { requestHeaders: { cookie: 'S=1' } })], { probe: async (p) => ({ url: p, status: 200, headers: {}, body: '<service><workspace><collection href="OrderSet"/></workspace></service>' }) });
  assert.ok(xml.some((x) => /service document/.test(x.title)), 'atom');
  const v4 = await run([res(`${ORIGIN}/sap/opu/odata4/sap/zapi/Orders`, { requestHeaders: { cookie: 'S=1' } })], { probe: async (p) => ({ url: p, status: 200, headers: {}, body: JSON.stringify({ '@odata.context': '$metadata', value: [{ name: 'Orders', kind: 'EntitySet', url: 'Orders' }] }) }) });
  assert.ok(v4.some((x) => /service document/.test(x.title)), 'V4');
  const login = await run([res(`${ODATA}/OrderSet`, { requestHeaders: { cookie: 'S=1' } })], { probe: async (p) => ({ url: p, status: 200, headers: {}, body: '<html>Log on</html>' }) });
  assert.ok(!login.some((x) => /service document/.test(x.title)), 'a login page is not a service document');
  const guarded = await run([res(`${ODATA}/`, { body: doc, requestHeaders: { authorization: 'Basic x' } })]);
  assert.ok(!guarded.some((x) => /service document/.test(x.title)), 'seen with credentials');
});

test('innererrorKinds: gateway detail is described, standard error details are not a leak', () => {
  assert.deepEqual(innererrorKinds(JSON.stringify({ error: { code: 'X', message: { value: 'm' }, innererror: { application: { component_id: 'MM', service_id: 'ZS' }, transactionid: 'ABC', timestamp: '1', Error_Resolution: { SAP_Transaction: 'ST22' } } } })).sort(),
    ['SAP error-resolution hints', 'a gateway transaction id', 'the SAP application component and service']);
  assert.deepEqual(innererrorKinds(JSON.stringify({ error: { innererror: { errordetails: [{ code: 'E', message: 'Not allowed', severity: 'error' }] } } })), [], 'standard message container');
  assert.ok(innererrorKinds(JSON.stringify({ error: { innererror: { stacktrace: 'x' } } })).includes('a stack trace'));
  assert.ok(innererrorKinds(JSON.stringify({ error: { innererror: { errordetails: [{ message: 'CX_SY_ZERODIVIDE in ZCL_X=>RUN' }] } } })).includes('an ABAP or runtime stack trace'));
  assert.deepEqual(innererrorKinds('<error><innererror><application><component_id>MM</component_id></application><transactionid>A</transactionid></innererror></error>').sort(), ['a gateway transaction id', 'the SAP application component and service']);
  assert.deepEqual(innererrorKinds(JSON.stringify({ error: { message: 'x' } })), []);
  assert.deepEqual(innererrorKinds('garbage'), []);
});

test('fiori: verbose innererror in an error response is a warning that repeats nothing', async () => {
  const body = JSON.stringify({ error: { code: 'X', message: { value: 'Failed' }, innererror: { application: { component_id: 'SECRETCOMP', service_id: 'ZS' }, transactionid: 'TXN0123456789' } } });
  const f = await run([res(`${ODATA}/OrderSet`, { status: 500, body, requestHeaders: { cookie: 'S=1' } })]);
  assert.deepEqual(fiori(f), ['fiori/odata-verbose-error:warning']);
  assert.ok(!text(f).includes('SECRETCOMP') && !text(f).includes('TXN0123456789'));
  assert.deepEqual(fiori(await run([res(`${ODATA}/OrderSet`, { status: 200, body, requestHeaders: { cookie: 'S=1' } })])), [], 'a success is not an error response');
  assert.deepEqual(fiori(await run([res(`${ODATA}/OrderSet`, { status: 404, body: JSON.stringify({ error: { message: 'gone' } }), requestHeaders: { cookie: 'S=1' } })])), []);
});

test('weakTokenReasons / hasUsableToken', () => {
  assert.deepEqual(weakTokenReasons('abc'), ['shorter than 16 characters', 'very few distinct characters']);
  assert.deepEqual(weakTokenReasons('aaaaaaaaaaaaaaaaaaaaaaaa'), ['very few distinct characters']);
  assert.deepEqual(weakTokenReasons('Xk3-9fQz_1LmN7pRtUvW'), []);
  for (const v of [undefined, '', 'Fetch', 'required', 'Unsafe', 'null']) assert.equal(hasUsableToken(v), false, String(v));
  assert.equal(hasUsableToken('Xk3-9fQz_1LmN7pRtUvW'), true);
});

test('fiori: CSRF tokens that are short, or identical across two separate sessions, are weak; healthy ones are not', async () => {
  const tok = (v: string, viewport: string) => res(`${ODATA}/OrderSet`, { headers: { 'x-csrf-token': v }, viewport });
  const visit = (name: 'desktop' | 'mobile', rs: CapturedResponse[]) => ({ name, resources: rs });
  const SAME = 'Xk3-9fQz_1LmN7pRtUvW';
  const same = await run([], { visits: [visit('desktop', [tok(SAME, 'desktop')]), visit('mobile', [tok(SAME, 'mobile')])] });
  assert.deepEqual(fiori(same), ['fiori/csrf-weak:warning']);
  assert.match(same[0].detail, /identical in two separate sessions/);
  assert.ok(!text(same).includes(SAME), 'the token is never printed');
  assert.deepEqual(fiori(await run([], { visits: [visit('desktop', [tok(SAME, 'desktop')]), visit('mobile', [tok('Qw9-aaBBccDDeeFFggHH', 'mobile')])] })), [], 'different per session');
  assert.deepEqual(fiori(await run([], { authenticated: true, visits: [visit('desktop', [tok(SAME, 'desktop')]), visit('mobile', [tok(SAME, 'mobile')])] })), [], 'a shared signed-in session legitimately shares the token');
  const short = await run([], { visits: [visit('desktop', [tok('abc123', 'desktop')])] });
  assert.deepEqual(fiori(short), ['fiori/csrf-weak:warning']);
  assert.match(short[0].detail, /shorter than 16/);
  assert.deepEqual(fiori(await run([], { visits: [visit('desktop', [tok('Required', 'desktop')])] })), [], '"Required" is the protocol, not a token');
});

test('fiori: a write that carries only a Fetch/Required placeholder token is not protected', async () => {
  const w = (token?: string) => res(`${ODATA}/OrderSet`, { method: 'POST', status: 201, requestHeaders: token === undefined ? { cookie: 'S=1' } : { cookie: 'S=1', 'x-csrf-token': token } });
  assert.deepEqual(fiori(await run([w('Fetch')])), ['fiori/odata-csrf-or-exposure:critical']);
  assert.deepEqual(fiori(await run([w('')])), ['fiori/odata-csrf-or-exposure:critical']);
  assert.deepEqual(fiori(await run([w('Xk3-9fQz_1LmN7pRtUvW')])), []);
});

test('ui5VersionStatus: heuristic bands', () => {
  assert.equal(ui5VersionStatus('1.71.60'), 'old');
  assert.equal(ui5VersionStatus('1.95.9'), 'old');
  assert.equal(ui5VersionStatus('1.96.0'), 'review');
  assert.equal(ui5VersionStatus('1.107.1'), 'review');
  assert.equal(ui5VersionStatus('1.108.0'), 'ok');
  assert.equal(ui5VersionStatus('1.136.2'), 'ok');
  assert.equal(ui5VersionStatus('2.0.1'), 'ok');
  assert.equal(ui5VersionStatus('0.9'), 'old');
  assert.equal(ui5VersionStatus('nonsense'), undefined);
  assert.equal(ui5VersionStatus(undefined), undefined);
});

test('fiori: outdated SAPUI5 versions, from sap.ui.version, a loaded sap-ui-version.json, or a probe', async () => {
  const old = await run([], { ui5: { version: '1.71.60' } });
  assert.deepEqual(fiori(old), ['fiori/outdated-ui5:warning']);
  assert.match(old[0].detail, /1\.71\.60 \(from sap\.ui\.version\)/);
  assert.deepEqual(fiori(await run([], { ui5: { version: '1.100.0' } })), ['fiori/outdated-ui5:info']);
  assert.deepEqual(fiori(await run([], { ui5: { version: '1.120.0' } })), []);
  const viaJson = await run([res(`${ORIGIN}/resources/sap-ui-version.json`, { body: JSON.stringify({ version: '1.84.5' }) })], { ui5: { version: undefined } });
  assert.deepEqual(fiori(viaJson), ['fiori/outdated-ui5:warning']);
  assert.match(viaJson[0].detail, /sap-ui-version\.json/);
  const calls: string[] = [];
  const viaProbe = await run([], { ui5: { version: undefined, coreSrc: `${ORIGIN}/ui5/resources/sap-ui-core.js` }, probe: async (p) => { calls.push(p); return { url: p, status: 200, headers: {}, body: JSON.stringify({ version: '1.60.1' }) }; } });
  assert.deepEqual(calls, ['/ui5/resources/sap-ui-version.json']);
  assert.deepEqual(fiori(viaProbe), ['fiori/outdated-ui5:warning']);
  const other: string[] = [];
  await run([], { ui5: { version: undefined, coreSrc: 'https://cdn.other.test/resources/sap-ui-core.js' }, probe: async (p) => { other.push(p); return null; } });
  assert.deepEqual(other, [], 'a CDN version file is not probed');
});

test('fiori: debug mode and switched-off component preload', async () => {
  const dbg = await run([], { ui5: { debug: ['sap-ui-debug is set in the page URL', 'debug sources (-dbg.js) were loaded'] } });
  assert.deepEqual(fiori(dbg), ['fiori/debug-mode:warning']);
  assert.match(dbg[0].detail, /sap-ui-debug is set in the page URL/);
  const pre = await run([], { ui5: { preloadOff: true } });
  assert.deepEqual(fiori(pre), ['fiori/debug-mode:info']);
  assert.match(pre[0].detail, /sap-ui-xx-componentPreload=off/);
  const both = await run([], { ui5: { preloadOff: true, debug: ['UI5 reports debug mode as active'] } });
  assert.deepEqual(fiori(both), ['fiori/debug-mode:warning']);
  assert.match(both[0].detail, /componentPreload/);
  assert.deepEqual(fiori(await run([], { ui5: { debug: [], preloadOff: false } })), []);
});

test('fiori: session cookie flags on any UI5 page (not only the launchpad), with sap-usercontext held to Secure and SameSite only', async () => {
  const page = (cookies: string[]) => ({ url: `${ORIGIN}/app`, mainHeaders: {}, mainSetCookies: cookies });
  const f = await run([], { visit: page(['SAP_SESSIONID_ERP_800=1; Path=/', 'JSESSIONID=2; Path=/; HttpOnly; Secure; SameSite=Lax']) });
  assert.deepEqual(fiori(f), ['fiori/session-cookie-flags:warning']);
  assert.match(f[0].detail, /without HttpOnly: SAP_SESSIONID_ERP_800/);
  assert.match(f[0].detail, /without Secure: SAP_SESSIONID_ERP_800/);
  assert.match(f[0].detail, /without a usable SameSite: SAP_SESSIONID_ERP_800/);
  assert.doesNotMatch(f[0].detail, /JSESSIONID/);
  assert.deepEqual(fiori(await run([], { visit: page(['SAP_SESSIONID_ERP_800=1; Path=/; HttpOnly; Secure']) })), ['fiori/session-cookie-flags:info'], 'only SameSite missing is informational');
  assert.deepEqual(fiori(await run([], { visit: page(['MYSAPSSO2=1; HttpOnly; Secure; SameSite=None']) })), [], 'None with Secure is usable');
  const none = await run([], { visit: { url: 'http://127.0.0.1:1/app', mainHeaders: {}, mainSetCookies: ['MYSAPSSO2=1; HttpOnly; SameSite=None'] } });
  assert.match(none[0].detail, /without a usable SameSite: MYSAPSSO2/, 'SameSite=None without Secure is unusable');
  const uc = await run([], { visit: page(['sap-usercontext=sap-client=800; Path=/']) });
  assert.match(uc[0].detail, /without Secure: sap-usercontext/);
  assert.match(uc[0].detail, /without a usable SameSite: sap-usercontext/);
  assert.doesNotMatch(uc[0].detail, /HttpOnly/, 'sap-usercontext is read by scripts by design');
  assert.deepEqual(fiori(await run([], { visit: page(['sap-usercontext=sap-client=800; Secure; SameSite=Lax', 'theme=dark']) })), [], 'unrelated cookies are ignored');
});

test('fiori: icon-only buttons, unlabeled tables and a stuck block layer come from the rendered DOM', async () => {
  const f = await run([], { dom: { iconButtons: ['__button3', 'sap.m.Button'], tables: ['__table0'], blockLayer: true } });
  assert.deepEqual(fiori(f), ['fiori/icon-button-no-label:warning', 'fiori/stuck-blocklayer:warning', 'fiori/table-no-label:warning']);
  assert.match(f.find((x) => x.id === 'fiori/icon-button-no-label')!.detail, /2 icon-only button\(s\).*`__button3`/);
  assert.match(f.find((x) => x.id === 'fiori/table-no-label')!.detail, /`__table0`/);
  assert.deepEqual(fiori(await run([], { dom: { iconButtons: [], tables: [], blockLayer: false } })), []);
  assert.deepEqual(fiori(await run([], { dom: 'unexpected' })), [], 'a page that answers oddly is not a finding');
});
