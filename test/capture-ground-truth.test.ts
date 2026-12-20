import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { capture, finalize, LeakError } from '../scripts/capture-ground-truth';
import { findLeaks, formStructure, mydomainLabels, parseSetCookie, redactText, redactUrl, splitAuraPrefix, typeStructure } from '../scripts/lib/redact';
import { html, serve } from './helpers';

const rctx = { hosts: ['acme-dev-ed.develop.my.site.com'] };
const ORG = '00Dxx0000001gPLEAY';

// ── Redaction unit tests ─────────────────────────────────────────────────────

test('redactText: session IDs, org IDs, record IDs, emails, tokens and cookie pairs', () => {
  assert.equal(redactText(`sid=${ORG}!AQEAQabcdefghijklmnop`, rctx), 'sid=[REDACTED-COOKIE]');
  assert.equal(redactText(`session ${ORG}!AQEAQabcdefghijklmnop here`, rctx), 'session [REDACTED-SID] here');
  assert.equal(redactText(`org ${ORG} and 00Dxx0000001gPL`, rctx), 'org [REDACTED-ORGID] and [REDACTED-ORGID]');
  assert.equal(redactText('id 003xx000004TmiQ and 500xx000000abcDAAQ and a01xx0000000001', rctx), 'id [REDACTED-ID] and [REDACTED-ID] and [REDACTED-ID]');
  assert.equal(redactText('mail jane.doe@example.com and jane%40example.com', rctx), 'mail [REDACTED-EMAIL] and [REDACTED-EMAIL]');
  assert.equal(redactText('aura.token=abcdef123456&x=1', rctx), 'aura.token=[REDACTED-TOKEN]&x=1');
  assert.equal(redactText('{"token":"abcdef123456"}', rctx), '{"token":"[REDACTED-TOKEN]"}');
  assert.equal(redactText('Authorization: Bearer abcdefghij123456', rctx), 'Authorization: Bearer [REDACTED-TOKEN]');
  assert.equal(redactText('eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4', rctx), '[REDACTED-TOKEN]');
  for (const name of ['sid_Client', 'oid', 'BrowserId', 'BrowserId_sec', 'inst', 'renderCtx', 'pctrk', 'CookieConsentPolicy', '__Host-ERIC_PROD-xyz', 'LSKey-c$foo']) {
    assert.equal(redactText(`${name}=valuevaluevalue`, rctx), `${name}=[REDACTED-COOKIE]`, name);
  }
});

test('redactText: ordinary text, descriptors and class names survive', () => {
  for (const keep of ['apex://BydorProbe/ACTION$getRows', '@salesforce/apex/BydorProbe.getRows', 'slds-spinner_container', 'siteforceLoadingBalls', 'System.QueryException: List has no rows', 'Class.BydorProbe.boom: line 4, column 1', 'internationalization', 'lightning-datatable']) {
    assert.equal(redactText(keep, rctx), keep);
  }
  assert.equal(redactText('[REDACTED-SID] [REDACTED-ORGID]', rctx), '[REDACTED-SID] [REDACTED-ORGID]', 'idempotent');
});

test('redactText and redactUrl hide the org label but keep the Salesforce domain', () => {
  assert.deepEqual(mydomainLabels(['acme-dev-ed.develop.my.site.com', '127.0.0.1:3000', 'x.test']), ['acme-dev-ed']);
  assert.equal(redactText('https://acme-dev-ed.develop.my.site.com/s/', rctx), 'https://<mydomain>.develop.my.site.com/s/');
  assert.equal(redactUrl('https://acme-dev-ed.develop.my.site.com/aura/s/sfsites/aura?r=3&aura.token=zzzzzzz&x=1', rctx), 'https://<mydomain>.develop.my.site.com/aura/s/sfsites/aura?r=~&aura.token=~&x=~');
  assert.equal(redactUrl(`https://a.test/s/case/003xx000004TmiQ/detail?id=1`, rctx), 'https://a.test/s/case/[REDACTED-ID]/detail?id=~');
  assert.equal(redactUrl('not a url ' + ORG, rctx), 'not a url [REDACTED-ORGID]');
});

test('typeStructure: keys and structural strings stay, data values become placeholders', () => {
  const replaced = new Set<string>(); const secrets = new Set<string>();
  const out = typeStructure({
    actions: [{ id: '1;a', state: 'SUCCESS', returnValue: { records: [{ record: { attributes: { type: 'Contact' }, Email: 'jane.doe@example.com', Phone: '555-0142-7788', age: 41, vip: true } }, { r: 2 }, { r: 3 }] } }],
    context: { mode: 'PROD', fwuid: 'abc', token: 'tok-secret-123' },
  }, { ctx: rctx, replaced, secrets }) as Record<string, any>;
  const text = JSON.stringify(out);
  assert.equal(out.actions[0].state, 'SUCCESS');
  assert.equal(out.actions[0].returnValue.records[0].record.attributes.type, 'Contact');
  assert.equal(out.actions[0].returnValue.records[0].record.Email, '<string:20>');
  assert.equal(out.actions[0].returnValue.records[0].record.age, '<number>');
  assert.equal(out.actions[0].returnValue.records[0].record.vip, '<boolean>');
  assert.equal(out.context.mode, 'PROD');
  assert.ok(out.actions[0].returnValue.records.includes('<1 more>'), 'long arrays are cut');
  for (const gone of ['jane.doe', '555-0142', 'tok-secret-123']) assert.ok(!text.includes(gone), gone);
  assert.ok(secrets.has('tok-secret-123') && !secrets.has('jane.doe@example.com'), 'only token-like keys are hard secrets');
  assert.ok(replaced.has('jane.doe@example.com'));
});

test('typeStructure: error messages are kept, but redacted', () => {
  const out = typeStructure({ error: [{ message: `System.QueryException for jane@example.com ${ORG}\nClass.Foo.bar: line 4, column 1` }] }, { ctx: rctx }) as any;
  assert.match(out.error[0].message, /System\.QueryException for \[REDACTED-EMAIL\] \[REDACTED-ORGID\]/);
  assert.match(out.error[0].message, /Class\.Foo\.bar: line 4, column 1/);
});

test('typeStructure: depth is bounded and nulls survive', () => {
  let deep: unknown = 'x'.repeat(10);
  for (let i = 0; i < 30; i++) deep = { n: deep };
  assert.ok(JSON.stringify(typeStructure(deep, { ctx: rctx })).includes('<deep>'));
  assert.equal(typeStructure(null, { ctx: rctx }), null);
});

test('formStructure: values become lengths; message and context keep their descriptors', () => {
  const secrets = new Set<string>();
  const body = new URLSearchParams({
    message: JSON.stringify({ actions: [{ id: '1;a', descriptor: 'apex://BydorProbe/ACTION$getRows', callingDescriptor: 'UNKNOWN', params: { namespace: '', classname: 'BydorProbe', method: 'getRows' } }] }),
    'aura.context': JSON.stringify({ mode: 'PROD', fwuid: 'fw1', app: 'siteforce:communityApp', loaded: { 'APPLICATION@markup://siteforce:communityApp': 'hash123456' } }),
    'aura.token': 'tokenvalue123456', 'aura.pageURI': '/s/', 'aura.isAction': 'false',
  }).toString();
  const out = formStructure(body, { ctx: rctx, secrets }) as any;
  assert.equal(out.message.actions[0].descriptor, 'apex://BydorProbe/ACTION$getRows');
  assert.equal(out['aura.context'].mode, 'PROD');
  assert.equal(out['aura.context'].app, 'siteforce:communityApp');
  assert.equal(out['aura.token'], '<string:16>');
  assert.ok(secrets.has('tokenvalue123456'));
  assert.ok(!JSON.stringify(out).includes('tokenvalue123456'));
});

test('parseSetCookie: flags and lifetime are facts, the value is gone', () => {
  const c = parseSetCookie(`sid=${ORG}!AQabcdefgh; Path=/; Domain=acme-dev-ed.develop.my.site.com; Max-Age=86400; HttpOnly; Secure; SameSite=None`, rctx);
  assert.equal(c.name, 'sid');
  assert.deepEqual([c.httpOnly, c.secure, c.sameSite, c.lifetime, c.path], [true, true, 'None', '1d', '/']);
  assert.equal(c.domain, '<mydomain>.develop.my.site.com');
  assert.equal(c.value, '[REDACTED-COOKIE]');
  assert.ok(c.secretValue.startsWith(ORG), 'kept only for the leak guard');
  const d = parseSetCookie('BrowserId=abc123456; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT', rctx);
  assert.deepEqual([d.httpOnly, d.secure, d.sameSite], [false, false, undefined]);
  assert.match(d.lifetime!, /^\d+d$/);
  assert.equal(parseSetCookie('x=1', rctx).lifetime, 'session');
});

test('splitAuraPrefix: guard and error comment are reported, not lost', () => {
  assert.deepEqual(splitAuraPrefix('while(1);\n{"a":1}'), { prefix: 'while(1);', json: '{"a":1}' });
  assert.deepEqual(splitAuraPrefix('/*ERROR*/{"a":1}'), { prefix: '/*ERROR*/', json: '{"a":1}' });
  assert.deepEqual(splitAuraPrefix('{"a":1}'), { prefix: '', json: '{"a":1}' });
});

test('findLeaks and finalize: block the file, name the kind, never the value', () => {
  assert.deepEqual(findLeaks('clean text with [REDACTED-SID]', ['secretvalue123']), []);
  assert.deepEqual(findLeaks('has secretvalue123 inside', ['secretvalue123']), ['a captured secret value (#1, length 14)']);
  assert.deepEqual(findLeaks('short abc', ['abc']), [], 'values under 6 characters are not tracked');
  assert.ok(findLeaks(`x ${ORG} y`, []).includes('an org ID'));
  assert.ok(findLeaks(`x ${ORG}!AQabcdefgh y`, []).includes('a session ID'));
  assert.ok(findLeaks('x jane@example.com', []).includes('an email address'));
  assert.throws(() => finalize({ note: 'leaked: topsecretvalue99' }, rctx, new Set(['topsecretvalue99'])), (e: Error) => e instanceof LeakError && !e.message.includes('topsecretvalue99'));
  assert.doesNotThrow(() => finalize({ note: 'fine' }, rctx, new Set(['topsecretvalue99'])));
});

// ── End to end against a synthetic fixture seeded with secrets ──────────────

const SID = `${ORG}!AQsessionsecretvalue123456`;
const BROWSER_ID = 'browseridsecret12345';
const RENDER = 'rendersecretvalue12345';
const TOKEN = 'aura-token-secret-9876543210';
const EMAIL = 'jane.doe.private@example.com';
const PHONE = '555-0142-7788';
const MYSTERY = 'mysterysecretvalue99'; // a cookie name the redactor has never heard of

async function fixture() {
  return serve((req, res, body) => {
    const p = (req.url ?? '/').split('?')[0];
    if (p === '/s/') {
      return html(res, `<!doctype html><html lang="en"><head><title>Support</title><script>window.$A = {};</script><script src="/s/sfsites/l/app.js"></script></head><body>
        <div id="sp" class="slds-spinner_container" style="display:block;width:10px;height:10px"></div><a href="/s/login/SelfRegister">Sign up</a>
        <script>
          setTimeout(() => document.getElementById('sp').remove(), 700);
          const ctx = JSON.stringify({ mode: 'PROD', fwuid: 'fw1', app: 'siteforce:communityApp' });
          const message = JSON.stringify({ actions: [{ id: '1;a', descriptor: 'apex://BydorProbe/ACTION$getRows', params: { classname: 'BydorProbe', method: 'getRows', owner: '${EMAIL}' } }] });
          fetch('/s/sfsites/aura?r=3', { method: 'POST', headers: { 'x-fixture-page': '1', 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ message, 'aura.context': ctx, 'aura.token': '${TOKEN}', 'aura.pageURI': '/s/' }).toString() }).then((r) => r.text());
        </script></body></html>`, {
        'content-security-policy': "script-src 'self' 'unsafe-inline'",
        'set-cookie': [`sid=${SID}; Path=/; HttpOnly`, `BrowserId=${BROWSER_ID}; Path=/; SameSite=Lax`, `renderCtx=${RENDER}; Path=/`, `acme_unknown_cookie=${MYSTERY}; Path=/`],
      });
    }
    if (p === '/s/sfsites/l/app.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end('var a = "apex://BydorProbe/ACTION$getRows"; var b = "@salesforce/apex/BydorProbe.boom"; var c = {"isDebugMode":false};'); }
    if (p === '/s/sfsites/aura') {
      res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
      return res.end('while(1);\n' + JSON.stringify({ actions: [{ id: '1;a', state: 'SUCCESS', returnValue: { records: [{ record: { attributes: { type: 'Contact' }, Id: '003xx000004TmiQ', Email: EMAIL, Phone: PHONE } }] } }], context: { mode: 'PROD' } }));
    }
    void body; res.writeHead(404); res.end();
  });
}

const tmp = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-gt-')), 'out.json');

test('capture: redacts every seeded secret, keeps the facts we need, and the script sends no request of its own', async () => {
  const fx = await fixture();
  try {
    const out = tmp();
    const { text, summary } = await capture({ sites: [{ label: 'aura', url: `${fx.origin}/s/` }], out, throttle: 'fast3g', apexClass: 'BydorProbe', maxSettleMs: 8_000, loadTimeoutMs: 60_000 });
    for (const secret of [SID, ORG, BROWSER_ID, RENDER, MYSTERY, TOKEN, EMAIL, PHONE, '003xx000004TmiQ', 'AQsessionsecret']) assert.ok(!text.includes(secret), `leaked ${secret}`);
    assert.equal(summary.length, 2, 'a throttled and a normal load');
    const data = JSON.parse(text);
    const loads = data.sites[0].passes[0].loads;
    assert.deepEqual(loads.map((l: any) => l.name), ['throttled', 'normal']);
    assert.match(loads[0].throttle, /fast3g/);
    for (const l of loads) {
      const cookies = Object.fromEntries(l.cookies.setCookieHeaders.map((c: any) => [c.name, c]));
      assert.equal(cookies.sid.httpOnly, true);
      assert.equal(cookies.BrowserId.httpOnly, false);
      assert.equal(cookies.BrowserId.sameSite, 'Lax');
      assert.equal(cookies.sid.value, '[REDACTED-COOKIE]');
      assert.equal(cookies.sid.valueLength, SID.length);
      assert.ok(l.cookies.scriptReadableNames.includes('BrowserId') && !l.cookies.scriptReadableNames.includes('sid'), 'document.cookie sees only non-HttpOnly cookies');
      assert.ok(l.cookies.jar.some((c: any) => c.name === 'sid' && c.httpOnly === true));
      const spinner = l.spinners.distinct.find((s: any) => /slds-spinner_container/.test(s.selector));
      assert.ok(spinner, JSON.stringify(l.spinners.distinct));
      assert.equal(spinner.everVisible, true);
      assert.equal(spinner.bydorSelectorMatches, true);
      assert.equal(l.spinners.settled, true);
      assert.equal(l.domMarkers.globals.$A, 'object');
      assert.equal(l.domMarkers.selfRegisterLink, true);
      assert.match(l.mainDocument.contentSecurityPolicy, /unsafe-inline/);
      assert.deepEqual(l.bydorView.cspWeakSources, ["'unsafe-inline'"]);
      assert.equal(l.scripts.apexReferences['apex://…/ACTION$'].total >= 1, true);
      assert.equal(l.scripts.apexReferences['@salesforce/apex/…'].total >= 1, true);
      assert.deepEqual(l.bydorView.apex.custom, ['BydorProbe.boom', 'BydorProbe.getRows']);
      const ex = l.dataExchanges[0];
      assert.equal(ex.method, 'POST');
      assert.equal(ex.bodyPrefix, 'while(1);');
      assert.equal(ex.requestForm['aura.token'], `<string:${TOKEN.length}>`);
      assert.equal(ex.requestForm.message.actions[0].descriptor, 'apex://BydorProbe/ACTION$getRows');
      assert.equal(ex.requestForm['aura.context'].mode, 'PROD');
      assert.equal(ex.responseShape.actions[0].returnValue.records[0].record.Email, `<string:${EMAIL.length}>`);
      assert.equal(ex.responseShape.actions[0].returnValue.records[0].record.attributes.type, 'Contact');
      assert.deepEqual(ex.bydorView.records, { count: 1, types: ['Contact'] });
      assert.equal(ex.cors.allowOrigin, '*');
      assert.ok(!ex.url.includes('r=3'), 'query values dropped');
    }
    // Every request the script itself could have made is a GET navigation; the only POSTs came from the page.
    const own = fx.hits.filter((h) => h.method !== 'GET');
    assert.ok(own.length >= 2);
    assert.ok(own.every((h) => h.method === 'POST' && h.headers['x-fixture-page'] === '1'), JSON.stringify(own.map((h) => [h.method, h.url])));
    assert.ok(fx.hits.filter((h) => h.method === 'GET').every((h) => /^\/s\//.test(h.url) || h.url === '/favicon.ico'));
  } finally { await fx.close(); }
});

test('capture: an unreachable site is reported, not fatal, and still leaks nothing', async () => {
  const { text } = await capture({ sites: [{ label: 'lwr', url: 'http://127.0.0.1:9/' }], out: tmp(), throttle: 'off', apexClass: 'BydorProbe', maxSettleMs: 1_000, loadTimeoutMs: 5_000 });
  const load = JSON.parse(text).sites[0].passes[0].loads[0];
  assert.ok(load.navigationError || load.error, JSON.stringify(load).slice(0, 200));
});

test('capture: the authenticated pass loads with the given storage state, and its cookie values are redacted too', async () => {
  const fx = await fixture();
  try {
    const state = path.join(path.dirname(tmp()), 'state.json');
    const host = new URL(fx.origin).hostname;
    fs.writeFileSync(state, JSON.stringify({ cookies: [{ name: 'sid', value: `${ORG}!AQloggedinsecretvalue987`, domain: host, path: '/', expires: -1, httpOnly: true, secure: false, sameSite: 'Lax' }], origins: [] }));
    const { text } = await capture({ sites: [{ label: 'aura', url: `${fx.origin}/s/` }], storageState: state, out: tmp(), throttle: 'off', apexClass: 'BydorProbe', maxSettleMs: 5_000 });
    assert.ok(!text.includes('loggedinsecretvalue987'));
    const passes = JSON.parse(text).sites[0].passes;
    assert.deepEqual(passes.map((p: any) => p.pass), ['guest', 'authenticated']);
    assert.ok(fx.hits.some((h) => (h.headers.cookie ?? '').includes('loggedinsecretvalue987')), 'the state was really sent');
  } finally { await fx.close(); }
});

// ── Pages that never go quiet (long-poll, SSE-style streams, assets that never finish) ──

test('capture: a response that never finishes does not hang the capture, and is reported as incomplete', { timeout: 90_000 }, async () => {
  const fx = await serve((req, res) => {
    const p = (req.url ?? '/').split('?')[0];
    if (p === '/') return html(res, '<!doctype html><html lang="en"><head><title>Portal</title></head><body><main><h1>Portal</h1></main><script>fetch("/webruntime/api/stream").then((r) => r.text()); fetch("/webruntime/api/ok").then((r) => r.text());</script></body></html>');
    if (p === '/webruntime/api/stream') { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{"chunk":1}\n'); return; } // never ends
    if (p === '/webruntime/api/ok') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"state":"SUCCESS"}'); }
    res.writeHead(404); res.end();
  });
  try {
    const t = Date.now();
    const { text } = await capture({ sites: [{ label: 'lwr', url: `${fx.origin}/` }], out: tmp(), throttle: 'off', apexClass: 'BydorProbe', maxSettleMs: 1_000, bodyTimeoutMs: 1_500, pendingWaitMs: 3_000 });
    assert.ok(Date.now() - t < 40_000, `took ${Date.now() - t}ms`);
    const load = JSON.parse(text).sites[0].passes[0].loads[0];
    assert.equal(load.error, undefined);
    assert.ok(load.requests.some((r: any) => /stream/.test(r.url) && r.bodyTimedOut === true), 'the stream is flagged');
    assert.ok(load.requests.some((r: any) => /ok/.test(r.url) && !r.bodyTimedOut), 'normal responses are not');
    assert.equal(load.incomplete.responseBodiesTimedOut, 1);
    assert.ok(load.dataExchanges.some((x: any) => /ok/.test(x.url)), 'everything else was still captured');
  } finally { await fx.close(); }
});

test('capture: an asset that never finishes loading does not block the capture; the missing load event is reported', { timeout: 90_000 }, async () => {
  const fx = await serve((req, res) => {
    const p = (req.url ?? '/').split('?')[0];
    if (p === '/') return html(res, '<!doctype html><html lang="en"><head><title>Portal</title></head><body><main><h1>Portal</h1><img src="/never.gif" alt=""></main></body></html>');
    if (p === '/never.gif') { res.writeHead(200, { 'content-type': 'image/gif', 'content-length': '1000' }); res.write('GIF89a'); return; }
    res.writeHead(404); res.end();
  });
  try {
    const t = Date.now();
    const { text } = await capture({ sites: [{ label: 'lwr', url: `${fx.origin}/` }], out: tmp(), throttle: 'off', apexClass: 'BydorProbe', maxSettleMs: 1_000, loadEventWaitMs: 2_000, bodyTimeoutMs: 1_500, pendingWaitMs: 3_000 });
    assert.ok(Date.now() - t < 40_000, `took ${Date.now() - t}ms`);
    const load = JSON.parse(text).sites[0].passes[0].loads[0];
    assert.equal(load.loadEventFired, false);
    assert.equal(load.mainDocument.status, 200);
    assert.ok(load.mainDocument.shellHead.some((l: string) => l.includes('Portal')));
  } finally { await fx.close(); }
});

test('capture: the per-load watchdog turns a stuck load into an error entry instead of a hang', { timeout: 90_000 }, async () => {
  const fx = await serve((_req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.write('<html><body>'); }); // the document itself never ends
  try {
    const t = Date.now();
    const { text } = await capture({ sites: [{ label: 'lwr', url: `${fx.origin}/` }], out: tmp(), throttle: 'off', apexClass: 'BydorProbe', maxSettleMs: 500, loadTimeoutMs: 3_000, loadEventWaitMs: 1_000, bodyTimeoutMs: 1_000, pendingWaitMs: 1_000, watchdogMs: 12_000 });
    assert.ok(Date.now() - t < 60_000, `took ${Date.now() - t}ms`);
    const load = JSON.parse(text).sites[0].passes[0].loads[0];
    assert.ok(load.error || load.navigationError || load.requests, JSON.stringify(load).slice(0, 300));
  } finally { await fx.close(); }
});
