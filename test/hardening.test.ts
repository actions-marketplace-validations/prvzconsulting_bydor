import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { checkCors } from '../src/checks/cors';
import { checkHeaders } from '../src/checks/headers';
import { redactText, scanText, sensitiveQueryParams } from '../src/checks/secrets';
import { crawlableLink, routeKey } from '../src/crawler';
import { refreshedSessionSecrets, runScan } from '../src/scanner';
import type { CapturedResponse, ScanContext, ScanResult } from '../src/types';
import { mapPool } from '../src/utils/async';
import { createProber } from '../src/utils/probe';
import { sensitiveFields } from '../src/utils/sensitive';

const config = { ignoreRules: [], ignorePatterns: [] };

async function listen(handler: http.RequestListener, hostname = '127.0.0.1') {
  const server = http.createServer(handler);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    base: `http://${hostname}:${port}`,
    close: () => { server.closeAllConnections(); server.close(); },
  };
}

const send = (res: http.ServerResponse, status: number, type: string, body: string, headers: Record<string, string> = {}) => {
  res.writeHead(status, { 'content-type': type, ...headers });
  res.end(body);
};
const page = (res: http.ServerResponse, body: string) => send(res, 200, 'text/html', `<!doctype html><title>t</title><link rel="icon" href="data:,">${body}`);
const json = (res: http.ServerResponse, status: number, body: unknown) => send(res, status, 'application/json', JSON.stringify(body), { 'access-control-allow-origin': '*' });
const of = (r: ScanResult, id: string) => r.findings.filter((f) => f.id === id);

test('C1: extra headers never follow a redirect to another origin', async () => {
  const outside: { url: string; token?: string; own?: string }[] = [];
  const third = await listen((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' });
      return res.end();
    }
    outside.push({ url: req.url!, token: req.headers['x-bypass-token'] as string, own: req.headers['x-app-key'] as string });
    if (req.url === '/nav') return page(res, 'elsewhere');
    send(res, 200, 'text/plain', 'ok', { 'access-control-allow-origin': '*' });
  });
  const inside: Record<string, string | undefined> = {};
  const site = await listen((req, res) => {
    inside[req.url!] = req.headers['x-bypass-token'] as string;
    const redirects: Record<string, string> = { '/img': `${third.base}/img`, '/xhr': `${third.base}/xhr`, '/hop': '/landed', '/away': `${third.base}/nav` };
    if (redirects[req.url!]) { res.writeHead(302, { location: redirects[req.url!] }); return res.end(); }
    if (req.url === '/') {
      return page(res, `<a href="/away">away</a><img src="/img"><script>fetch('/xhr'); fetch('/hop');
        fetch('${third.base}/direct', { headers: { 'x-app-key': 'the-apps-own' } })</script>`);
    }
    send(res, 200, 'text/plain', 'ok');
  }, 'localhost');
  try {
    // Same result with Basic auth, which makes Playwright intercept requests too.
    await runScan({ targetUrl: `${site.base}/`, extraHeaders: { 'x-bypass-token': 'SECRET-TOKEN-123', 'x-app-key': 'ours' }, basicAuth: { username: 'u', password: 'pass-word' }, config, maxPages: 2 });
    assert.equal(inside['/'], 'SECRET-TOKEN-123');
    assert.equal(inside['/landed'], 'SECRET-TOKEN-123', 'same-origin redirects keep the header');
    for (const url of ['/img', '/xhr', '/nav', '/direct']) assert.ok(outside.some((o) => o.url === url), `${url} was requested`);
    assert.deepEqual(outside.filter((o) => o.token), []);
    assert.equal(outside.find((o) => o.url === '/direct')?.own, 'the-apps-own', "the page's own header of the same name survives");
  } finally {
    site.close();
    third.close();
  }
});

test('C2: responses that never end do not hang the scan', async () => {
  const site = await listen((req, res) => {
    if (req.url === '/') return page(res, `<script>fetch('/stream'); fetch('/sse'); new EventSource('/sse')</script>`);
    if (req.url === '/stream') { res.writeHead(200, { 'content-type': 'text/plain' }); return void res.write('tick'); }
    if (req.url === '/sse') { res.writeHead(200, { 'content-type': 'text/event-stream' }); return void res.write('data: 1\n\n'); }
    send(res, 404, 'text/plain', '');
  });
  try {
    const result = await runScan({ targetUrl: `${site.base}/`, extraHeaders: {}, config, deadlineMs: 60_000 });
    assert.deepEqual(result.pages.length, 1);
  } finally {
    site.close();
  }
});

test('C2: the scan-wide deadline stops a target that never answers', async () => {
  const site = await listen(() => { /* never respond */ });
  try {
    const started = Date.now();
    await assert.rejects(runScan({ targetUrl: `${site.base}/`, extraHeaders: {}, config, deadlineMs: 4_000 }), /exceeded its 4s deadline/);
    assert.ok(Date.now() - started < 15_000);
  } finally {
    site.close();
  }
});

test('C3: after a www redirect the site probes follow it, without credentials', async () => {
  // Node does not resolve *.localhost on every OS; Chromium does.
  const dns = require('node:dns'); // the module object itself, so the patch reaches net
  const lookup = dns.lookup;
  dns.lookup = (host: string, options: any, cb?: any) =>
    lookup(host === 'www.localhost' ? '127.0.0.1' : host, options, cb);
  const seen: { host: string; url: string; origin?: string; token?: string }[] = [];
  const server = await listen((req, res) => {
    const host = req.headers.host!.split(':')[0];
    seen.push({ host, url: req.url!, origin: req.headers.origin, token: req.headers['x-bypass-token'] as string });
    if (host === 'localhost') {
      res.writeHead(301, { location: `http://www.localhost:${server.port}${req.url}` });
      return res.end();
    }
    if (req.url === '/') return page(res, `<script>fetch('/api/items')</script>`);
    if (req.url === '/.env') return send(res, 200, 'text/plain', 'DATABASE_PASSWORD=hunter22\n');
    if (req.url === '/api/items') return json(res, 200, [{ id: 1 }]);
    send(res, 404, 'text/plain', '');
  }, 'localhost');
  try {
    const result = await runScan({ targetUrl: `${server.base}/`, extraHeaders: { 'x-bypass-token': 'SECRET-TOKEN-123' }, config });
    assert.equal(of(result, 'headers/exposed-env')[0]?.severity, 'critical');
    for (const url of ['/.env', '/.git/config', '/swagger.json', '/openapi.json']) {
      assert.deepEqual(seen.filter((s) => s.url === url).map((s) => s.host), ['www.localhost'], `${url} is probed once, on the final origin`);
    }
    assert.ok(seen.some((s) => s.url === '/api/items' && s.origin === 'https://bydor-probe.invalid' && s.host === 'www.localhost'), 'CORS probe');
    assert.deepEqual(seen.filter((s) => s.host === 'www.localhost' && s.token), []);
  } finally {
    dns.lookup = lookup;
    server.close();
  }
});

test('C3: a look-alike domain is not the same origin', async () => {
  const origin = 'https://example.com';
  const response = (url: string, cookie: string): CapturedResponse => ({
    url, method: 'GET', status: 200, resourceType: 'fetch', contentType: 'text/plain', headers: {}, setCookies: [cookie], requestHeaders: {}, viewport: 'desktop',
  });
  const probed: string[] = [];
  const ctx: ScanContext = {
    targetUrl: `${origin}/`, origin, hasCredentials: false, authenticated: false,
    visits: [{ mainHeaders: {}, mainSetCookies: [], requests: [] } as any],
    resources: () => [response('https://example.com.au/api/a', 'theirs=1'), response('https://example.com/api/b', 'ours=1')],
    probe: async (url) => { probed.push(url); return null; },
  };
  const cookies = (await checkHeaders(ctx)).filter((f) => f.id === 'headers/cookie-flags').map((f) => f.location);
  assert.deepEqual(cookies, [`${origin}/ cookie:ours`]);
  probed.length = 0;
  await checkCors(ctx);
  assert.deepEqual(probed, ['https://example.com/api/b']);
});

test('P1/P6: probes are memoized, credentials stay on the target origin, the pool is bounded', async () => {
  const sent: { url: string; headers: any }[] = [];
  const prober = createProber({
    targetOrigin: 'https://a.test', extraHeaders: { 'x-token': 't' }, authHeader: { authorization: 'Basic x' },
    fetch: (async (url: URL, init: any) => { sent.push({ url: String(url), headers: init.headers }); return new Response('{}'); }) as any,
  });
  await Promise.all([prober('https://a.test')('/openapi.json'), prober('https://a.test')('/openapi.json')]);
  await prober('https://a.test')('/openapi.json');
  await prober('https://www.a.test')('/openapi.json');
  assert.deepEqual(sent.map((s) => [s.url, Object.keys(s.headers).length]), [['https://a.test/openapi.json', 2], ['https://www.a.test/openapi.json', 0]]);
  await assert.rejects(prober('https://a.test')('https://b.test/'));

  let active = 0, peak = 0;
  const out = await mapPool([...Array(20).keys()], 6, async (i) => {
    peak = Math.max(peak, ++active);
    await new Promise((r) => setTimeout(r, 5));
    active--;
    return i;
  });
  assert.equal(peak, 6);
  assert.deepEqual(out, [...Array(20).keys()]);
});

test('crawler: tracking and page-number parameters do not create routes', () => {
  const key = routeKey('https://a.test/list');
  for (const q of ['?page=1', '?page=3', '?utm_source=x&fbclid=y&gclid=z']) assert.equal(routeKey(`https://a.test/list${q}`), key, q);
  assert.notEqual(routeKey('https://a.test/index.php?page=about'), routeKey('https://a.test/index.php?page=contact'));
  for (const bad of ['/cart/add?id=1', '/cart/add.js', '/cart/change', '/checkout/create']) assert.equal(crawlableLink(bad, 'https://a.test'), null, bad);
  for (const good of ['/cart', '/checkout', '/cart/address-book']) assert.ok(crawlableLink(good, 'https://a.test'), good);
});

test('crawler: redirects to an already scanned page use up max-pages', async () => {
  const hits: string[] = [];
  const site = await listen((req, res) => {
    hits.push(req.url!);
    if (req.url === '/') return page(res, '<a href="/r1">1</a><a href="/r2">2</a><a href="/r3">3</a><a href="/real">4</a>');
    if (/^\/r\d$/.test(req.url!)) { res.writeHead(302, { location: '/' }); return res.end(); }
    page(res, 'real');
  });
  try {
    const result = await runScan({ targetUrl: `${site.base}/`, extraHeaders: {}, config, maxPages: 3 });
    assert.equal(result.pages.length, 1);
    assert.ok(!hits.includes('/r3') && !hits.includes('/real'));
  } finally {
    site.close();
  }
});

const BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj';

test('F1: a PEM marker needs key material', () => {
  const ids = (s: string) => scanText(s).map((h) => h.ruleId);
  for (const benign of [
    'if (k.indexOf("-----BEGIN PRIVATE KEY-----") !== 0) throw 1',
    'const a="-----BEGIN PRIVATE KEY-----",b="-----END PRIVATE KEY-----",c="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"',
    'x.replace("-----BEGIN RSA PRIVATE KEY-----", "").replace(/\\s/g, "")',
  ]) assert.deepEqual(ids(benign), [], benign);
  for (const real of [
    `-----BEGIN PRIVATE KEY-----\n${BODY}\n-----END PRIVATE KEY-----`,
    `{"private_key":"-----BEGIN PRIVATE KEY-----\\n${BODY}\\n-----END PRIVATE KEY-----\\n"}`,
    `var k = "-----BEGIN RSA PRIVATE KEY-----\\n" + "${BODY}"`,
    `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB12\n\n${BODY}`,
  ]) assert.deepEqual(ids(real), ['private-key'], real);
  const redacted = redactText(`key -----BEGIN PRIVATE KEY-----\n${BODY}\nq83vEjRWeJA=\n-----END PRIVATE KEY----- end`);
  assert.equal(redacted, 'key [redacted] end');
  assert.ok(!JSON.stringify(scanText(`-----BEGIN PRIVATE KEY-----\n${BODY}`)).includes(BODY));
});

test('F2: public client keys are not leaks', () => {
  const anon = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from('{"role":"anon","ref":"abcdefgh"}').toString('base64url')}.c2lnbmF0dXJlMTIz`;
  for (const q of ['access_token=pk.eyJ1IjoiYSJ9.abcdefgh', 'apikey=pk_live_abc123', `apikey=${anon}`]) {
    assert.deepEqual(sensitiveQueryParams(`https://api.test/x?${q}`), [], q);
  }
  assert.equal(sensitiveQueryParams('https://api.test/x?access_token=sk.eyJ1IjoiYSJ9.abcdefgh').length, 1);
});

test('F2-F5: third-party, unsecured-spec and guest-token severities', async () => {
  const third = await listen((req, res) => {
    if (req.url!.startsWith('/asset')) return send(res, 200, 'image/svg+xml', '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>');
    if (req.url === '/api/keys') return json(res, 200, { password: 'hunter22' });
    json(res, 500, {});
  });
  const site = await listen((req, res) => {
    const url = req.url!.split('?')[0];
    if (url === '/') {
      return page(res, `<img src="${third.base}/asset?token=signed123abc"><script>
        for (const u of ['${third.base}/collect', '${third.base}/api/keys', '/api/guest/session', '/api/account']) fetch(u)</script>`);
    }
    if (url === '/openapi.json') return json(res, 200, { openapi: '3.0.0', paths: { '/api/products': { get: {} }, '/health': { get: {} } } });
    if (url === '/api/products' || url === '/health') return json(res, 200, [{ id: 1 }]);
    if (url === '/api/guest/session') return json(res, 200, { access_token: 'guest-abc123', apiKey: 'search-only-123' });
    if (url === '/api/account') return json(res, 200, { password_hash: '$2b$10$abc', email: 'a@b.test' });
    json(res, 404, {});
  }, 'localhost');
  try {
    const result = await runScan({ targetUrl: `${site.base}/`, extraHeaders: {}, config });
    const severities = (id: string) => [...new Set(of(result, id).map((f) => f.severity))];
    assert.deepEqual(severities('secrets/url-query-leak'), ['warning'], 'F2');
    assert.deepEqual(severities('layout/http-5xx-desktop'), ['info'], 'F3');
    assert.deepEqual(severities('api/unauth-endpoint'), ['warning'], 'F4');
    assert.deepEqual(of(result, 'api/unauth-endpoint').map((f) => new URL(f.location!).pathname), ['/api/products']);
    // F5: the first-party leak is reported once, by api-qa; a third party's by cors; the guest tokens by neither.
    assert.deepEqual(of(result, 'api/sensitive-field-leak').map((f) => new URL(f.location!).pathname), ['/api/account']);
    assert.deepEqual(of(result, 'cors/unauth-secrets').map((f) => new URL(f.location!).pathname), ['/api/keys']);
    assert.deepEqual(of(result, 'cors/unauth-pii').map((f) => new URL(f.location!).pathname), ['/api/account']);
    assert.ok(!of(result, 'cors/unauth-pii')[0].detail.includes('password'));
  } finally {
    site.close();
    third.close();
  }
});

test('F3: a 500 from the site itself is still critical', async () => {
  const site = await listen((req, res) => {
    if (req.url === '/') return page(res, `<script>fetch('/api/broken')</script>`);
    json(res, req.url === '/api/broken' ? 500 : 404, {});
  });
  try {
    const result = await runScan({ targetUrl: `${site.base}/`, extraHeaders: {}, config });
    assert.equal(of(result, 'layout/http-5xx-desktop')[0]?.severity, 'critical');
  } finally {
    site.close();
  }
});

test('F4: a declared security requirement is still critical', async () => {
  const site = await listen((req, res) => (req.url === '/' ? page(res, 'ok') : req.url === '/api/me' ? json(res, 200, { id: 1 }) : json(res, 404, {})));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-f4-'));
  const file = path.join(dir, 'openapi.json');
  fs.writeFileSync(file, JSON.stringify({ openapi: '3.0.0', paths: { '/api/me': { get: { security: [{ bearer: [] }] } } } }));
  try {
    const result = await runScan({ targetUrl: `${site.base}/`, extraHeaders: {}, config, openapi: file });
    assert.equal(of(result, 'api/unauth-endpoint')[0]?.severity, 'critical');
  } finally {
    site.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('F5: tokens are only benign on anonymous guest or search routes', () => {
  const body = { access_token: 'abc123', apiKey: 'k-123', password: 'p4ssword' };
  assert.deepEqual(sensitiveFields(body, { anonymous: true, path: '/api/guest/session' }), ['password']);
  assert.deepEqual(sensitiveFields(body, { anonymous: true, path: '/api/users' }), ['access_token', 'apiKey', 'password']);
  assert.deepEqual(sensitiveFields(body, { anonymous: false, path: '/api/auth/session' }), ['apiKey', 'password']);
  assert.deepEqual(sensitiveFields({ client_secret: 'pi_123_secret_abc' }, { anonymous: true }), []);
});

test('a slow or failing session-state read at the end never fails a finished scan', async () => {
  const slow = { storageState: () => new Promise<never>(() => { /* never settles */ }) };
  const broken = { storageState: () => Promise.reject(new Error('context closed')) };
  const good = { storageState: async () => ({ cookies: [{ name: 'sid', value: 'a-long-session-value', domain: 'a.test', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const }], origins: [] }) };
  const started = Date.now();
  const secrets = await refreshedSessionSecrets([slow, broken, good], 50);
  assert.ok(Date.now() - started < 2_000, 'it gave up on the stalled read quickly');
  assert.ok(secrets.includes('a-long-session-value'), 'the readable context still contributes its secrets');
  assert.deepEqual(await refreshedSessionSecrets([slow], 20), [], 'a stalled read alone yields nothing and does not throw');
});
