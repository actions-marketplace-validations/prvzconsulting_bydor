import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkPrivacyA11y, ESSENTIAL_COOKIE, isTrackingCookie } from '../src/checks/privacy-a11y';
import { applyConfig } from '../src/config';
import { fakeContext, html, ids, noCheckErrors, request, scanRoutes as scanAs, type Handler, type ScanOpts } from './helpers';

const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanAs(routes, path, { framework: ['gdpr'], ...opts });

const gdpr = (r: { findings: { category: string }[] }) => r.findings.filter((f) => f.category === 'gdpr') as import('../src/types').Finding[];

test('gdpr: tracking cookie names, and essential cookies are never tracking', () => {
  for (const name of ['_ga', '_gid', '_ga_ABC123XYZ', '_gat_gtag_UA_1', '_fbp', '_fbc', '_tt_enable_cookie', '_ttp', 'hubspotutk', 'ajs_anonymous_id', '_gcl_au', '_hjSessionUser_1', '_clck', 'IDE']) {
    assert.ok(isTrackingCookie(name), name);
  }
  for (const name of ['__Host-next-auth.csrf-token', '__Host-_ga', 'csrf_token', 'csrftoken', 'CSRF-TOKEN', 'session_id', 'sessionid', 'session', 'next-auth.session-token', 'sb-abcdef-auth-token', 'cf_clearance',
    'theme', 'locale', 'cart_id', 'JSESSIONID', '_gaming', 'gid', 'fbp']) {
    assert.ok(!isTrackingCookie(name), name);
  }
  for (const name of ['__Host-x', 'csrf_x', 'session_x', 'next-auth.x', 'sb-x', 'cf_clearance']) assert.ok(ESSENTIAL_COOKIE.test(name), name);
});

test('gdpr: every listed tracker host is flagged before consent', async () => {
  const hosts: [string, string][] = [
    ['https://www.google-analytics.com/g/collect', 'Google Analytics'], ['https://connect.facebook.net/en_US/fbevents.js', 'Meta Pixel'],
    ['https://analytics.tiktok.com/i18n/pixel/events.js', 'TikTok Pixel'], ['https://stats.g.doubleclick.net/j/collect', 'DoubleClick / Google Ads'],
    ['https://www.clarity.ms/tag/abc', 'Microsoft Clarity'], ['https://static.hotjar.com/c/hotjar-1.js', 'Hotjar'],
  ];
  for (const [url, name] of hosts) {
    const [hit] = await checkPrivacyA11y(fakeContext('https://shop.test/', { requests: [request(url)] }));
    assert.deepEqual([hit.id, hit.severity], ['gdpr/pre-consent-tracker', 'warning'], url);
    assert.ok(hit.detail.includes(name), `${name}: ${hit.detail}`);
  }
  for (const url of ['https://www.tiktok.com/embed/v2/1', 'https://www.google.com/maps/embed', 'https://fonts.googleapis.com/css', 'https://www.facebook.com/shop', 'https://notgoogle-analytics.com/x', 'https://cdn.shop.test/app.js']) {
    assert.deepEqual(ids(await checkPrivacyA11y(fakeContext('https://shop.test/', { requests: [request(url, 'document')] }))), [], url);
  }
});

test('gdpr: cookies from document.cookie and from Set-Cookie headers, including HttpOnly', async () => {
  const fromJs = await checkPrivacyA11y(fakeContext('https://shop.test/', { cookies: [{ name: '_ga', value: 'GA1.1.1.2' }, { name: '_fbp', value: 'fb.1' }] }));
  assert.match(fromJs[0].detail, /Cookies set: _fbp, _ga/);
  const fromHeader = await checkPrivacyA11y(fakeContext('https://shop.test/', { mainSetCookies: ['_gid=1; Path=/; HttpOnly; Secure', 'sid=1; Path=/'] }));
  assert.match(fromHeader[0].detail, /Cookies set: _gid/);
  const fromXhr = await checkPrivacyA11y(fakeContext('https://shop.test/', {
    resources: [{ url: 'https://shop.test/api', method: 'GET', status: 200, resourceType: 'fetch', contentType: '', headers: {}, setCookies: ['hubspotutk=abc; Path=/'], requestHeaders: {}, viewport: 'desktop' }],
  }));
  assert.match(fromXhr[0].detail, /hubspotutk/);
  const essential = await checkPrivacyA11y(fakeContext('https://shop.test/', {
    cookies: [{ name: 'csrf_token', value: 'abc12345' }, { name: 'session_id', value: 'abc12345' }],
    mainSetCookies: ['__Host-sid=1; Secure; Path=/', 'next-auth.session-token=x', 'sb-x-auth-token=y', 'cf_clearance=z'],
  }));
  assert.deepEqual(essential.map((f) => [f.id, f.severity]), [['gdpr/ok', 'pass']]);
});

test('gdpr: signed-in scans are skipped unless the module is named; none disables via the scanner filter', async () => {
  const trackers = [request('https://www.google-analytics.com/a.js')];
  assert.deepEqual(await checkPrivacyA11y(fakeContext('https://shop.test/', { requests: trackers }, { authenticated: true })), []);
  const forced = await checkPrivacyA11y(fakeContext('https://shop.test/', { requests: trackers }, { authenticated: true, compliance: { auto: false, modules: ['gdpr'] } }));
  assert.equal(forced[0].id, 'gdpr/pre-consent-tracker');
});

test('gdpr: ignoreRules silences the warning', async () => {
  const out = await checkPrivacyA11y(fakeContext('https://shop.test/', { requests: [request('https://www.google-analytics.com/a.js')] }));
  assert.equal(applyConfig(out, { ignoreRules: ['gdpr/*'], ignorePatterns: [] }).kept.length, 0);
  assert.equal(applyConfig(out, { ignoreRules: ['gdpr/pre-consent-tracker'], ignorePatterns: [] }).ignored, 1);
});

const PAGE = (script: string) => `<!doctype html><html lang="en"><head><title>Shop</title></head><body><main><h1>Shop</h1><p>Welcome</p>
  <button id="accept" type="button" style="min-height:32px;min-width:96px">Accept all cookies</button><script>${script}</script></main></body></html>`;

test('e2e: _fbp and _ga set before consent are flagged (JS cookie and Set-Cookie header)', async () => {
  const { result } = await scanRoutes({
    '/': (_q, res) => html(res, PAGE("document.cookie = '_fbp=fb.1.1700000000.123; path=/'; document.cookie = '_ga=GA1.1.123.456; path=/';"), { 'set-cookie': ['_gid=GA1.1.9; Path=/; HttpOnly', 'csrf_token=abc12345; Path=/'] }),
  }, '/');
  assert.deepEqual(noCheckErrors(result), []);
  const hit = gdpr(result).find((f) => f.id === 'gdpr/pre-consent-tracker')!;
  assert.equal(hit.severity, 'warning');
  for (const name of ['_fbp', '_ga', '_gid']) assert.ok(hit.detail.includes(name), `${name}: ${hit.detail}`);
  assert.ok(!hit.detail.includes('csrf_token'));
  assert.match(hit.detail, /never clicks a consent banner/);
});

test('e2e: only csrf_token and session_id cookies pass cleanly', async () => {
  const { result } = await scanRoutes({
    '/': (_q, res) => html(res, PAGE("document.cookie = 'session_id=abc12345; path=/';"), { 'set-cookie': ['csrf_token=abc12345; Path=/', '__Host-sid=1; Secure; Path=/', 'sb-proj-auth-token=eyJx; Path=/; HttpOnly'] }),
  }, '/');
  assert.deepEqual(ids(gdpr(result)), []);
  assert.deepEqual(gdpr(result).map((f) => f.id), ['gdpr/ok']);
});

test('e2e: passive by design, the consent button is never clicked', async () => {
  const { result, fixture } = await scanRoutes({
    // Only a click on the banner would set the cookie and hit the beacon.
    '/': (_q, res) => html(res, PAGE("document.getElementById('accept').addEventListener('click', function () { document.cookie = '_ga=GA1.1.1.1; path=/'; fetch('/consent-beacon'); });")),
    '/consent-beacon': (_q, res) => { res.writeHead(204); res.end(); },
  }, '/');
  assert.equal(fixture.hits.some((h) => h.url.startsWith('/consent-beacon')), false, 'the server never saw a click');
  assert.deepEqual(gdpr(result).map((f) => f.id), ['gdpr/ok']);
});

test('e2e: --compliance excludes gdpr when other modules are named, and none disables everything', async () => {
  const route = { '/': (_q: unknown, res: import('node:http').ServerResponse) => html(res, PAGE("document.cookie = '_ga=GA1.1.1.1; path=/';")) };
  const onlyPci = (await scanRoutes(route, '/', { framework: ['pci'] })).result;
  assert.equal(onlyPci.findings.some((f) => f.category === 'gdpr' || f.category === 'a11y' || f.category === 'hipaa'), false);
  const none = (await scanRoutes(route, '/', { framework: [] })).result;
  assert.deepEqual(none.findings.filter((f) => ['gdpr', 'a11y', 'hipaa', 'pci'].includes(f.category)), []);
  const only = (await scanRoutes(route, '/', { framework: ['gdpr'] })).result;
  assert.deepEqual(only.findings.filter((f) => ['a11y', 'hipaa', 'pci'].includes(f.category)), []);
  assert.ok(only.findings.some((f) => f.id === 'gdpr/pre-consent-tracker'));
});
