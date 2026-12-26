import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { checkHipaaHygiene } from '../src/checks/hipaa-hygiene';
import { checkPaymentHygiene, isRawCardInput, weakScriptPolicy } from '../src/checks/payment-hygiene';
import { checkPrivacyA11y } from '../src/checks/privacy-a11y';
import { redactText, redactUrl } from '../src/checks/secrets';
import { renderMarkdown } from '../src/reporter';
import { runScan } from '../src/scanner';
import type { CapturedResponse, Finding, ScanContext, Visit } from '../src/types';

const config = { ignoreRules: [], ignorePatterns: [] };
const request = (url: string, resourceType = 'script') => ({ url, method: 'GET', resourceType, isTarget: false, responded: true });
const emptyDom = { inputs: [], paymentForm: false, insecure: [], scripts: [], metaCsp: [], noLang: false, images: [], controls: [] };

/** A context around a fake page, so tracker and payment SDK hosts are never contacted. */
function context(url: string, visit: Partial<Visit> = {}, options: { authenticated?: boolean; dom?: object } = {}): ScanContext {
  const full = {
    url, route: url, mainHeaders: {}, requests: [], resources: [], consoleMessages: [], cookies: [],
    page: { evaluate: async () => ({ ...emptyDom, ...options.dom }) }, ...visit,
  } as unknown as Visit;
  return {
    targetUrl: url, origin: new URL(url).origin, visits: [full], resources: () => full.resources,
    authenticated: !!options.authenticated, hasCredentials: false, probe: async () => null,
  };
}
const found = (findings: Finding[]) => findings.filter((f) => f.severity !== 'pass').map((f) => [f.id, f.severity]);

test('payment: card field names', () => {
  const field = (attr: string, value: string) => ({ name: '', id: '', autocomplete: '', placeholder: '', [attr]: value });
  for (const [attr, value] of [['autocomplete', 'cc-number'], ['autocomplete', 'section-a cc-csc'], ['name', 'cardnumber'], ['name', 'card_number'],
    ['id', 'cardNumber'], ['name', 'cvv'], ['id', 'card-cvc'], ['placeholder', 'Card number'], ['name', 'payment[cc_number]']]) {
    assert.ok(isRawCardInput(field(attr, value)), value);
  }
  for (const value of ['account_number', 'accNumber', 'gift_card_number', 'libraryCardNumber', 'cv_content', 'cvUpload', 'phone_number', 'card_holder', 'discard_note']) {
    assert.ok(!isRawCardInput(field('name', value)), value);
  }
});

test('payment: script policy', () => {
  assert.equal(weakScriptPolicy(["default-src 'self'; script-src 'self' https://js.stripe.com"]), undefined);
  assert.equal(weakScriptPolicy(["script-src *, script-src 'self'"]), undefined, 'every policy applies');
  assert.match(weakScriptPolicy([])!, /no Content-Security-Policy/);
  assert.match(weakScriptPolicy(["script-src 'self' 'unsafe-eval'"])!, /unsafe-eval/);
  assert.match(weakScriptPolicy(['default-src *'])!, /\*/);
  assert.match(weakScriptPolicy(["frame-ancestors 'none'"])!, /does not restrict/);
});

test('payment: HTTP checkout, mixed content and unpinned scripts', async () => {
  const stripe = [request('https://js.stripe.com/v3/')];
  assert.deepEqual(found(await checkPaymentHygiene(context('http://shop.test/buy', { requests: stripe }))),
    [['payment/insecure-checkout', 'critical'], ['payment/checkout-csp-or-sri', 'warning']]);
  assert.deepEqual(found(await checkPaymentHygiene(context('http://localhost:3000/checkout', {}, { dom: { paymentForm: true } }))), []);
  assert.deepEqual(found(await checkPaymentHygiene(context('https://shop.test/checkout', {}, { dom: { insecure: ['http://cdn.test/a.js'] } }))),
    [['payment/insecure-checkout', 'critical']]);
  assert.deepEqual(found(await checkPaymentHygiene(context('https://shop.test/about', {}, { dom: { insecure: ['http://cdn.test/a.png'] } }))), []);

  const strict = { mainHeaders: { 'content-security-policy': "script-src 'self' https://js.stripe.com" }, requests: stripe };
  const scripts = [{ src: 'https://js.stripe.com/v3/', integrity: '' }, { src: 'https://cdn.other.test/lib.js', integrity: '' }, { src: 'https://shop.test/app.js', integrity: '' }];
  const [sri] = await checkPaymentHygiene(context('https://shop.test/pay', strict, { dom: { scripts } }));
  assert.equal(sri.id, 'payment/checkout-csp-or-sri');
  assert.match(sri.detail, /cdn\.other\.test/);
  assert.doesNotMatch(sri.detail, /stripe\.com\/v3|shop\.test\/app/);
});

test('hipaa: trackers and caching on portal or signed-in pages only', async () => {
  const requests = [request('https://www.googletagmanager.com/gtm.js'), request('https://connect.facebook.net/en_US/fbevents.js')];
  const doc: CapturedResponse = {
    url: 'https://clinic.test/patient/home', method: 'GET', status: 200, resourceType: 'document', contentType: 'text/html',
    headers: {}, setCookies: [], requestHeaders: {}, viewport: 'desktop',
  };
  const portal = await checkHipaaHygiene(context('https://clinic.test/patient/home', { requests, resources: [doc] }));
  assert.deepEqual(found(portal), [['hipaa/third-party-tracker', 'warning'], ['hipaa/cacheable-portal-page', 'warning']]);
  assert.match(portal[0].detail, /connect\.facebook\.net, googletagmanager\.com/);
  assert.deepEqual(found(await checkHipaaHygiene(context('https://clinic.test/blog', { requests }))), []);
  assert.deepEqual(found(await checkHipaaHygiene(context('https://clinic.test/blog', { requests }, { authenticated: true }))),
    [['hipaa/third-party-tracker', 'warning']]);
  const stored = { ...doc, headers: { 'cache-control': 'private, no-store' } };
  assert.deepEqual(found(await checkHipaaHygiene(context('https://clinic.test/portal', { resources: [stored] }))), []);
});

test('hipaa: PHI in URLs and console is critical and never echoed', async () => {
  const requests = [
    request('https://clinic.test/api/visit?patient_id=88231&page=2', 'fetch'),
    request('https://stats.test/c?dl=https%3A%2F%2Fclinic.test%2Fv%3Fmrn%3DA99812', 'image'),
  ];
  const consoleMessages = [{ type: 'log', text: 'loaded {patientId: 55120, diagnosis: "E11.9"}' }];
  const [hit] = await checkHipaaHygiene(context('https://clinic.test/blog', { requests, consoleMessages }));
  assert.deepEqual([hit.id, hit.severity], ['hipaa/phi-in-url-or-console', 'critical']);
  for (const name of ['patient_id', 'mrn', 'patientId', 'diagnosis']) assert.ok(hit.detail.includes(name), name);
  assert.doesNotMatch(JSON.stringify(hit), /88231|A99812|55120|E11\.9/);
  assert.doesNotMatch(redactUrl(requests[0].url) + redactUrl(requests[1].url) + redactText(consoleMessages[0].text), /88231|A99812|55120|E11/);

  const benign = [{ type: 'log', text: 'Loading prescription list; patientId: undefined' }];
  assert.deepEqual(found(await checkHipaaHygiene(context('https://clinic.test/', { consoleMessages: benign, requests: [request('https://clinic.test/a?mrn=')] }))), []);
});

test('gdpr: ad trackers before consent', async () => {
  const requests = [request('https://connect.facebook.net/en_US/fbevents.js'), request('https://stats.g.doubleclick.net/j/collect', 'fetch')];
  const cookies = [{ name: '_fbp', value: 'fb.1.2.3' }];
  const [hit] = await checkPrivacyA11y(context('https://shop.test/', { requests, cookies }));
  assert.deepEqual([hit.id, hit.severity], ['gdpr/pre-consent-tracker', 'warning']);
  assert.match(hit.detail, /DoubleClick \/ Google Ads, Meta Pixel; Cookies set: _fbp/);
  assert.deepEqual(found(await checkPrivacyA11y(context('https://shop.test/', { requests }, { authenticated: true }))), []);
  const harmless = [request('https://www.facebook.com/shop-page', 'document'), request('https://www.tiktok.com/embed/1', 'document')];
  assert.deepEqual(found(await checkPrivacyA11y(context('https://shop.test/', { requests: harmless }))), []);
});

async function scanPage(html: string, path = '/') {
  const server = http.createServer((req, res) => {
    res.writeHead(req.url === path ? 200 : 404, { 'content-type': 'text/html' });
    res.end(req.url === path ? html : '');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  try {
    return await runScan({ targetUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}${path}`, extraHeaders: {}, config, frameworks: path.includes('patient') ? ['hipaa', 'pci', 'gdpr', 'wcag'] : ['pci', 'gdpr', 'wcag'] });
  } finally {
    server.closeAllConnections();
    server.close();
  }
}
const compliance = (r: Awaited<ReturnType<typeof scanPage>>) => r.findings.filter((f) => ['pci', 'hipaa', 'gdpr', 'a11y'].includes(f.category));

test('scan: raw card inputs and axe-core WCAG violations on a real page', async () => {
  const result = await scanPage(`<!doctype html><html><body>
    <img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="20" height="20">
    <form><input name="card_number"><input autocomplete="cc-csc" name="security"><input type="hidden" name="cvv_nonce">
    <select name="country"><option>CA</option></select><input type="submit"></form></body></html>`, '/checkout');
  const of = compliance(result);
  const raw = of.find((f) => f.id === 'payment/raw-card-input')!;
  assert.equal(raw.severity, 'critical');
  assert.match(raw.detail, /card_number, security/);
  const wcag = of.filter((f) => f.id === 'a11y/wcag-violation');
  assert.ok(wcag.some((f) => f.severity === 'critical' && /image-alt/.test(f.remediation)), 'missing alt is critical');
  assert.ok(wcag.some((f) => f.severity === 'critical' && /`label`/.test(f.remediation)), 'missing labels are critical');
  assert.ok(wcag.some((f) => f.severity === 'warning' && /html-has-lang/.test(f.remediation)), 'missing lang is serious');
  assert.equal(of.some((f) => f.id === 'a11y/basic-wcag-sanity'), false, 'the hand-rolled check is gone');
  assert.match(renderMarkdown(result, 'critical'), /Compliance · PCI-DSS/);
  assert.match(renderMarkdown(result, 'critical'), /Compliance · WCAG/);
});

test('scan: an accessible page with hosted payment fields passes', async () => {
  const result = await scanPage(`<!doctype html><html lang="en"><head><title>Pay</title>
    <style>input,select{min-height:32px;margin:6px 0;display:block}</style></head><body><main><h1>Checkout</h1>
    <img alt="" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=">
    <label for="e">Email</label><input id="e"><label>Name <input name="n"></label><input aria-label="Search" type="search">
    <span id="q">Quantity</span><input aria-labelledby="q"><input type="hidden" name="h"><input style="display:none">
    <form id="checkout-form"><div id="card-element"></div></form></main></body></html>`);
  assert.deepEqual(found(compliance(result)), []);
  assert.deepEqual(compliance(result).map((f) => f.id).sort(), ['a11y/ok', 'gdpr/ok', 'payment/ok']);
});
