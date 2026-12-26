import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkPaymentHygiene, isRawCardInput } from '../src/checks/payment-hygiene';
import { fakeContext, html, ids, noCheckErrors, request, scanRoutes as scanAs, type Handler, type ScanOpts } from './helpers';

const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanAs(routes, path, { framework: ['pci'], ...opts });
import type { Finding } from '../src/types';

const field = (attr: string, value: string) => ({ name: '', id: '', autocomplete: '', placeholder: '', [attr]: value });
const pci = (findings: Finding[]) => findings.filter((f) => f.category === 'pci');

test('pci: card number, CVV and expiry fields are raw card inputs', () => {
  for (const [attr, value] of [
    ['autocomplete', 'cc-number'], ['autocomplete', 'cc-csc'], ['autocomplete', 'cc-exp'], ['autocomplete', 'cc-exp-month'], ['autocomplete', 'cc-exp-year'], ['autocomplete', 'section-blue shipping cc-number'],
    ['name', 'cardnumber'], ['name', 'card_number'], ['name', 'cardNumber'], ['name', 'card-number'], ['id', 'cvv'], ['id', 'cvc2'], ['name', 'card_cvv'], ['name', 'security_code_cvc'],
    ['name', 'cc_number'], ['name', 'ccnumber'], ['name', 'cc-exp'], ['name', 'card_expiry'], ['name', 'cardExpiry'], ['name', 'card-exp-month'], ['name', 'cc_expiration'],
    ['placeholder', 'Card number'], ['placeholder', 'CVV'], ['name', 'payment[card][number]'.replace(/\[|\]/g, '_')],
  ]) assert.ok(isRawCardInput(field(attr, value)), `${attr}=${value}`);
});

test('pci: gift cards, promo codes, loyalty ids, zip codes and look-alikes are not card fields', () => {
  for (const value of [
    'promo_code', 'promoCode', 'coupon', 'coupon_code', 'discount', 'voucher', 'gift_card_number', 'giftcard', 'gift-card-number', 'giftCardNumber', 'gift_card_pin', 'loyalty_id', 'loyaltyCardNumber', 'loyalty_card_number',
    'membership_card_number', 'library_card_number', 'reward_card_number', 'insurance_card_number', 'sim_card_number',
    'zip', 'zipcode', 'postal_code', 'billing_zip', 'postcode', 'card_holder', 'cardholder_name', 'card_name', 'name_on_card', 'discard_note', 'account_number', 'phone_number', 'cv_upload', 'expiry_date', 'product_expiry',
    'passport_expiry', 'gift_card_expiry', 'promo_expiry', 'license_expiration',
  ]) {
    assert.ok(!isRawCardInput(field('name', value)), `name=${value}`);
    assert.ok(!isRawCardInput(field('id', value)), `id=${value}`);
  }
  assert.ok(!isRawCardInput(field('placeholder', 'Promo code')));
  assert.ok(!isRawCardInput(field('placeholder', 'Gift card number')));
  assert.ok(!isRawCardInput(field('placeholder', 'Zip / postal code')));
  assert.ok(!isRawCardInput(field('autocomplete', 'postal-code')));
  assert.ok(!isRawCardInput(field('autocomplete', 'cc-name')), 'cardholder name is not card data');
});

test('pci: checkout routes and forced activation', async () => {
  const mixed = { dom: { insecure: ['http://cdn.test/a.js'] } };
  for (const path of ['/checkout', '/billing/address', '/pay', '/payments', '/cart', '/cart/review', '/checkout-v2']) {
    assert.deepEqual(ids(await checkPaymentHygiene(fakeContext(`https://shop.test${path}`, {}, mixed))), ['payment/insecure-checkout:critical'], path);
  }
  for (const path of ['/', '/about', '/blog/paying-it-forward', '/shop/cartography']) {
    assert.deepEqual(ids(await checkPaymentHygiene(fakeContext(`https://shop.test${path}`, {}, mixed))), [], path);
  }
  const forced = { ...mixed, compliance: { auto: false, modules: ['pci' as const] } };
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('https://shop.test/about', {}, forced))), ['payment/insecure-checkout:critical']);
  assert.deepEqual((await checkPaymentHygiene(fakeContext('https://shop.test/about', {}, { compliance: forced.compliance }))).map((f) => f.id), ['payment/ok']);
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('http://localhost:3000/checkout', {}, { dom: { insecure: ['http://localhost:3000/a.js', 'http://127.0.0.1/b.js'] } }))), [], 'loopback hosts are test hosts');
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('http://localhost:3000/checkout', {}, mixed))), ['payment/insecure-checkout:critical'], 'a real http host is still mixed content');
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('http://127.0.0.1:8080/pay', { requests: [request('http://127.0.0.1:8080/app.js')] }))), []);
});

test('pci: Stripe and Braintree checkout with CSP and SRI is clean; each missing piece is flagged', async () => {
  const csp = "default-src 'self'; script-src 'self' https://js.stripe.com https://js.braintreegateway.com";
  const pinned = [{ src: 'https://js.stripe.com/v3/', integrity: '' }, { src: 'https://js.braintreegateway.com/web/3/js/client.min.js', integrity: '' }, { src: 'https://cdn.shop.test/lib.js', integrity: 'sha384-abc' }, { src: 'https://shop.test/app.js', integrity: '' }];
  for (const sdk of ['https://js.stripe.com/v3/', 'https://js.braintreegateway.com/web/3/js/client.min.js', 'https://checkoutshopper-live.adyen.com/sdk.js', 'https://js.squareup.com/v2/paymentform', 'https://www.paypal.com/sdk/js']) {
    const clean = await checkPaymentHygiene(fakeContext('https://shop.test/checkout', { mainHeaders: { 'content-security-policy': csp }, requests: [request(sdk)] }, { dom: { scripts: pinned } }));
    assert.deepEqual(clean.map((f) => [f.id, f.severity]), [['payment/ok', 'pass']], sdk);
  }
  const base = { requests: [request('https://js.stripe.com/v3/')] };
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('https://shop.test/checkout', base))), ['payment/checkout-csp-or-sri:warning']);
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('https://shop.test/checkout', { ...base, mainHeaders: { 'content-security-policy': "script-src *" } }))), ['payment/checkout-csp-or-sri:warning']);
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('https://shop.test/checkout', { ...base, mainHeaders: { 'content-security-policy': "script-src 'self' 'unsafe-eval'" } }))), ['payment/checkout-csp-or-sri:warning']);
  const noSri = await checkPaymentHygiene(fakeContext('https://shop.test/checkout', { ...base, mainHeaders: { 'content-security-policy': csp } }, { dom: { scripts: [{ src: 'https://cdn.evil.test/a.js', integrity: '' }] } }));
  assert.match(noSri[0].detail, /cdn\.evil\.test/);
  assert.doesNotMatch(noSri[0].detail, /stripe/);
  // CSP delivered as a meta tag counts.
  assert.deepEqual(ids(await checkPaymentHygiene(fakeContext('https://shop.test/checkout', base, { dom: { metaCsp: ["script-src 'self' https://js.stripe.com"] } }))), []);
  // Plain HTTP checkout with an SDK is critical.
  assert.ok(ids(await checkPaymentHygiene(fakeContext('http://shop.test/checkout', base))).includes('payment/insecure-checkout:critical'));
});

test('pci: a page that cannot be read says so instead of passing', async () => {
  const ctx = fakeContext('https://shop.test/checkout');
  ctx.visits[0].page = { evaluate: async () => { throw new Error('closed'); } } as never;
  assert.deepEqual((await checkPaymentHygiene(ctx)).map((f) => f.id), ['payment/not-analyzed']);
});

const CHECKOUT = (inner: string, extra = '') => `<!doctype html><html lang="en"><head><title>Checkout</title>
  <style>input,select,button{min-height:32px;margin:6px 0;display:block}</style>${extra}</head><body><main><h1>Checkout</h1><form id="checkout-form">${inner}</form></main></body></html>`;

test('e2e: a raw cc-number input on the host page is critical', async () => {
  const { result } = await scanRoutes({
    '/checkout': (_q, res) => html(res, CHECKOUT('<label for="n">Card number</label><input id="n" autocomplete="cc-number"><label for="c">CVC</label><input id="c" name="cvc">')),
  }, '/checkout');
  assert.deepEqual(noCheckErrors(result), []);
  assert.deepEqual(ids(pci(result.findings)), ['payment/raw-card-input:critical']);
  assert.match(pci(result.findings)[0].detail, /\bn, cvc\b/);
});

test('e2e: hosted fields in an iframe with CSP and SRI pass with zero false positives', async () => {
  const csp = "default-src 'self'; script-src 'self'; frame-src 'self'";
  const { result } = await scanRoutes({
    '/checkout': (_q, res) => html(res, CHECKOUT('<iframe title="Secure card fields" src="/hosted-fields" width="320" height="120"></iframe><button type="submit">Pay</button>',
      '<script src="/app.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script>'), { 'content-security-policy': csp }),
    '/hosted-fields': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Hosted</title></head><body><label for="n">Card number</label><input id="n" autocomplete="cc-number"><label for="c">CVC</label><input id="c" autocomplete="cc-csc"></body></html>'),
    '/app.js': (_q, res) => { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end('1;'); },
  }, '/checkout');
  assert.deepEqual(ids(pci(result.findings)), []);
  assert.deepEqual(pci(result.findings).map((f) => f.id), ['payment/ok']);
});

test('e2e: promo code, gift card, loyalty id and zip inputs are not flagged', async () => {
  const { result } = await scanRoutes({
    '/checkout': (_q, res) => html(res, CHECKOUT(`
      <label for="p">Promo code</label><input id="p" name="promo_code">
      <label for="g">Gift card number</label><input id="g" name="gift_card_number">
      <label for="l">Loyalty ID</label><input id="l" name="loyalty_id">
      <label for="z">ZIP</label><input id="z" name="billing_zip" autocomplete="postal-code">
      <label for="h">Name on card</label><input id="h" name="card_holder" autocomplete="cc-name">`)),
  }, '/checkout');
  assert.deepEqual(ids(pci(result.findings)), []);
  assert.deepEqual(pci(result.findings).map((f) => f.id), ['payment/ok']);
});

test('e2e: --compliance gating on a checkout page', async () => {
  const route = { '/checkout': (_q: unknown, res: import('node:http').ServerResponse) => html(res, CHECKOUT('<input name="card_number" aria-label="Card number">')) };
  const off = (await scanRoutes(route, '/checkout', { framework: ['gdpr'] })).result;
  assert.deepEqual(pci(off.findings), []);
  const on = (await scanRoutes(route, '/checkout', { framework: ['pci'] })).result;
  assert.deepEqual(ids(pci(on.findings)), ['payment/raw-card-input:critical']);
});
