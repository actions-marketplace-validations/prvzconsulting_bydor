"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkPaymentHygiene = void 0;
exports.isRawCardInput = isRawCardInput;
exports.weakScriptPolicy = weakScriptPolicy;
const async_1 = require("../utils/async");
const origin_1 = require("../utils/origin");
const modes_1 = require("../utils/modes");
const secrets_1 = require("./secrets");
const SDK_DOMAINS = ['stripe.com', 'paypal.com', 'paypalobjects.com', 'braintreegateway.com', 'adyen.com', 'squareup.com', 'squarecdn.com'];
const SDK_TYPES = new Set(['document', 'script', 'xhr', 'fetch']);
const CHECKOUT_SEGMENT = /^(?:checkout|payments?|pay|billing|cart)(?:[-_.]|$)/i;
// Words that make "... card number" something other than a payment card.
const OTHER_CARDS = new Set(['gift', 'loyalty', 'member', 'membership', 'library', 'reward', 'rewards', 'id', 'sim', 'insurance', 'business', 'report', 'health']);
const words = (s) => s.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** True when the input's own attributes say it takes a card number or security code. */
function isRawCardInput(input) {
    if (/(?:^|\s)cc-(?:number|csc|exp(?:-month|-year)?)(?:\s|$)/i.test(input.autocomplete))
        return true;
    return [input.name, input.id, input.placeholder].some((attr) => {
        const w = words(attr);
        return w.some((word, i) => {
            if (/^(?:card)?(?:cvv|cvc)2?$|^(?:cccsc|cccvv|cccvc|ccnumber|ccnum|cardnumber|creditcardnumber)$/.test(word)) {
                return !OTHER_CARDS.has(w[i - 1]);
            }
            if (/^(?:cc|card)(?:exp|expiry|expiration|expdate)(?:month|year|mm|yy|yyyy)?$/.test(word) && !OTHER_CARDS.has(w[i - 1]))
                return true;
            if (word === 'cc' && /^(?:number|num|csc|exp|expiry|expiration)$/.test(w[i + 1] ?? ''))
                return true;
            if (word === 'card' && /^(?:exp|expiry|expiration)$/.test(w[i + 1] ?? '') && !OTHER_CARDS.has(w[i - 1]))
                return true;
            return word === 'card' && /^(?:number|num|no|cvv|cvc)$/.test(w[i + 1] ?? '') && !OTHER_CARDS.has(w[i - 1]);
        });
    });
}
/** Describes what is wrong when a page's policies do not restrict scripts; undefined when they do. */
function weakScriptPolicy(policies) {
    const problems = policies.flatMap((p) => p.split(',')).filter((p) => p.trim()).map((policy) => {
        const directives = new Map(policy.split(';').map((d) => d.trim().split(/\s+/)).map(([name, ...v]) => [name.toLowerCase(), v]));
        const sources = directives.get('script-src') ?? directives.get('default-src');
        if (!sources)
            return 'a Content-Security-Policy that does not restrict scripts';
        const bad = sources.filter((s) => s === '*' || s.toLowerCase() === "'unsafe-eval'");
        return bad.length ? `a script-src that allows ${bad.join(' and ')}` : '';
    });
    if (!problems.length)
        return 'no Content-Security-Policy';
    return problems.every(Boolean) ? problems[0] : undefined; // all policies apply, so one strict one is enough
}
const readDom = (visit) => (0, async_1.withTimeout)(visit.page.evaluate(() => {
    const attr = (el, name) => el.getAttribute(name) ?? '';
    return {
        inputs: Array.from(document.querySelectorAll('input'))
            .filter((i) => !['hidden', 'checkbox', 'radio', 'button', 'submit'].includes(i.type))
            .map((i) => ({ name: attr(i, 'name'), id: i.id, autocomplete: attr(i, 'autocomplete'), placeholder: attr(i, 'placeholder') })),
        paymentForm: Array.from(document.forms).some((f) => /checkout|payment/i.test(`${f.getAttribute('action') ?? ''} ${f.id} ${f.className} ${f.getAttribute('name') ?? ''}`)),
        insecure: Array.from(document.querySelectorAll('script[src],iframe[src],img[src],link[rel="stylesheet"][href],form[action]'))
            .map((el) => attr(el, el.tagName === 'LINK' ? 'href' : el.tagName === 'FORM' ? 'action' : 'src').trim())
            .filter((u) => /^http:\/\//i.test(u)),
        scripts: Array.from(document.querySelectorAll('script[src]')).map((s) => ({ src: s.src, integrity: s.integrity })),
        metaCsp: Array.from(document.querySelectorAll('meta[http-equiv="content-security-policy" i]')).map((m) => attr(m, 'content')),
    };
}), 10_000);
const checkPaymentHygiene = async (ctx) => {
    const route = ctx.visits[0].url;
    const checkoutRoute = (0, modes_1.forced)(ctx, 'pci') || new URL(route).pathname.split('/').some((s) => CHECKOUT_SEGMENT.test(s));
    const sdks = new Set();
    const cardFields = new Set();
    const insecure = new Set();
    const unpinned = new Set();
    const metaCsp = [];
    let paymentForm = false;
    let unread = false;
    for (const visit of ctx.visits) {
        for (const r of visit.requests) {
            const sdk = SDK_TYPES.has(r.resourceType) && SDK_DOMAINS.find((d) => (0, origin_1.onDomain)(r.url, [d]));
            if (sdk)
                sdks.add(sdk);
            if (checkoutRoute && r.resourceType !== 'document' && /^http:/i.test(r.url) && !(0, origin_1.isLoopback)(r.url))
                insecure.add((0, secrets_1.redactUrl)(r.url));
        }
        const dom = await readDom(visit).catch(() => undefined);
        if (!dom) {
            unread = true;
            continue;
        }
        for (const input of dom.inputs.filter(isRawCardInput))
            cardFields.add(input.name || input.id || input.autocomplete || input.placeholder);
        paymentForm ||= dom.paymentForm;
        // Blocked or upgraded mixed content may never appear as an http request, so read the markup too.
        if (checkoutRoute)
            for (const u of dom.insecure)
                if (!(0, origin_1.isLoopback)(u))
                    insecure.add((0, secrets_1.redactUrl)(u));
        for (const s of dom.scripts) {
            if (/^https:/i.test(s.src) && !s.integrity && !(0, origin_1.isFirstParty)(s.src, route) && !(0, origin_1.onDomain)(s.src, SDK_DOMAINS))
                unpinned.add((0, secrets_1.redactUrl)(s.src));
        }
        metaCsp.push(...dom.metaCsp);
    }
    const out = [];
    const add = (id, severity, title, detail, remediation) => out.push({ id: `payment/${id}`, category: 'pci', severity, title, detail, remediation, location: ctx.targetUrl });
    const list = (s) => [...s].slice(0, 3).join(', ') + (s.size > 3 ? ` (+${s.size - 3} more)` : '');
    const plainPage = /^http:/i.test(route) && !(0, origin_1.isLoopback)(route) && (sdks.size > 0 || paymentForm || cardFields.size > 0);
    if (plainPage || insecure.size) {
        add('insecure-checkout', 'critical', 'Payment or checkout page is not fully encrypted', [plainPage ? `The page is served over plain HTTP: ${(0, secrets_1.redactUrl)(route)}` : '', insecure.size ? `Plain-HTTP resources or form targets: ${list(insecure)}` : ''].filter(Boolean).join('. '), 'Serve the whole checkout, including every script, frame, image and form target, over HTTPS.');
    }
    if (cardFields.size) {
        add('raw-card-input', 'critical', 'Card data is entered directly into the merchant page', `Card number or security code field(s) outside a hosted payment iframe: ${list(cardFields)}.`, 'Collect card data with your processor’s hosted fields (Stripe Elements, Braintree Hosted Fields, Adyen secured fields) so it never touches your page.');
    }
    if (sdks.size) {
        const headerCsp = ctx.visits[0].mainHeaders['content-security-policy'];
        const csp = weakScriptPolicy([...(headerCsp ? [headerCsp] : []), ...metaCsp]);
        if (csp || unpinned.size) {
            add('checkout-csp-or-sri', 'warning', 'Scripts on a payment page are not locked down', [csp ? `Payment SDK (${[...sdks].sort().join(', ')}) loaded with ${csp}` : '', unpinned.size ? `Third-party scripts without integrity: ${list(unpinned)}` : ''].filter(Boolean).join('. '), "Send a CSP whose script-src names only the hosts you need, without `*` or `'unsafe-eval'`, and add `integrity` to static third-party scripts (PCI-DSS 6.4.3).");
        }
    }
    if (unread)
        add('not-analyzed', 'info', 'A page could not be read for card fields', 'The page did not respond in time.', 'Review this page’s payment fields manually.');
    else if (!out.length && (sdks.size || paymentForm || checkoutRoute)) {
        add('ok', 'pass', 'Checkout hygiene checks passed', 'No plain-HTTP resources, raw card fields or unrestricted scripts seen.', '—');
    }
    return out;
};
exports.checkPaymentHygiene = checkPaymentHygiene;
