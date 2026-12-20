"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkHeaders = exports.SF_SCRIPT_READABLE = void 0;
const async_1 = require("../utils/async");
const origin_1 = require("../utils/origin");
const SESSIONISH = /csrf|xsrf/i;
/** Salesforce platform cookies that page scripts are meant to read, so a missing HttpOnly is expected. */
exports.SF_SCRIPT_READABLE = /^(?:sid_Client|oid|BrowserId|BrowserId_sec|inst|CookieConsentPolicy|LSKey-.*|renderCtx|pctrk)$/i;
function cookieFindings(cookies, isHttps, url) {
    const out = [];
    const seen = new Set();
    for (const c of cookies) {
        const [nameValue, ...attrs] = c.split(';').map((s) => s.trim());
        const name = nameValue.split('=')[0];
        if (!name || seen.has(name))
            continue;
        seen.add(name);
        const flags = attrs.map((a) => a.toLowerCase());
        const sameSite = flags.find((f) => f.startsWith('samesite='))?.split('=')[1];
        const problems = [];
        const readable = exports.SF_SCRIPT_READABLE.test(name);
        if (!flags.includes('httponly') && !SESSIONISH.test(name)) {
            if (readable) {
                out.push({
                    id: 'headers/cookie-flags', category: 'headers', severity: 'info',
                    title: `Salesforce cookie \`${name}\` is script-readable (no HttpOnly)`,
                    detail: `Set-Cookie from ${url}: Salesforce platform cookies like this one are read by page scripts by design.`,
                    remediation: 'No action needed unless you see it on a non-Salesforce page. The session cookie `sid` is the one that must be HttpOnly.',
                    location: `${url} cookie:${name}`,
                });
            }
            else
                problems.push('HttpOnly');
        }
        if (isHttps && !flags.includes('secure'))
            problems.push('Secure');
        if (!sameSite)
            problems.push('SameSite');
        else if (sameSite === 'none' && !flags.includes('secure'))
            problems.push('Secure (required with SameSite=None)');
        if (problems.length) {
            out.push({
                id: `headers/cookie-flags`, category: 'headers', severity: 'warning',
                title: `Cookie \`${name}\` is missing ${problems.join(', ')}`,
                detail: `Set-Cookie from ${url} lacks: ${problems.join(', ')}.`,
                remediation: name.toLowerCase() === 'sid' && problems.includes('HttpOnly')
                    ? 'In Salesforce Setup open Session Settings and enable "Require HttpOnly attribute"; also keep "Require secure connections (HTTPS)" on.'
                    : `Set the cookie with \`HttpOnly; Secure; SameSite=Lax\` (or Strict) in your framework's session/cookie config.`,
                location: `${url} cookie:${name}`,
            });
        }
    }
    return out;
}
const checkHeaders = async (ctx) => {
    const desktop = ctx.visits[0];
    const h = desktop.mainHeaders;
    const isHttps = ctx.origin.startsWith('https:');
    const out = [];
    const ok = [];
    const url = ctx.targetUrl;
    const csp = h['content-security-policy'];
    const add = (id, title, detail, remediation) => out.push({ id: `headers/${id}`, category: 'headers', severity: 'warning', title, detail, remediation, location: url });
    if (!csp) {
        add('csp-missing', 'Content-Security-Policy header missing', 'No CSP on the main document, so injected scripts run unrestricted.', "Send `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` and tighten for your CDNs.");
    }
    else
        ok.push('CSP');
    const hsts = h['strict-transport-security'];
    if (!hsts) {
        const overHttp = !isHttps;
        add('hsts-missing', 'Strict-Transport-Security header missing', overHttp ? 'Target is served over plain HTTP (HSTS only takes effect over HTTPS) - verify this on the HTTPS deployment.' : 'Browsers can be downgraded to HTTP on first visit.', 'Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` from your HTTPS origin.');
        if (overHttp)
            out[out.length - 1].severity = 'info';
    }
    else {
        const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
        if (age < 15552000)
            add('hsts-weak', 'Strict-Transport-Security max-age is too short', `max-age=${age} (< 180 days).`, 'Use `max-age=31536000` or longer.');
        else
            ok.push('HSTS');
    }
    if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp ?? '')) {
        add('xfo-missing', 'Clickjacking protection missing (X-Frame-Options / frame-ancestors)', 'The page can be embedded in a hostile iframe.', 'Send `X-Frame-Options: DENY` or CSP `frame-ancestors \'none\'`.');
    }
    else
        ok.push('X-Frame-Options');
    if ((h['x-content-type-options'] ?? '').toLowerCase() !== 'nosniff') {
        add('xcto-missing', 'X-Content-Type-Options: nosniff missing', 'Browsers may MIME-sniff responses into executable types.', 'Send `X-Content-Type-Options: nosniff`.');
    }
    else
        ok.push('X-Content-Type-Options');
    if (!h['referrer-policy']) {
        add('referrer-policy-missing', 'Referrer-Policy header missing', 'Full URLs (possibly with tokens) may leak via the Referer header.', 'Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).');
    }
    else
        ok.push('Referrer-Policy');
    // Cookies from the main document and any same-origin response we observed.
    const cookies = [...desktop.mainSetCookies];
    for (const r of ctx.resources())
        if ((0, origin_1.isSameOrigin)(r.url, ctx.origin))
            cookies.push(...r.setCookies);
    out.push(...cookieFindings(cookies, isHttps, url));
    if (cookies.length && !out.some((f) => f.id === 'headers/cookie-flags'))
        ok.push('Cookie flags');
    // Exposed sensitive files. Content is validated so SPA catch-all 200s are not false positives.
    const probes = [
        { path: '/.env', id: 'exposed-env', severity: 'critical', what: 'Environment file',
            test: (b, ct) => !/html/i.test(ct) && !/^\s*</.test(b) && /^[A-Za-z_][A-Za-z0-9_]*\s*=/m.test(b),
            fix: 'Block dotfiles at the web server/CDN, remove the file from the deploy artifact, and rotate every secret it contained.' },
        { path: '/.git/config', id: 'exposed-git', severity: 'critical', what: 'Git repository metadata',
            test: (b) => /\[(core|remote ")/i.test(b),
            fix: 'Exclude `.git` from the deploy artifact and deny `/.git` at the web server; rotate any credentials in the repo history.' },
        { path: '/swagger.json', id: 'exposed-swagger', severity: 'warning', what: 'Swagger/OpenAPI document',
            test: (b) => isApiDoc(b), fix: 'Restrict API docs to authenticated/internal users or disable them in non-dev environments.' },
        { path: '/openapi.json', id: 'exposed-openapi', severity: 'warning', what: 'OpenAPI document',
            test: (b) => isApiDoc(b), fix: 'Restrict API docs to authenticated/internal users or disable them in non-dev environments.' },
    ];
    const exposedOk = [];
    const responses = await (0, async_1.mapPool)(probes, async_1.PROBE_CONCURRENCY, (p) => ctx.probe(p.path));
    for (const [i, p] of probes.entries()) {
        const res = responses[i];
        if (res && res.status === 200 && p.test(res.body, res.headers['content-type'] ?? '')) {
            out.push({
                id: `headers/${p.id}`, category: 'headers', severity: p.severity,
                title: `${p.what} publicly readable at ${p.path}`,
                detail: `GET ${res.url} returned 200 with matching content.`,
                remediation: p.fix, location: res.url,
            });
        }
        else
            exposedOk.push(p.path);
    }
    if (exposedOk.length === probes.length)
        ok.push('No exposed /.env, /.git/config, swagger/openapi');
    if (ok.length) {
        out.push({
            id: 'headers/ok', category: 'headers', severity: 'pass',
            title: 'Passed header/exposure checks', detail: ok.join(', '), remediation: '—',
        });
    }
    return out;
};
exports.checkHeaders = checkHeaders;
function isApiDoc(body) {
    try {
        const j = JSON.parse(body);
        return !!j && typeof j === 'object' && ('swagger' in j || 'openapi' in j);
    }
    catch {
        return false;
    }
}
