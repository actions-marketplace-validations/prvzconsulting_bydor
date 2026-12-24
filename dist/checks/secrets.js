"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkSecrets = exports.VENDOR_SCRIPT = void 0;
exports.isPublicClientKey = isPublicClientKey;
exports.scanText = scanText;
exports.redactText = redactText;
exports.scanConsoleMessage = scanConsoleMessage;
exports.sensitiveQueryParams = sensitiveQueryParams;
exports.redactUrl = redactUrl;
exports.possibleSecrets = possibleSecrets;
const origin_1 = require("../utils/origin");
const sensitive_1 = require("../utils/sensitive");
const defaultRedact = (m) => `${m.slice(0, 7)}…[${m.length} chars]`;
// Only high-risk SERVER secrets. Deliberately absent: Stripe pk_live_, Firebase apiKey, Supabase anon JWT.
const RULES = [
    { id: 'stripe-secret-key', title: 'Stripe live secret/restricted key exposed', re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{10,}\b/g },
    { id: 'aws-access-key', title: 'AWS access key ID exposed', re: /\bAKIA[0-9A-Z]{16}\b/g },
    { id: 'github-token', title: 'GitHub token exposed', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g },
    { id: 'anthropic-key', title: 'Anthropic API key exposed', re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{32,}\b/g },
    { id: 'openai-key', title: 'OpenAI API key exposed', re: /\b(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,}|sk-[A-Za-z0-9]{48})\b/g },
    // Other AI providers. Shapes follow the vendors' documented prefixes (and the Nuclei key templates for OpenAI).
    { id: 'huggingface-token', title: 'Hugging Face access token exposed', re: /\bhf_[A-Za-z0-9]{34}\b/g },
    { id: 'replicate-token', title: 'Replicate API token exposed', re: /\br8_[A-Za-z0-9]{37}\b/g },
    { id: 'groq-key', title: 'Groq API key exposed', re: /\bgsk_[A-Za-z0-9]{52}\b/g },
    { id: 'xai-key', title: 'xAI API key exposed', re: /\bxai-[A-Za-z0-9]{80}\b/g },
    // Other services. Each shape needs a vendor prefix (or, for Mailgun, the vendor's name close by) so ordinary ids do not match.
    { id: 'slack-token', title: 'Slack token exposed', re: /\bxox[abposr]-\d{8,}-[A-Za-z0-9-]{10,}/g },
    { id: 'slack-webhook', title: 'Slack incoming webhook URL exposed', re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/g },
    { id: 'sendgrid-key', title: 'SendGrid API key exposed', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g },
    { id: 'gitlab-token', title: 'GitLab access token exposed', re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
    { id: 'npm-token', title: 'npm access token exposed', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
    { id: 'shopify-token', title: 'Shopify access token exposed', re: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g },
    { id: 'supabase-secret-key', title: 'Supabase secret key exposed', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
    { id: 'twilio-api-key', title: 'Twilio API key exposed', re: /(?<![A-Za-z0-9_-])SK[0-9a-f]{32}(?![A-Za-z0-9_-])/g },
    { id: 'google-oauth-secret', title: 'Google OAuth client secret exposed', re: /\bGOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])/g },
    { id: 'mailgun-key', title: 'Mailgun API key exposed', re: /(?<=mailgun[\s\S]{0,60})(?<![A-Za-z0-9_-])key-[0-9a-f]{32}(?![A-Za-z0-9_-])/gi },
    {
        id: 'database-uri',
        title: 'Database connection string with credentials exposed',
        re: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|rediss?):\/\/[^\s:/@'"`<>]*:[^\s@'"`<>]+@[^\s'"`<>]+/g,
        redact: (m) => m.replace(/(:\/\/[^:]*:)[^@]+@/, '$1****@'),
    },
    {
        id: 'private-key',
        title: 'PEM private key exposed',
        // The marker alone is a constant in every crypto library, so key material must follow it.
        // Separators may be real or escaped newlines, or string concatenation.
        re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\s|\\[rn]|["'`+]|(?:Proc-Type|DEK-Info|Version|Comment|Charset):[^\r\n\\]*)*(?:[A-Za-z0-9+=]|\\?\/){40,}(?:(?:\s|\\[rn])+(?:[A-Za-z0-9+=]|\\?\/)+)*(?:(?:\s|\\[rn])*-----END [A-Z ]*KEY(?: BLOCK)?-----)?/g,
        redact: (m) => `${/^-----[^-]+-----/.exec(m)[0]}…[key material]`,
    },
];
const PLACEHOLDER = /EXAMPLE|XXXXXXXX|(?:your[_-]?(?:key|secret|password)|<[^>]+>|\$\{|\{\{)/;
const PLACEHOLDER_PASSWORDS = /^(?:password|pass|passwd|secret|changeme|\*+|x+|user|username|<.*>|\$\{.*\}|\{\{.*\}\}|\[.*\])$/i;
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
/** Client-side keys that are meant to be visible: Stripe publishable, Mapbox public, Firebase, Supabase anon. */
function isPublicClientKey(value) {
    if (/^(?:pk_(?:live|test)_\w+|pk\.eyJ[\w.-]+|AIza[\w-]+)$/.test(value))
        return true;
    return /^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$/.test(value) && decodeJwtPayload(value)?.role === 'anon';
}
function decodeJwtPayload(jwt) {
    try {
        const part = jwt.split('.')[1];
        return JSON.parse(Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    }
    catch {
        return null;
    }
}
/** Pure function so it can be unit-tested without a browser. */
function scanText(text) {
    const hits = [];
    for (const rule of RULES) {
        for (const m of text.matchAll(rule.re)) {
            const v = m[0];
            if (PLACEHOLDER.test(v))
                continue;
            if (rule.id === 'database-uri') {
                const pw = /:\/\/[^:]*:([^@]+)@/.exec(v)?.[1] ?? '';
                if (PLACEHOLDER_PASSWORDS.test(pw))
                    continue;
            }
            hits.push({ ruleId: rule.id, title: rule.title, preview: (rule.redact ?? defaultRedact)(v) });
        }
    }
    for (const m of text.matchAll(JWT_RE)) {
        const payload = decodeJwtPayload(m[0]);
        if (payload && payload.role === 'service_role') {
            hits.push({ ruleId: 'supabase-service-role', title: 'Supabase service_role JWT exposed', preview: defaultRedact(m[0]) });
        } // role "anon" (and any other JWT) is intentionally ignored
    }
    return hits;
}
const BEARER_RE = /\bbearer\s+([A-Za-z0-9._~+/-]{16,}=*)/gi;
// Labels specific enough that any non-trivial value after them is a credential.
const STRONG_LABEL_RE = /\b(password|passwd|pwd|client[ _-]?secret|(?:reset|access|refresh|auth|session)[ _-]?token|api[ _-]?key|session[ _-]?id)\b["']?\s*[:=]\s*["']?([^\s"',;{}()<>]{4,})/gi;
// Generic labels: the value must also look random (contain a digit).
const WEAK_LABEL_RE = /\b(token|secret|pw)\b["']?\s*[:=]\s*["']?([^\s"',;{}()<>]{8,})/gi;
const NOT_A_VALUE = /^(?:undefined|null|true|false|none|empty|missing|required|invalid|incorrect|expired|changed|updated|hidden|redacted|not|too|must|does|is|\*+|x+|\.+|\[.*|<.*|\$\{.*)/i;
const COOKIE_DUMP_RE = /\b(?:document\.cookie|cookies?)\b["']?\s*[:=]?\s*["']?((?:session|sess|sid|auth|token|jwt|connect\.sid|[\w-]*(?:session|token|auth)[\w-]*)=[^;\s"']{6,})/gi;
/** Locates secrets/credentials/cookie values inside free text such as a console message. */
function findSensitive(text, cookies = []) {
    const spans = [];
    const add = (start, value, what) => {
        if (!isPublicClientKey(value.replace(/^[\w.-]*(?:token|session|auth)[\w.-]*=/i, '')))
            spans.push({ start, end: start + value.length, what });
    };
    const tail = (m, value) => m.index + m[0].lastIndexOf(value);
    for (const rule of RULES)
        for (const m of text.matchAll(rule.re))
            if (!PLACEHOLDER.test(m[0]))
                add(m.index, m[0], rule.title.replace(/ exposed$/, ''));
    for (const m of text.matchAll(JWT_RE))
        if (decodeJwtPayload(m[0])?.role !== 'anon')
            add(m.index, m[0], 'JWT');
    for (const m of text.matchAll(BEARER_RE))
        if (/\d/.test(m[1]))
            add(tail(m, m[1]), m[1], 'bearer token');
    for (const m of text.matchAll(STRONG_LABEL_RE)) {
        const isPassword = /^(?:password|passwd|pwd)$/i.test(m[1]);
        if (NOT_A_VALUE.test(m[2]) || (!isPassword && m[2].length < 8))
            continue;
        add(tail(m, m[2]), m[2], m[1].toLowerCase());
    }
    for (const m of text.matchAll(WEAK_LABEL_RE))
        if (!NOT_A_VALUE.test(m[2]) && /\d/.test(m[2]))
            add(tail(m, m[2]), m[2], m[1].toLowerCase());
    for (const m of text.matchAll(COOKIE_DUMP_RE))
        add(tail(m, m[1]), m[1], 'cookie dump');
    for (const c of cookies) {
        if (c.value.length < 8)
            continue;
        const pair = `${c.name}=${c.value}`;
        const i = text.indexOf(pair);
        if (i >= 0)
            add(i, pair, 'document.cookie value');
    }
    return spans;
}
/** Replaces anything sensitive in free text so reports never re-leak it. */
function redactText(text, cookies = []) {
    let out = '';
    let pos = 0;
    for (const s of findSensitive(text, cookies).sort((a, b) => a.start - b.start || b.end - a.end)) {
        if (s.end <= pos)
            continue;
        if (s.start >= pos)
            out += text.slice(pos, s.start) + '[redacted]';
        pos = s.end;
    }
    return (0, sensitive_1.redactPhi)(out + text.slice(pos));
}
function scanConsoleMessage(text, cookies = []) {
    const spans = findSensitive(text, cookies);
    if (!spans.length)
        return null;
    const preview = redactText(text, cookies).replace(/\s+/g, ' ').trim();
    return { kinds: [...new Set(spans.map((s) => s.what))], preview: preview.length > 160 ? `${preview.slice(0, 160)}…` : preview };
}
const SENSITIVE_PARAM = /(?:^|[?&])(pw|password|passwd|secret|token|access_token|api_key|apikey|session|auth)=/i;
const PASSWORD_PARAM = /^(?:pw|password|passwd|secret)$/i;
/** Returns the sensitive parameter names in a URL's query string (empty when none). Public client keys do not count. */
function sensitiveQueryParams(url) {
    let u;
    try {
        u = new URL(url);
    }
    catch {
        return [];
    }
    if (!SENSITIVE_PARAM.test(u.search))
        return [];
    const out = [];
    for (const [name, value] of u.searchParams) {
        if (!SENSITIVE_PARAM.test(`?${name}=`))
            continue;
        if (isPublicClientKey(value))
            continue;
        // An empty password is still a password-in-URL code path; flags like auth=1 are not credentials.
        if (!PASSWORD_PARAM.test(name) && /^(?:|true|false|0|1|null|undefined)$/i.test(value))
            continue;
        out.push({ name, empty: value === '' });
    }
    return out;
}
/** Masks sensitive query values (and any secret elsewhere in the URL). */
function redactUrl(url) {
    const masked = url.replace(/([?&](?:pw|password|passwd|secret|token|access_token|api_key|apikey|session|auth)=)[^&#]+/gi, '$1[redacted]');
    return redactText(masked);
}
// The general rule, for services with no named rule above: a secret-sounding name given a random-looking literal. It is a
// doubt, not a proof, so it is only ever reported as info.
const ASSIGNMENT = /(?<![\w$.-])["']?([A-Za-z_$][\w$.-]{0,60})["']?\s*[:=]\s*(["'`])([^"'`\\\r\n\s(){}<>;,]{12,200})\2/g;
const SECRET_NAME = /(?:password|passwd|pwd|secret|secretkey|(?:secret|private|admin|master|server)apikey|privatekey|accesstoken|authtoken|refreshtoken|bearertoken|token)$/;
/** Names of values that look like secrets and are meant to be seen, or are not credentials. */
const HARMLESS_NAME = /csrf|xsrf|public|publishable|sitekey|anon|recaptcha|captcha|search|analytics|tracking|design|page|next|continuation|cursor|sync|stylesheet/;
/** Vendor libraries: their constants are not the site's secrets. */
exports.VENDOR_SCRIPT = /(?:^|\/)(?:jquery|react|react-dom|vue|angular|lodash|moment|bootstrap|vendors?|chunk-vendors|polyfills?|gtm|gtag|analytics)(?:[.~_-][^/]*)?\.m?js$|\/(?:node_modules|vendors?)\//i;
function looksRandom(v) {
    if (!/[A-Za-z]/.test(v) || !/\d/.test(v) || /^(?:https?:|\/|\.|#)/i.test(v) || new Set(v).size < 8)
        return false;
    const counts = new Map();
    for (const c of v)
        counts.set(c, (counts.get(c) ?? 0) + 1);
    let bits = 0;
    for (const n of counts.values())
        bits -= (n / v.length) * Math.log2(n / v.length);
    return bits >= 3;
}
/** Names that hold a possible secret. Only names are returned, never values. Values a named rule reports are left to it. */
function possibleSecrets(text) {
    const names = new Set();
    // Cloudflare Web Analytics puts its public site token in this attribute.
    const code = text.replace(/data-cf-beacon=(["'])[^\r\n]*?\1/g, '');
    for (const [, name, , value] of code.matchAll(ASSIGNMENT)) {
        const key = name.toLowerCase().replace(/[_$.-]/g, '');
        if (!SECRET_NAME.test(key) || HARMLESS_NAME.test(key))
            continue;
        if (PLACEHOLDER.test(value) || isPublicClientKey(value) || !looksRandom(value) || scanText(value).length)
            continue;
        names.add(name);
    }
    return [...names];
}
const REMEDIATION = 'Treat the secret as compromised: rotate/revoke it now, remove it from client-side code and build output, load it only server-side via environment variables, and purge it from git history and CI caches.';
const checkSecrets = async (ctx) => {
    const byRule = new Map();
    for (const r of ctx.resources()) {
        if (!r.body || !['document', 'script', 'xhr', 'fetch'].includes(r.resourceType))
            continue;
        for (const hit of scanText(r.body)) {
            const e = byRule.get(hit.ruleId) ?? { title: hit.title, locations: new Map() };
            const where = redactUrl(r.url);
            if (!e.locations.has(where))
                e.locations.set(where, hit.preview);
            byRule.set(hit.ruleId, e);
        }
    }
    const out = [];
    for (const [ruleId, e] of byRule) {
        const locs = [...e.locations.entries()];
        out.push({
            id: `secrets/${ruleId}`, category: 'secrets', severity: 'critical', title: e.title,
            detail: locs.slice(0, 3).map(([u, p]) => `\`${p}\` in ${u}`).join('; ') + (locs.length > 3 ? ` (+${locs.length - 3} more)` : ''),
            remediation: REMEDIATION,
            location: locs.map(([u]) => u).join(' '),
        });
    }
    // Credentials in outgoing request URLs, including requests that never got a response.
    // A token on a third party's URL is often a signed asset link, so only that case is a warning.
    const leaks = { critical: new Map(), warning: new Map() };
    for (const v of ctx.visits)
        for (const r of v.requests) {
            if (r.isTarget)
                continue; // the operator typed this URL
            const params = sensitiveQueryParams(r.url);
            if (!params.length)
                continue;
            const url = redactUrl(r.url);
            const thirdParty = !(0, origin_1.isFirstParty)(r.url, ctx.origin) && !params.some((p) => PASSWORD_PARAM.test(p.name));
            const notes = [
                url.startsWith('http://') ? 'sent over plain HTTP' : '',
                params.some((p) => p.empty) ? `${params.filter((p) => p.empty).map((p) => p.name).join(', ')} was empty in this scan session` : '',
            ].filter(Boolean);
            leaks[thirdParty ? 'warning' : 'critical'].set(`${r.method} ${url}`, `${r.method} ${url}${notes.length ? ` (${notes.join('; ')})` : ''}`);
        }
    for (const severity of ['critical', 'warning']) {
        if (!leaks[severity].size)
            continue;
        const list = [...leaks[severity].values()];
        out.push({
            id: 'secrets/url-query-leak', category: 'secrets', severity,
            title: severity === 'critical' ? 'Sensitive data sent in a request URL query string' : 'Token in a third-party request URL',
            detail: list.slice(0, 3).join('; ') + (list.length > 3 ? ` (+${list.length - 3} more)` : ''),
            remediation: severity === 'critical'
                ? 'Never put passwords, tokens or keys in URLs (they land in server, proxy and browser logs). Send them in an HTTPS request body or Authorization header.'
                : 'Confirm this is a short-lived, narrowly scoped signed URL or public token. Otherwise move it out of the URL.',
            location: [...leaks[severity].keys()].join(' '),
        });
    }
    const logged = new Set();
    for (const v of ctx.visits)
        for (const m of v.consoleMessages) {
            // The browser's own notices (a blocked request, say) quote addresses; the site did not write them.
            if (m.fromBrowser)
                continue;
            const hit = scanConsoleMessage(m.text, v.cookies);
            // Redacted previews are identical for per-load values such as random tokens, so this de-duplicates them.
            if (hit)
                logged.add(`console.${m.type === 'warning' ? 'warn' : m.type}: ${hit.preview}`);
        }
    if (logged.size) {
        const list = [...logged];
        out.push({
            id: 'secrets/console-leak', category: 'secrets', severity: 'critical',
            title: 'Secrets or cookies written to the browser console',
            detail: list.slice(0, 3).join(' | ') + (list.length > 3 ? ` (+${list.length - 3} more)` : ''),
            remediation: 'Remove console logging of tokens, passwords and document.cookie from production builds, and rotate anything already logged.',
            location: ctx.targetUrl,
        });
    }
    // The site's own pages and scripts only. API responses carry session tokens by design.
    const doubts = new Map();
    for (const r of ctx.resources()) {
        if (!r.body || !['document', 'script'].includes(r.resourceType) || !(0, origin_1.isFirstParty)(r.url, ctx.origin))
            continue;
        if (exports.VENDOR_SCRIPT.test(r.url.split('?')[0]))
            continue;
        const names = possibleSecrets(r.body);
        if (!names.length)
            continue;
        const where = redactUrl(r.url);
        doubts.set(where, new Set([...(doubts.get(where) ?? []), ...names]));
    }
    if (doubts.size) {
        const list = [...doubts].map(([url, names]) => `${[...names].slice(0, 5).map((n) => `\`${n}\``).join(', ')} in ${url}`);
        out.push({
            id: 'secrets/possible-secret', category: 'secrets', severity: 'info',
            title: 'Possible secret in page code, please check',
            detail: `${list.slice(0, 3).join('; ')}${list.length > 3 ? ` (+${list.length - 3} more files)` : ''}. The name suggests a credential and the value looks random. Bydor cannot tell whether it is one; values are not shown.`,
            remediation: 'Look at each named value. If it is a private credential, rotate it and move it to the server. If it is meant to be public, allow it with ignoreRules.',
            location: [...doubts.keys()].join(' '),
        });
    }
    if (out.length === 0) {
        out.push({
            id: 'secrets/none', category: 'secrets', severity: 'pass',
            title: 'No leaked secrets of the kinds Bydor checks for',
            detail: 'Scanned scripts, inline HTML, XHR/fetch responses, outgoing URLs and console output for known key formats (cloud, payment, AI, code hosting, messaging and database credentials). A key in any other format is not detected. Public client keys (Stripe pk_live, Firebase apiKey, Supabase anon) are intentionally ignored.',
            remediation: '—',
        });
    }
    return out;
};
exports.checkSecrets = checkSecrets;
