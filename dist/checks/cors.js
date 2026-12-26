"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkCors = void 0;
const secrets_1 = require("./secrets");
const async_1 = require("../utils/async");
const origin_1 = require("../utils/origin");
const sensitive_1 = require("../utils/sensitive");
const listed_1 = require("../utils/listed");
const EVIL_ORIGIN = 'https://bydor-probe.invalid';
// Salesforce Aura (/aura, /s/sfsites/aura) and Lightning Web Runtime (/webruntime/) endpoints count as APIs too.
const API_RE = /\/api\/|\/graphql|\/(?:sfsites\/)?aura\/?$|\/webruntime\//i;
const hasAuth = (r) => !!(r.requestHeaders['authorization'] || r.requestHeaders['cookie'] || r.requestHeaders['x-api-key']);
const checkCors = async (ctx) => {
    const isApi = (url, type) => ['xhr', 'fetch'].includes(type) && API_RE.test(new URL(url).pathname);
    // Whatever its address looks like, a request the page made to its own site that answered with JSON is an API.
    const apis = ctx.resources().filter((r) => isApi(r.url, r.resourceType)
        || (['xhr', 'fetch'].includes(r.resourceType) && /json/i.test(r.contentType) && (0, origin_1.isFirstParty)(r.url, ctx.targetUrl)));
    // Requests that were attempted but never answered (DNS, network, CORS block, timeout).
    const answered = new Set(ctx.visits.flatMap((v) => v.requests).filter((r) => r.responded).map((r) => `${r.method} ${r.url}`));
    const unanswered = new Map();
    for (const v of ctx.visits)
        for (const r of v.requests) {
            if (!isApi(r.url, r.resourceType) || r.responded || answered.has(`${r.method} ${r.url}`))
                continue;
            const url = (0, secrets_1.redactUrl)(r.url);
            unanswered.set(`${r.method} ${url}`, `${r.method} ${url} (${r.failure ?? 'no response during scan'})`);
        }
    const out = [];
    if (unanswered.size) {
        const list = [...unanswered.values()];
        out.push({
            id: 'cors/unreachable', category: 'cors', severity: 'info',
            title: `${list.length} /api or GraphQL request(s) got no response, so CORS could not be verified`,
            ...(0, listed_1.listed)(list),
            remediation: 'Confirm these hosts are correct and reachable from the scan machine, then re-run.',
            location: [...unanswered.keys()].join(' '),
        });
    }
    if (apis.length === 0) {
        if (out.length === 0) {
            out.push({
                id: 'cors/none', category: 'cors', severity: 'pass', title: 'No API requests discovered',
                detail: 'Nothing to inspect for CORS/data exposure during page load.', remediation: '—',
            });
        }
        return out;
    }
    const endpoints = [...new Map(apis.map((r) => [r.url.split('?')[0], r])).values()];
    const probed = await (0, async_1.mapPool)(endpoints, async_1.PROBE_CONCURRENCY, (r) => {
        const endpoint = r.url.split('?')[0];
        return (0, origin_1.isSameOrigin)(endpoint, ctx.origin) ? ctx.probe(endpoint, { origin: EVIL_ORIGIN }) : Promise.resolve(null);
    });
    for (const [i, r] of endpoints.entries()) {
        const endpoint = r.url.split('?')[0];
        const bad = (id, title, detail) => !out.some((f) => f.id === `cors/${id}` && f.location === endpoint) &&
            out.push({
                id: `cors/${id}`, category: 'cors', severity: 'critical', title, detail: `${detail} (${(0, secrets_1.redactUrl)(endpoint)})`,
                remediation: 'Replace wildcard/reflected origins with an explicit allowlist of trusted origins; never combine credentials with `*` or a reflected Origin.',
                location: endpoint,
            });
        const check = (acao, acac, how, reflected) => {
            if (!acao)
                return;
            if (acao === '*' && acac === 'true')
                bad('wildcard-credentials', 'CORS allows any origin together with credentials', `${how}: Access-Control-Allow-Origin: * + Allow-Credentials: true`);
            else if (acac === 'true' && (reflected || acao === 'null'))
                bad('reflected-origin-credentials', 'CORS reflects arbitrary Origin with credentials', `${how}: Access-Control-Allow-Origin: ${acao} + Allow-Credentials: true`);
        };
        check(r.headers['access-control-allow-origin'], r.headers['access-control-allow-credentials'], 'observed response', false);
        const p = probed[i];
        if (p)
            check(p.headers['access-control-allow-origin'], p.headers['access-control-allow-credentials'], `probe with Origin ${EVIL_ORIGIN}`, p.headers['access-control-allow-origin'] === EVIL_ORIGIN);
    }
    // Unauthenticated responses that contain sensitive-looking fields.
    for (const r of endpoints) {
        if (hasAuth(r) || r.status < 200 || r.status >= 300 || !r.body || !/json/i.test(r.contentType))
            continue;
        let json;
        try {
            json = JSON.parse(r.body);
        }
        catch {
            continue;
        }
        // Secrets on the site's own hosts are reported once, by the API QA check (api/sensitive-field-leak).
        const path = new URL(r.url).pathname;
        const secret = (0, origin_1.isFirstParty)(r.url, ctx.targetUrl) ? [] : (0, sensitive_1.sensitiveFields)(json, { anonymous: true, path });
        const pii = (0, sensitive_1.piiFields)(json);
        if (secret.length || pii.length) {
            out.push({
                id: secret.length ? 'cors/unauth-secrets' : 'cors/unauth-pii',
                category: 'cors', severity: secret.length ? 'critical' : 'warning',
                title: 'Sensitive-looking JSON returned without authentication',
                detail: `${(0, secrets_1.redactUrl)(r.url.split('?')[0])} answered a request with no Authorization/cookie and exposed fields: ${[...new Set([...secret, ...pii])].join(', ')}.`,
                remediation: 'Require authentication/authorization on this endpoint and return only the fields the caller needs.',
                location: r.url,
            });
        }
    }
    if (out.every((f) => f.severity === 'info')) {
        out.push({
            id: 'cors/ok', category: 'cors', severity: 'pass', title: `CORS and data exposure OK on ${endpoints.length} API endpoint(s)`,
            detail: endpoints.map((e) => new URL(e.url).pathname).join(', '), remediation: '—',
        });
    }
    return out;
};
exports.checkCors = checkCors;
