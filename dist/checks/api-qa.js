"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkApiQa = exports.sensitiveFields = void 0;
exports.hasContent = hasContent;
exports.parseSpec = parseSpec;
exports.loadSpec = loadSpec;
/**
 * API QA checks driven by an OpenAPI 3 / Swagger 2 document and observed /api traffic.
 * Read-only: only GET operations are called; the one POST is a fixed GraphQL introspection query.
 */
const fs = __importStar(require("node:fs"));
const path = __importStar(require("node:path"));
const crawler_1 = require("../crawler");
const secrets_1 = require("./secrets");
const async_1 = require("../utils/async");
const origin_1 = require("../utils/origin");
const sensitive_1 = require("../utils/sensitive");
Object.defineProperty(exports, "sensitiveFields", { enumerable: true, get: function () { return sensitive_1.sensitiveFields; } });
const MAX_OPERATIONS = 50;
const MAX_SPEC_BYTES = 10 * 1024 * 1024;
const PUBLIC_SEGMENT = /^(?:health|healthz|livez|readyz|ping|status|version|public|docs|openapi(?:\.json)?|swagger(?:\.json)?|\.well-known|auth|oauth2?|login|signin|signup|register|csrf)$/i;
const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'x-api-key'];
const INTROSPECTION = '{ __schema { queryType { name } } }';
/** False for {}, [], null and containers holding only those. */
function hasContent(v, depth = 0) {
    if (v === null || v === undefined || v === '')
        return false;
    if (typeof v !== 'object' || depth > 6)
        return true;
    return Object.values(v).some((x) => hasContent(x, depth + 1));
}
function deref(doc, node) {
    for (let i = 0; i < 10 && node && typeof node.$ref === 'string' && node.$ref.startsWith('#/'); i++) {
        node = node.$ref.slice(2).split('/').reduce((o, k) => o?.[k.replace(/~1/g, '/').replace(/~0/g, '~')], doc);
    }
    return node;
}
function exampleFor(doc, p) {
    const schema = deref(doc, p.schema) ?? {};
    const first = p.examples && deref(doc, Object.values(p.examples)[0])?.value;
    const v = [p.example, first, p['x-example'], schema.example, p.default, schema.default, p.enum?.[0], schema.enum?.[0]].find((x) => x !== undefined);
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean')
        return undefined;
    const s = String(v);
    return s && !/[/\\?#]|\.\./.test(s) ? s : undefined;
}
/** Only the path of a server URL is used, so a spec naming production never sends traffic there. */
function basePath(doc) {
    if (typeof doc.swagger === 'string')
        return typeof doc.basePath === 'string' ? doc.basePath : '';
    const server = doc.servers?.[0];
    if (typeof server?.url !== 'string')
        return '';
    const url = server.url.replace(/\{(\w+)\}/g, (_, name) => String(server.variables?.[name]?.default ?? ''));
    try {
        return new URL(url, 'http://spec.invalid/').pathname;
    }
    catch {
        return '';
    }
}
function parseSpec(doc) {
    const d = doc;
    const version = String(d?.openapi ?? d?.swagger ?? '');
    if (!d || typeof d !== 'object' || !/^[23]\./.test(version) || !d.paths || typeof d.paths !== 'object') {
        throw new Error('Not an OpenAPI 3.x or Swagger 2.0 JSON document.');
    }
    const base = basePath(d).replace(/\/+$/, '');
    const schemes = d.components?.securitySchemes ?? d.securityDefinitions ?? {};
    const isRequired = (s) => Array.isArray(s) && s.length > 0 && s.every((r) => r && Object.keys(r).length > 0);
    const methods = Object.values(d.paths).flatMap((item) => Object.values(item ?? {}));
    const declaresSecurity = isRequired(d.security) || methods.some((op) => isRequired(op?.security));
    const spec = { operations: [], skipped: 0, graphqlPaths: [] };
    for (const [template, raw] of Object.entries(d.paths)) {
        if (!template.startsWith('/'))
            continue;
        const item = deref(d, raw) ?? {};
        const full = `${base}${template}`;
        if (/graphql/i.test(full) && !full.includes('{'))
            spec.graphqlPaths.push(full);
        const op = item.get;
        if (!op || /graphql/i.test(full))
            continue;
        const params = new Map();
        for (const p of [...(item.parameters ?? []), ...(op.parameters ?? [])].map((x) => deref(d, x)))
            if (p?.name)
                params.set(`${p.in}:${p.name}`, p);
        let filled = full;
        const query = new URLSearchParams();
        let usable = true;
        for (const name of full.match(/\{[^}]+\}/g) ?? []) {
            const value = exampleFor(d, params.get(`path:${name.slice(1, -1)}`) ?? {});
            if (value === undefined)
                usable = false;
            else
                filled = filled.replace(name, encodeURIComponent(value));
        }
        for (const p of params.values()) {
            if (p.in !== 'query' || !p.required)
                continue;
            const value = exampleFor(d, p);
            if (value === undefined)
                usable = false;
            else
                query.set(p.name, value);
        }
        const target = query.size ? `${filled}?${query}` : filled;
        if (!usable || (0, crawler_1.isUnsafeUrl)(new URL(target, 'http://spec.invalid'))) {
            spec.skipped++;
            continue;
        }
        const security = op.security ?? d.security;
        spec.operations.push({
            path: target.replace(/^\/{2,}/, '/'),
            security: isRequired(security) ? 'required' : security !== undefined || declaresSecurity ? 'public' : 'unknown',
            usesBasic: (security ?? []).some((r) => Object.keys(r ?? {}).some((n) => schemes[n]?.type === 'basic' || String(schemes[n]?.scheme).toLowerCase() === 'basic')),
        });
    }
    return spec;
}
/** Loads --openapi from a file or URL. Failure is fatal: a gate that was asked for must not be skipped. */
async function loadSpec(source, origin, sameOriginHeaders, probe, send = fetch) {
    const shown = (0, secrets_1.redactUrl)(source);
    let text;
    try {
        if (probe && /^https?:\/\//i.test(source) && (0, origin_1.isSameOrigin)(source, origin)) {
            // Through the probe cache, so the site checks do not request the document again.
            const res = await probe(source);
            if (!res)
                throw new Error('unreachable');
            if (res.status < 200 || res.status >= 300)
                throw new Error(`HTTP ${res.status}`);
            text = res.body;
        }
        else if (/^https?:\/\//i.test(source)) {
            // Credentials are only sent when the document is served by the target itself.
            const headers = new URL(source).origin === origin ? sameOriginHeaders : undefined;
            const res = await send(source, { headers, redirect: headers ? 'manual' : 'follow', signal: AbortSignal.timeout(15_000) });
            if (!res.ok)
                throw new Error(`HTTP ${res.status}`);
            text = await res.text();
        }
        else {
            text = fs.readFileSync(path.resolve(source), 'utf8');
        }
    }
    catch (e) {
        throw new Error(`Could not load the OpenAPI document "${shown}": ${e.message.startsWith('HTTP') ? e.message : 'not readable or not reachable'}.`);
    }
    try {
        if (text.length > MAX_SPEC_BYTES)
            throw new Error();
        return parseSpec(JSON.parse(text.replace(/^﻿/, '')));
    }
    catch {
        throw new Error(`"${shown}" is not an OpenAPI 3.x / Swagger 2.0 JSON document (YAML is not supported).`);
    }
}
function parseJson(headers, body) {
    if (!body || !/json/i.test(headers['content-type'] ?? ''))
        return undefined;
    try {
        return JSON.parse(body.replace(/^\)\]\}',?\n/, ''));
    }
    catch {
        return undefined;
    }
}
const isSpecDocument = (json) => !!json && typeof json === 'object' && ('openapi' in json || 'swagger' in json);
const checkApiQa = async (ctx) => {
    const out = [];
    // The provided document wins over one discovered on the site.
    const specs = ctx.openapi ? [ctx.openapi] : [];
    for (const res of await (0, async_1.mapPool)(['/openapi.json', '/swagger.json'], async_1.PROBE_CONCURRENCY, (p) => ctx.probe(p))) {
        if (res?.status !== 200)
            continue;
        try {
            specs.push(parseSpec(JSON.parse(res.body)));
        }
        catch { /* SPA catch-all or unrelated JSON */ }
    }
    const operations = new Map();
    for (const s of specs)
        for (const op of s.operations)
            if (!operations.has(op.path))
                operations.set(op.path, op);
    const hygiene = { nosniff: new Set(), cache: new Set() };
    const leaks = new Map();
    const inspect = (url, headers, json, authenticated) => {
        const endpoint = (0, secrets_1.redactUrl)(url.split('?')[0]);
        if (isSpecDocument(json))
            return;
        const fields = (0, sensitive_1.sensitiveFields)(json, { anonymous: !authenticated, path: new URL(url).pathname });
        if (fields.length)
            leaks.set(endpoint, new Set([...(leaks.get(endpoint) ?? []), ...fields]));
        if ((headers['x-content-type-options'] ?? '').trim().toLowerCase() !== 'nosniff')
            hygiene.nosniff.add(endpoint);
        if ((authenticated || (0, sensitive_1.piiFields)(json).length > 0) && !/no-store/i.test(headers['cache-control'] ?? ''))
            hygiene.cache.add(endpoint);
    };
    // Spec endpoints.
    const list = [...operations.values()].slice(0, MAX_OPERATIONS);
    let answered = 0;
    const ok = (r) => !!r && r.status >= 200 && r.status < 300;
    const results = await (0, async_1.mapPool)(list, async_1.PROBE_CONCURRENCY, async (op) => {
        const url = new URL(op.path, ctx.origin);
        if (url.origin !== ctx.origin)
            return null;
        const anonymous = await ctx.probe(url.toString(), {}, { anonymous: true, dropBasic: op.usesBasic });
        const authed = ctx.hasCredentials ? await ctx.probe(url.toString()) : null;
        return { op, url, anonymous, authed };
    });
    for (const result of results) {
        if (!result)
            continue;
        const { op, url, anonymous, authed } = result;
        const status = anonymous?.status ?? 0;
        if ((status >= 200 && status < 300) || status === 401 || status === 403)
            answered++;
        const body = ok(anonymous) ? parseJson(anonymous.headers, anonymous.body) : undefined;
        if (ok(anonymous) && body !== undefined) {
            inspect(anonymous.url, anonymous.headers, body, false);
            const declared = op.security === 'required';
            const exposed = declared || (op.security === 'unknown' && !url.pathname.split('/').some((s) => PUBLIC_SEGMENT.test(s)));
            if (exposed && hasContent(body) && !isSpecDocument(body)) {
                const endpoint = (0, secrets_1.redactUrl)(url.toString());
                out.push({
                    id: 'api/unauth-endpoint', category: 'api', severity: declared ? 'critical' : 'warning',
                    title: 'API endpoint answered without authentication',
                    detail: `GET ${endpoint} returned ${anonymous.status} with JSON data and no credentials. ${declared ? 'The API document says this operation requires authentication.' : 'The API document declares no security, so confirm this route is meant to be public.'}`,
                    remediation: 'Require authentication and return 401/403. If the route is meant to be public, declare `security: []` on it in the spec.',
                    location: endpoint, routes: [endpoint],
                });
            }
        }
        const json = ok(authed) ? parseJson(authed.headers, authed.body) : undefined;
        if (ok(authed) && json !== undefined)
            inspect(authed.url, authed.headers, json, true);
    }
    // API responses the browser saw.
    const seenApi = ctx.resources().filter((r) => ['xhr', 'fetch'].includes(r.resourceType) && /\/api\/|\/graphql/i.test(new URL(r.url).pathname) && (0, origin_1.isFirstParty)(r.url, ctx.targetUrl));
    let inspected = 0;
    for (const r of seenApi) {
        const json = r.status >= 200 && r.status < 300 ? parseJson(r.headers, r.body) : undefined;
        if (json === undefined)
            continue;
        inspected++;
        inspect(r.url, r.headers, json, CREDENTIAL_HEADERS.some((h) => !!r.requestHeaders[h]));
    }
    // GraphQL introspection, on the target origin only.
    const graphql = new Set();
    for (const s of specs)
        for (const p of s.graphqlPaths)
            graphql.add(new URL(p, ctx.origin).toString());
    for (const v of ctx.visits)
        for (const r of v.requests) {
            const u = new URL(r.url);
            if ((0, origin_1.isSameOrigin)(r.url, ctx.origin) && /\/graphql\/?$/i.test(u.pathname))
                graphql.add(`${u.origin}${u.pathname}`);
        }
    const introspects = (r) => !!(r && r.status === 200 && parseJson(r.headers, r.body)?.data?.__schema?.queryType);
    const endpoints = [...graphql].filter((g) => (0, origin_1.isSameOrigin)(g, ctx.origin)).slice(0, 5);
    const open = await (0, async_1.mapPool)(endpoints, async_1.PROBE_CONCURRENCY, async (endpoint) => {
        const get = new URL(endpoint);
        get.searchParams.set('query', INTROSPECTION);
        return introspects(await ctx.probe(get.toString(), {}, { anonymous: true })) ||
            introspects(await ctx.probe(endpoint, {}, { anonymous: true, graphqlQuery: INTROSPECTION }));
    });
    for (const endpoint of endpoints.filter((_, i) => open[i])) {
        out.push({
            id: 'api/graphql-introspection', category: 'api', severity: 'warning',
            title: 'GraphQL schema introspection is enabled',
            detail: `${(0, secrets_1.redactUrl)(endpoint)} returned its schema to an unauthenticated introspection query.`,
            remediation: 'Disable introspection outside development, or require authentication for it.',
            location: (0, secrets_1.redactUrl)(endpoint), routes: [(0, secrets_1.redactUrl)(endpoint)],
        });
    }
    for (const [endpoint, fields] of leaks) {
        out.push({
            id: 'api/sensitive-field-leak', category: 'api', severity: 'critical',
            title: 'Sensitive fields serialized in an API response',
            detail: `${endpoint} returned unredacted field(s): ${[...fields].join(', ')}.`,
            remediation: 'Remove these fields from the response serializer (use an explicit allowlist of output fields), and rotate anything already exposed.',
            location: endpoint, routes: [endpoint],
        });
    }
    const group = (set, title, problem, remediation) => {
        if (!set.size)
            return;
        const all = [...set].sort();
        out.push({
            id: 'api/cache-or-nosniff', category: 'api', severity: 'warning', title,
            detail: `${problem}: ${all.slice(0, 6).join(', ')}${all.length > 6 ? ` (+${all.length - 6} more)` : ''}`,
            remediation, location: all.join(' '), routes: all,
        });
    };
    group(hygiene.nosniff, 'API JSON without X-Content-Type-Options: nosniff', 'Missing on', 'Send `X-Content-Type-Options: nosniff` on every API response.');
    group(hygiene.cache, 'Authenticated or personal API JSON may be cached', 'No `Cache-Control: no-store` on', 'Send `Cache-Control: no-store` on authenticated and personal-data responses.');
    if (list.length && answered === 0) {
        out.push({
            id: 'api/spec-mismatch', category: 'api', severity: 'warning',
            title: 'No endpoint from the API document could be reached',
            detail: `None of ${list.length} GET operation(s) returned 2xx, 401 or 403 on ${ctx.origin}, so authentication was not verified.`,
            remediation: 'Check that the document matches this deployment (servers/basePath) and that the API is on the same origin as the target URL.',
        });
    }
    const skipped = specs.reduce((n, s) => n + s.skipped, 0) + Math.max(0, operations.size - list.length);
    if (skipped) {
        out.push({
            id: 'api/not-tested', category: 'api', severity: 'info',
            title: `${skipped} GET operation(s) were not tested`,
            detail: `Skipped because a required parameter has no example value, the path looks state-changing, or the ${MAX_OPERATIONS}-operation limit was reached.`,
            remediation: 'Add `example` values for path and required query parameters to include them.',
        });
    }
    if ((list.length || inspected || graphql.size) && !out.some((f) => f.severity === 'critical' || f.severity === 'warning')) {
        out.push({
            id: 'api/ok', category: 'api', severity: 'pass', title: 'API QA checks passed',
            detail: `${list.length} spec GET operation(s), ${inspected} observed API response(s), ${graphql.size} GraphQL endpoint(s).`, remediation: '—',
        });
    }
    return out;
};
exports.checkApiQa = checkApiQa;
