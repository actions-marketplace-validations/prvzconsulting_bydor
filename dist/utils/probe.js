"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CREDENTIAL_HEADER = void 0;
exports.createProber = createProber;
const MAX_PROBE_BYTES = 10 * 1024 * 1024 + 1; // one past the OpenAPI document limit
const PROBE_TIMEOUT_MS = 10_000;
/** Header names that look like they carry a credential. */
exports.CREDENTIAL_HEADER = /^(?:authorization|cookie)$|api[-_]?key|access[-_]?key|secret|token|session|jwt|^x-auth/i;
/** Reads at most `max` bytes, so an endless response cannot fill memory. */
async function readCapped(res, max) {
    if (!res.body)
        return '';
    const chunks = [];
    let size = 0;
    const reader = res.body.getReader();
    while (size < max) {
        const { done, value } = await reader.read();
        if (done)
            break;
        chunks.push(value);
        size += value.length;
    }
    if (size >= max)
        await reader.cancel();
    return Buffer.concat(chunks).subarray(0, max).toString('utf8');
}
/** Returns a factory: `forOrigin(origin)` probes that origin, sharing one cache. */
function createProber(config) {
    const cache = new Map();
    const withoutCredentials = Object.fromEntries(Object.entries(config.extraHeaders).filter(([k]) => !exports.CREDENTIAL_HEADER.test(k)));
    const send = config.fetch ?? fetch;
    return (origin) => (pathOrUrl, headers = {}, options = {}) => {
        const url = new URL(pathOrUrl, origin);
        if (url.origin !== origin)
            return Promise.reject(new Error('probe() is restricted to the scanned origin'));
        const trusted = origin === config.targetOrigin;
        const method = options.graphqlQuery ? 'POST' : 'GET';
        const body = options.graphqlQuery ? JSON.stringify({ query: options.graphqlQuery }) : undefined;
        const sent = {
            ...(trusted ? (options.anonymous ? withoutCredentials : config.extraHeaders) : {}),
            ...(trusted && !(options.anonymous && options.dropBasic) ? config.authHeader : {}),
            ...(body ? { 'content-type': 'application/json' } : {}),
            ...headers,
        };
        const key = JSON.stringify([method, url.toString(), body, Object.entries(sent).map(([k, v]) => [k.toLowerCase(), v]).sort()]);
        let result = cache.get(key);
        if (!result) {
            const timeout = AbortSignal.timeout(PROBE_TIMEOUT_MS);
            result = (async () => {
                const res = await send(url, { method, body, redirect: 'manual', headers: sent, signal: config.signal ? AbortSignal.any([config.signal, timeout]) : timeout });
                const resHeaders = {};
                res.headers.forEach((v, k) => (resHeaders[k] = v));
                return { url: url.toString(), status: res.status, headers: resHeaders, body: await readCapped(res, MAX_PROBE_BYTES) };
            })().catch(() => null);
            cache.set(key, result);
        }
        return result;
    };
}
