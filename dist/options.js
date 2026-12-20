"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MAX_PAGES_LIMIT = void 0;
exports.parseFailOn = parseFailOn;
exports.parseHeaders = parseHeaders;
exports.parseBasicAuth = parseBasicAuth;
exports.parseMaxPages = parseMaxPages;
exports.parseTargetUrl = parseTargetUrl;
exports.parseCompliance = parseCompliance;
exports.parseFramework = parseFramework;
const types_1 = require("./types");
function parseFailOn(v) {
    const s = (v ?? '').trim().toLowerCase() || 'critical';
    if (s === 'critical' || s === 'warning' || s === 'none')
        return s;
    throw new Error(`Invalid fail-on "${v}". Use 'critical', 'warning' or 'none'.`);
}
function parseHeaders(v) {
    if (!v || !v.trim())
        return {};
    let parsed;
    try {
        parsed = JSON.parse(v);
    }
    catch {
        throw new Error('extra-headers must be a valid JSON object, e.g. {"x-token":"abc"}.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('extra-headers must be a JSON object of header name -> string value.');
    }
    const out = {};
    for (const [k, val] of Object.entries(parsed)) {
        if (typeof val !== 'string' && typeof val !== 'number') {
            throw new Error(`extra-headers: value for "${k}" must be a string.`);
        }
        out[k] = String(val);
    }
    return out;
}
function parseBasicAuth(v) {
    if (!v || !v.trim())
        return undefined;
    const i = v.indexOf(':');
    if (i < 1)
        throw new Error('basic-auth must be in "username:password" form.');
    return { username: v.slice(0, i), password: v.slice(i + 1) };
}
exports.MAX_PAGES_LIMIT = 200;
function parseMaxPages(v) {
    const s = (v ?? '').trim();
    if (!s)
        return 1;
    const n = Number(s);
    if (!Number.isInteger(n) || n < 1 || n > exports.MAX_PAGES_LIMIT)
        throw new Error(`Invalid max-pages "${v}". Use a whole number from 1 to ${exports.MAX_PAGES_LIMIT}.`);
    return n;
}
function parseTargetUrl(v) {
    if (!v)
        throw new Error('target-url is required.');
    let u;
    try {
        u = new URL(v);
    }
    catch {
        throw new Error(`Invalid target URL "${v}".`);
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:')
        throw new Error('target-url must be http(s).');
    return u.toString();
}
/** `auto` (default), `none`, or a comma-separated list of pci, hipaa, gdpr, a11y. */
function parseCompliance(v) {
    const tokens = (v ?? '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
    const bad = () => new Error(`Invalid compliance "${v}". Use 'auto', 'none', or a comma-separated list of: ${types_1.COMPLIANCE_MODULES.join(', ')}.`);
    if (!tokens.length || (tokens.length === 1 && tokens[0] === 'auto'))
        return { auto: true, modules: types_1.COMPLIANCE_MODULES };
    if (tokens.length === 1 && tokens[0] === 'none')
        return { auto: false, modules: [] };
    const modules = [...new Set(tokens)].map((t) => {
        if (!types_1.COMPLIANCE_MODULES.includes(t))
            throw bad();
        return t;
    });
    return { auto: false, modules };
}
function parseFramework(v) {
    const s = (v ?? '').trim().toLowerCase() || 'auto';
    if (s === 'auto' || s === 'fiori' || s === 'salesforce' || s === 'ai')
        return s;
    throw new Error(`Invalid framework "${v}". Use 'auto', 'fiori', 'salesforce' or 'ai'.`);
}
