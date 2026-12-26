"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MAX_PAGES_LIMIT = void 0;
exports.parseFailOn = parseFailOn;
exports.parseHeaders = parseHeaders;
exports.parseBasicAuth = parseBasicAuth;
exports.parseMaxPages = parseMaxPages;
exports.parseTargetUrl = parseTargetUrl;
exports.complianceFor = complianceFor;
exports.parseFramework = parseFramework;
exports.parseDisabledChecks = parseDisabledChecks;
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
const list = (v) => [...new Set((v ?? '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean))];
/** The compliance modules named by the framework setting. None runs unless named. */
function complianceFor(frameworks) {
    const modules = types_1.COMPLIANCE_MODULES.filter((m) => frameworks.includes(m === 'a11y' ? 'wcag' : m));
    return { auto: false, modules };
}
/** Required: one of FRAMEWORKS, or a comma list for a site that is more than one. */
function parseFramework(v) {
    const tokens = list(v);
    const use = `Use ${types_1.FRAMEWORKS.map((f) => `'${f}'`).join(', ')}, or a comma-separated list. 'web' runs the basic checks only; every other name adds its own. 'performance' or 'perf-<check>' alone runs only performance.`;
    if (!tokens.length)
        throw new Error(`framework is required. ${use}`);
    if (!tokens.every((t) => types_1.FRAMEWORKS.includes(t)))
        throw new Error(`Invalid framework "${v}". ${use}`);
    return tokens;
}
/** Checks to switch off for this scan. A misspelt name is refused, so nothing stays on by accident. */
function parseDisabledChecks(v) {
    const tokens = list(v);
    const bad = tokens.find((t) => !types_1.CHECK_NAMES.includes(t));
    if (bad)
        throw new Error(`Unknown check "${bad}". Checks: ${types_1.CHECK_NAMES.join(', ')}.`);
    return tokens;
}
