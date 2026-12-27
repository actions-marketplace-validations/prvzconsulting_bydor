"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.accessNotTested = void 0;
exports.recordPattern = recordPattern;
exports.personalValues = personalValues;
exports.canonicalJson = canonicalJson;
exports.readable = readable;
exports.replayHeaders = replayHeaders;
exports.checkOtherUsersData = checkOtherUsersData;
/**
 * Two-account check: can a second signed-in user read what the first one saw?
 *
 * Read-only. It sends only GET requests, only to the scanned origin, and only for addresses the first user's own pages
 * already asked for. No value from either account appears in a finding: addresses are shown as patterns such as
 * `/api/orders/{id}`.
 */
const crawler_1 = require("../crawler");
const NUMBER = /^\d+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX = /^[0-9a-f]{16,}$/i;
/** Long mixed codes such as Salesforce record IDs. */
const CODE = /^(?=(?:[A-Za-z_-]*\d){2})(?=[\d_-]*[A-Za-z])[A-Za-z0-9_-]{12,}$/;
const EMAIL_SEGMENT = /^[^/@\s]+(?:@|%40)[^/@\s]+\.[a-z]{2,}$/i;
const ID_PARAM = /(?:^|[_-])(?:id|uid|uuid|guid)$|[a-z](?:Id|ID)$/;
const CACHE_PARAM = /^(?:_|t|ts|v|ver|version|cb|cache|nocache|rnd)$/i;
const isId = (s) => NUMBER.test(s) || UUID.test(s) || HEX.test(s) || CODE.test(s) || EMAIL_SEGMENT.test(s);
/**
 * The address with its record IDs taken out, or undefined when it names no particular record. Query values are never
 * kept: they can be personal.
 */
function recordPattern(url) {
    let u;
    try {
        u = new URL(url);
    }
    catch {
        return undefined;
    }
    let named = false;
    const path = u.pathname.split('/').map((segment) => {
        const dot = segment.replace(/\.(?:json|html?)$/i, '');
        if (!isId(dot))
            return segment;
        named = true;
        return `{id}${segment.slice(dot.length)}`;
    }).join('/');
    const query = [...u.searchParams].filter(([name]) => !CACHE_PARAM.test(name)).map(([name, value]) => {
        if (value && (ID_PARAM.test(name) ? isId(value) || value.length >= 3 : UUID.test(value))) {
            named = true;
            return `${name}={id}`;
        }
        return `${name}={value}`;
    });
    return named ? `${path}${query.length ? `?${[...new Set(query)].sort().join('&')}` : ''}` : undefined;
}
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const PERSONAL_KEY = /^(?:email|phone|phonenumber|mobile|ssn|dob|dateofbirth|address|creditcard|cardnumber|iban)$/;
const IMAGE_NAME = /\.(?:png|jpe?g|gif|webp|svg|avif)$/i;
function parse(body) {
    try {
        return JSON.parse(body);
    }
    catch {
        return undefined;
    }
}
/** Personal values in a response: every email address, and the values of personal-data fields in JSON. Kept in memory only. */
function personalValues(body) {
    const found = new Set();
    for (const [email] of body.matchAll(EMAIL))
        if (!IMAGE_NAME.test(email))
            found.add(email.toLowerCase());
    const walk = (value, depth) => {
        if (depth > 12 || !value || typeof value !== 'object')
            return;
        for (const [key, v] of Object.entries(value)) {
            if (PERSONAL_KEY.test(key.replace(/[_-]/g, '').toLowerCase()) && (typeof v === 'string' || typeof v === 'number') && String(v).length >= 5)
                found.add(String(v).toLowerCase());
            walk(v, depth + 1);
        }
    };
    walk(parse(body), 0);
    return found;
}
/** The same JSON whatever the key order, or undefined when the body is not a JSON object with something in it. */
function canonicalJson(body) {
    const json = parse(body);
    if (!json || typeof json !== 'object')
        return undefined;
    const sort = (v) => Array.isArray(v) ? v.map(sort)
        : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a.localeCompare(b)).map(([k, x]) => [k, sort(x)])) : v;
    const text = JSON.stringify(sort(json));
    return text.length >= 30 ? text : undefined;
}
/** What one browser saw: its GET pages and data requests to the scanned origin that answered 200. */
function readable(resources, origin) {
    const seen = new Map();
    for (const r of resources) {
        let u;
        try {
            u = new URL(r.url);
        }
        catch {
            continue;
        }
        if (u.origin !== origin || r.method !== 'GET' || r.status !== 200 || !r.body || (0, crawler_1.isUnsafeUrl)(u))
            continue;
        if (!['document', 'xhr', 'fetch'].includes(r.resourceType) || !/json|html/i.test(r.contentType))
            continue;
        u.hash = '';
        seen.set(u.toString(), r);
    }
    return [...seen.values()];
}
const SIGN_IN_HEADER = /^(?:authorization|x-[a-z0-9-]+|accept)$/i;
/** The headers the second user's own page sends with a request, so a replay is the request that user's browser would make. */
function replayHeaders(request, cookie) {
    const out = {};
    for (const [name, value] of Object.entries(request))
        if (SIGN_IN_HEADER.test(name))
            out[name.toLowerCase()] = value;
    if (cookie)
        out.cookie = cookie;
    return out;
}
const finding = (id, severity, title, detail, remediation, items) => ({
    id, category: 'access', severity, title, detail, remediation, check: 'access',
    ...(items ? { items: items.map((what) => ({ what })) } : {}),
});
const accessNotTested = (why) => finding('access/not-tested', 'info', 'Whether one user can see another’s data was not tested', why, 'Give two sessions of two ordinary users of the same kind, each with some records of their own, and pages that show them (--max-pages).');
exports.accessNotTested = accessNotTested;
const same = (a, body) => a.status === 200 && (a.body === body || (canonicalJson(a.body) !== undefined && canonicalJson(a.body) === canonicalJson(body)));
/** Proves the second session works before any refusal is read as good news: one of its own requests that needs signing in. */
async function signedInProof(own, input) {
    const data = own.filter((r) => r.resourceType !== 'document');
    for (const r of [...data, ...own.filter((x) => x.resourceType === 'document')]) {
        const anonymous = await input.probe(r.url, {}, { anonymous: true });
        if (!anonymous || same(anonymous, r.body))
            continue;
        const again = await input.probe(r.url, replayHeaders(r.requestHeaders, await input.second.cookieFor(r.url)), { anonymous: true });
        // The same request must answer differently for the second user than for a visitor.
        if (again?.status === 200 && (anonymous.status !== 200 || again.body !== anonymous.body))
            return true;
    }
    return false;
}
async function checkOtherUsersData(input) {
    const first = readable(input.first, input.origin);
    const own = readable(input.second.resources, input.origin);
    const ownUrls = new Set(input.second.resources.map((r) => r.url.split('#')[0]));
    const records = first.filter((r) => recordPattern(r.url));
    if (!records.length)
        return [(0, exports.accessNotTested)('The first user’s pages asked for no address that names a particular record, such as /orders/123, so there was nothing to try.')];
    const candidates = records.filter((r) => !ownUrls.has(r.url.split('#')[0]));
    if (!candidates.length)
        return [(0, exports.accessNotTested)('The second user’s pages asked for every record the first user’s did, so none belongs to the first user alone. Check that the two sessions are different users.')];
    if (!(await signedInProof(own, input)))
        return [(0, exports.accessNotTested)('The second session did not look signed in: nothing it loaded needed signing in. It may have expired; save it again.')];
    // Values the second user already receives, or a visitor can read, are not the first user's secret.
    const shared = new Set();
    for (const r of own)
        for (const v of personalValues(r.body))
            shared.add(v);
    const ownToken = new Set(input.second.resources.map((r) => r.requestHeaders.authorization).filter(Boolean));
    const leaks = [];
    let tried = 0;
    let skipped = 0;
    for (const r of candidates) {
        // A token the first user's page attaches cannot be swapped for one the second user's page never sends.
        if (r.requestHeaders.authorization && !ownToken.size) {
            skipped++;
            continue;
        }
        const anonymous = await input.probe(r.url, {}, { anonymous: true });
        if (!anonymous || same(anonymous, r.body))
            continue; // public, or unreachable
        const headers = replayHeaders(r.requestHeaders, await input.second.cookieFor(r.url));
        delete headers.authorization;
        const token = [...ownToken][0];
        if (token)
            headers.authorization = token;
        const second = await input.probe(r.url, headers, { anonymous: true });
        if (!second) {
            skipped++;
            continue;
        }
        tried++;
        if (second.status !== 200)
            continue;
        const visitors = anonymous.status === 200 ? personalValues(anonymous.body) : new Set();
        const theirs = [...personalValues(r.body)].filter((v) => !shared.has(v) && !visitors.has(v));
        const got = personalValues(second.body);
        const pattern = recordPattern(r.url);
        if (theirs.some((v) => got.has(v)))
            leaks.push(`GET ${pattern}: the second user received personal details shown to the first`);
        else if (same(second, r.body) && canonicalJson(r.body))
            leaks.push(`GET ${pattern}: the second user received the same record as the first`);
    }
    const notTried = skipped ? ` ${skipped} could not be tried.` : '';
    if (leaks.length) {
        const places = [...new Set(leaks)];
        return [finding('access/other-user-data', 'warning', 'A second user can read records the first user saw', places.join('\n'), 'On the server, check that the signed-in user may see this record before returning it, for every record address. If these two users are meant to share it, list the rule in .bydor.json.', places)];
    }
    if (!tried)
        return [(0, exports.accessNotTested)(`No record address could be retried as the second user.${notTried}`)];
    return [finding('access/ok', 'pass', 'The second user was refused the first user’s records', `${tried} record address(es) from the first user’s pages were retried as the second user; none returned the first user’s data.${notTried} Only GET requests were tried.`, '—')];
}
