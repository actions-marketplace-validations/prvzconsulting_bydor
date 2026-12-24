"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkHipaaHygiene = exports.isPortalRoute = exports.TRACKERS = void 0;
const origin_1 = require("../utils/origin");
const modes_1 = require("../utils/modes");
const phi_mask_1 = require("../utils/phi-mask");
const sensitive_1 = require("../utils/sensitive");
const secrets_1 = require("./secrets");
exports.TRACKERS = ['connect.facebook.net', 'googletagmanager.com', 'google-analytics.com', 'doubleclick.net', 'tiktok.com', 'hotjar.com', 'mixpanel.com', 'segment.io', 'segment.com'];
const PORTAL_SEGMENT = /^(?:patients?|portal|intake|appointments?|telehealth|ehr)(?:[-_.]|$)/i;
// Everyday words as well (a "health" book category, a "charts" page), so they count only as the first part of the address.
const PORTAL_AREA = /^(?:health|medical|clinics?|charts?)$/i;
const isPortalRoute = (url) => {
    const parts = new URL(url).pathname.split('/').filter(Boolean);
    return parts.some((s) => PORTAL_SEGMENT.test(s)) || PORTAL_AREA.test(parts[0] ?? '');
};
exports.isPortalRoute = isPortalRoute;
/** PHI parameter names in a URL, including in a page URL passed along as a parameter (as analytics does). */
function phiParams(url, nested = false) {
    let u;
    try {
        u = new URL(url);
    }
    catch {
        return [];
    }
    return [...u.searchParams].flatMap(([name, value]) => [
        ...((0, sensitive_1.isPhiKey)(name) && !/^(?:|null|undefined)$/i.test(value) ? [name] : []),
        ...(!nested && /^https?:\/\//i.test(value) ? phiParams(value, true) : []),
    ]);
}
const safeDecode = (s) => { try {
    return decodeURIComponent(s);
}
catch {
    return s;
} };
const checkHipaaHygiene = async (ctx) => {
    const route = ctx.visits[0].url;
    const sensitiveRoute = (0, modes_1.forced)(ctx, 'hipaa') || ctx.authenticated || (0, exports.isPortalRoute)(route);
    const leaks = new Set();
    const trackers = new Set();
    const cacheable = new Set();
    // The Salesforce check reports caching for community pages; two warnings for one gap would only add noise.
    const salesforce = ctx.visits.some((v) => v.salesforce?.detected);
    for (const visit of ctx.visits) {
        for (const r of visit.requests) {
            const names = r.isTarget ? [] : phiParams(r.url); // the operator typed the target URL
            // The query is dropped whole: it holds the values. Only masked key names are shown.
            if (names.length)
                leaks.add(`${[...new Set(names)].map((n) => `${n}=${phi_mask_1.PHI_TOKEN}`).join(', ')} in ${r.method} ${(0, secrets_1.redactUrl)(r.url.split('?')[0])}`);
            else if (!r.isTarget && (0, phi_mask_1.hasSsn)(safeDecode(r.url)))
                leaks.add(`an SSN-shaped value (${phi_mask_1.PHI_TOKEN}) in ${r.method} ${(0, secrets_1.redactUrl)(r.url.split('?')[0])}`);
            const tracker = sensitiveRoute && exports.TRACKERS.find((d) => (0, origin_1.onDomain)(r.url, [d]));
            if (tracker)
                trackers.add(tracker);
        }
        for (const m of visit.consoleMessages) {
            const evidence = (0, sensitive_1.phiEvidence)(m.text);
            if (evidence.length)
                leaks.add(`${evidence.join(', ')} written to the console`);
            else if ((0, phi_mask_1.hasSsn)(m.text))
                leaks.add(`an SSN-shaped value (${phi_mask_1.PHI_TOKEN}) written to the console`);
        }
        if (!sensitiveRoute || salesforce)
            continue;
        for (const r of visit.resources) {
            if (!['document', 'xhr', 'fetch'].includes(r.resourceType) || r.status !== 200 || !/html|json/i.test(r.contentType))
                continue;
            if (!(0, origin_1.isFirstParty)(r.url, route) || /no-store/i.test(r.headers['cache-control'] ?? ''))
                continue;
            // API responses with credentials or personal data are already reported by api/cache-or-nosniff.
            if (r.resourceType !== 'document' && /\/api\/|\/graphql/i.test(new URL(r.url).pathname)) {
                let json;
                try {
                    json = JSON.parse(r.body ?? '');
                }
                catch { /* not JSON */ }
                if (json !== undefined && (r.requestHeaders.authorization || r.requestHeaders.cookie || r.requestHeaders['x-api-key'] || (0, sensitive_1.piiFields)(json).length))
                    continue;
            }
            cacheable.add((0, secrets_1.redactUrl)(r.url.split('?')[0]));
        }
    }
    const out = [];
    const add = (id, severity, title, detail, remediation) => out.push({ id: `hipaa/${id}`, category: 'hipaa', severity, title, detail, remediation, location: ctx.targetUrl });
    const list = (s) => [...s].slice(0, 4).join('; ') + (s.size > 4 ? ` (+${s.size - 4} more)` : '');
    if (leaks.size) {
        add('phi-in-url-or-console', 'critical', 'Patient or clinical identifiers exposed in URLs or the console', `${list(leaks)}.`, 'Send identifiers in request bodies over HTTPS, use opaque IDs in URLs, and remove console logging of patient data.');
    }
    if (trackers.size) {
        add('third-party-tracker', 'warning', 'Third-party ad or analytics tracker on a signed-in or patient page', `Loaded from: ${[...trackers].sort().join(', ')}.`, 'Remove these trackers from portal pages, or confirm a business associate agreement covers what they receive.');
    }
    if (cacheable.size) {
        add('cacheable-portal-page', 'warning', 'Signed-in or patient responses may be cached', `No \`Cache-Control: no-store\` on: ${list(cacheable)}.`, 'Send `Cache-Control: no-store` on portal pages and the data they load.');
    }
    if (!out.length && sensitiveRoute)
        add('ok', 'pass', 'Portal PHI hygiene checks passed', 'No PHI identifiers, ad trackers or cacheable responses seen.', '—');
    return out;
};
exports.checkHipaaHygiene = checkHipaaHygiene;
