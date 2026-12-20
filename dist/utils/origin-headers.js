"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.scopeHeaders = scopeHeaders;
const origin_1 = require("./origin");
/**
 * Adds `headers` to this page's requests to `origin`, deciding again on every redirect hop.
 * Playwright's `route.continue({ headers })` cannot be used: it re-applies them to redirects,
 * including redirects to another origin. Must be called before the page's first navigation.
 */
async function scopeHeaders(page, origin, headers) {
    const ours = new Map(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]));
    if (!ours.size)
        return;
    const cdp = await page.context().newCDPSession(page);
    cdp.on('Fetch.requestPaused', ({ requestId, request }) => {
        const same = (0, origin_1.isSameOrigin)(request.url, origin);
        // Off-origin, only our own values are removed: the page may send its own header of the same name.
        const kept = Object.entries(request.headers).filter(([name, value]) => {
            const mine = ours.get(name.toLowerCase());
            return mine === undefined || (!same && value !== mine);
        });
        if (same)
            kept.push(...Object.entries(headers));
        cdp.send('Fetch.continueRequest', { requestId, headers: kept.map(([name, value]) => ({ name, value })) })
            .catch(() => { });
    });
    await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
}
