"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Frontier = exports.isUnsafeUrl = void 0;
exports.routeKey = routeKey;
exports.crawlableLink = crawlableLink;
exports.sameSite = sameSite;
exports.extractLinks = extractLinks;
const async_1 = require("./utils/async");
const DOWNLOAD = /\.(?:pdf|zip|tar|gz|tgz|rar|7z|exe|msi|dmg|apk|iso|png|jpe?g|gif|webp|avif|svg|ico|bmp|mp[34]|webm|mov|avi|wav|woff2?|ttf|eot|csv|xlsx?|docx?|pptx?|txt|xml|json|rss|ics)$/i;
// Following these links could end the session or change data.
const UNSAFE_SEGMENT = /^(?:(?:log|sign)[-_]?(?:out|off)|delete|remove|unsubscribe)(?:\.\w+)?$/i;
const UNSAFE_QUERY = /(?:^|[?&])(?:action|do|cmd)=(?:(?:log|sign)[-_]?(?:out|off)|delete|remove|unsubscribe)(?:&|$)/i;
// GET routes that change a cart or start a checkout.
const UNSAFE_PATH = /\/(?:cart\/(?:add|change|update|clear)|checkout\/create)(?:\.\w+)?(?:\/|$)/i;
const TRACKING_PARAM = /^(?:utm_\w+|fbclid|gclid)$/i;
const unsafePath = (path) => UNSAFE_PATH.test(path) || path.split('/').some((s) => UNSAFE_SEGMENT.test(s));
/** Logout, delete and similar URLs that a read-only scan must not request. */
const isUnsafeUrl = (u) => unsafePath(u.pathname) || UNSAFE_QUERY.test(u.search);
exports.isUnsafeUrl = isUnsafeUrl;
/**
 * Identity of a route: hash, trailing slash, tracking parameters and page numbers are ignored,
 * query order does not matter. A non-numeric `page` is kept, because some sites route on it.
 */
function routeKey(url) {
    const u = new URL(url);
    const path = u.pathname.replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1');
    for (const [name, value] of [...u.searchParams]) {
        if (TRACKING_PARAM.test(name) || (name.toLowerCase() === 'page' && /^\d+$/.test(value)))
            u.searchParams.delete(name);
    }
    u.searchParams.sort();
    const query = u.searchParams.toString();
    return `${u.origin}${path}${query ? `?${query}` : ''}`;
}
/** Returns the URL to visit (hash removed), or null if the link must not be crawled. */
function crawlableLink(href, origin, base = origin) {
    let u;
    try {
        u = new URL(href.trim(), base);
    }
    catch {
        return null;
    }
    if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.origin !== origin || u.username || u.password)
        return null;
    let path = u.pathname;
    try {
        path = decodeURIComponent(path);
    }
    catch { /* keep the encoded form */ }
    if (DOWNLOAD.test(path) || unsafePath(path) || (0, exports.isUnsafeUrl)(u))
        return null;
    u.hash = '';
    return u.toString();
}
/** True when two URLs belong to the same site, allowing http->https and apex<->www redirects. */
function sameSite(a, b) {
    const host = (s) => { const u = new URL(s); return `${u.hostname.replace(/^www\./, '')}:${u.port}`; };
    return host(a) === host(b);
}
/** Breadth-first queue of routes, each offered once. */
class Frontier {
    seen = new Set();
    queue = [];
    constructor(entry) {
        this.seen.add(routeKey(entry));
        this.queue.push(entry);
    }
    add(hrefs, origin) {
        for (const href of hrefs) {
            const url = crawlableLink(href, origin);
            if (!url || this.seen.has(routeKey(url)))
                continue;
            this.seen.add(routeKey(url));
            this.queue.push(url);
        }
    }
    next() { return this.queue.shift(); }
    /** Records where a navigation actually ended up; false if that route was already covered. */
    claim(requested, final) {
        const key = routeKey(final);
        if (key === routeKey(requested))
            return true;
        if (this.seen.has(key)) {
            const i = this.queue.findIndex((q) => routeKey(q) === key);
            if (i < 0)
                return false;
            this.queue.splice(i, 1); // the redirect target is being scanned now
        }
        this.seen.add(key);
        return true;
    }
}
exports.Frontier = Frontier;
async function extractLinks(page) {
    return (0, async_1.withTimeout)(page.evaluate(() => Array.from(document.querySelectorAll('a[href]:not([download])'))
        .map((a) => a.href)
        .filter((h) => typeof h === 'string')), 10_000);
}
