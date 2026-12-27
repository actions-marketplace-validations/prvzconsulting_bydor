"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Frontier = exports.isUnsafeUrl = void 0;
exports.routeKey = routeKey;
exports.crawlableLink = crawlableLink;
exports.listedPages = listedPages;
exports.sameSite = sameSite;
exports.pageTypes = pageTypes;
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
// A screen name after #, such as #/orders or #SalesOrder-display. Anything else there may be a sign-in token.
const SCREEN = /^#!?\/?[\w.~-]+(?:\/[\w.~-]*)*$/;
/**
 * The addresses a user listed, ready to scan in the order given. One that cannot be scanned stops the run before it starts,
 * so a typing mistake is never mistaken for a clean page.
 */
function listedPages(target, list) {
    const origin = new URL(target).origin;
    const out = new Set();
    for (const entry of list.map((l) => l.trim()).filter(Boolean)) {
        const bad = (why) => new Error(`Cannot scan the listed address "${entry.split(/[?#]/)[0]}": ${why}.`);
        let u;
        try {
            u = new URL(entry.startsWith('#') ? `${new URL(target).pathname}${entry}` : entry, target);
        }
        catch {
            throw bad('it is not a valid address');
        }
        if (u.origin !== origin)
            throw bad(`it is not on ${origin}`);
        const plain = crawlableLink(u.toString(), origin);
        if (!plain)
            throw bad('it would sign out or delete something, or it is a file download');
        const screen = SCREEN.test(u.hash) ? u.hash : '';
        out.add(plain + screen);
    }
    out.delete(target);
    return [...out];
}
/** True when two URLs belong to the same site, allowing http->https and apex<->www redirects. */
function sameSite(a, b) {
    const host = (s) => { const u = new URL(s); return `${u.hostname.replace(/^www\./, '')}:${u.port}`; };
    return host(a) === host(b);
}
// A part of an address that names one item rather than one kind of page: an ID, a code such as a ticker, or a headline.
const ITEM = /\d|%|^[^a-z]+$|(?:[-_][^-_]*){3}/;
/** Under one section, this many different plain names are items too (categories, authors, tags). */
const MANY = 10;
/** Groups addresses into page types by their pattern, such as `/quote/*` or `/markets/article/*`. */
function pageTypes(urls) {
    const parsed = urls.map((url) => {
        const u = new URL(url);
        const parts = u.pathname.split('/').filter(Boolean).map((p) => (ITEM.test(p) ? '*' : p));
        return { parts, parent: parts.slice(0, -1).join('/'), query: [...new Set(u.searchParams.keys())].filter((k) => !TRACKING_PARAM.test(k)).sort() };
    });
    const names = new Map();
    for (const { parts, parent } of parsed) {
        if (parts.length > 1)
            names.set(parent, (names.get(parent) ?? new Set()).add(parts[parts.length - 1]));
    }
    return parsed.map(({ parts, parent, query }) => {
        const many = parts.length > 1 && names.get(parent).size >= MANY;
        return `/${(many ? [...parts.slice(0, -1), '*'] : parts).join('/')}${query.length ? `?${query.join('&')}` : ''}`;
    });
}
/** A page type one step from the root that is a single named page, such as `/about`. */
const isTopLevel = (type) => /^\/[^/*]*$/.test(type.split('?')[0]);
/**
 * The routes waiting to be scanned, each offered once. The next one is from the page type scanned least, so a site
 * with hundreds of articles does not use up the limit on articles. The order is fixed: the same links give the same pages.
 */
class Frontier {
    seen = new Set();
    queue = [];
    taken = [];
    first = [];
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
    /** Addresses the user listed: scanned first, in the order given. */
    list(urls) {
        for (const url of urls) {
            this.seen.add(routeKey(url));
            this.first.push(url);
        }
    }
    next() {
        // The entry page is always first.
        if (this.taken.length && this.first.length) {
            const url = this.first.shift();
            this.taken.push(url);
            return url;
        }
        const types = pageTypes([...this.taken, ...this.queue]);
        const scanned = new Map();
        for (const type of types.slice(0, this.taken.length))
            scanned.set(type, (scanned.get(type) ?? 0) + 1);
        const size = new Map();
        for (const type of types)
            size.set(type, (size.get(type) ?? 0) + 1);
        // Least scanned first, then top-level pages, then the type with the most addresses, then the one found first.
        const rank = (i) => {
            const type = types[this.taken.length + i];
            return [scanned.get(type) ?? 0, isTopLevel(type) ? 0 : 1, -size.get(type)];
        };
        let best = 0;
        for (let i = 1; i < this.queue.length; i++) {
            const [a, b] = [rank(i), rank(best)];
            if ((a[0] - b[0] || a[1] - b[1] || a[2] - b[2]) < 0)
                best = i;
        }
        const [url] = this.queue.splice(best, 1);
        if (url)
            this.taken.push(url);
        return url;
    }
    /** How many of the page types found have had at least one page scanned. */
    coverage() {
        const types = pageTypes([...this.taken, ...this.queue]);
        return { covered: new Set(types.slice(0, this.taken.length)).size, found: new Set(types).size };
    }
    /** Links found but not visited yet. */
    pending() { return [...this.queue]; }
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
