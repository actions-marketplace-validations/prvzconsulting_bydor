"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.listed = exports.stableText = exports.stableIds = void 0;
/** IDs, hashes and timestamps that change from one request to the next, so the same address reads the same. */
const stableIds = (s) => s.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{7,}|[0-9a-f]{16,}/gi, '…');
exports.stableIds = stableIds;
// An address that starts a word: absolute, or a path with a query.
const ADDRESS = /https?:\/\/[^\s'"<>)]+|(?<=^|\s)\/[^\s'"<>)]*\?[^\s'"<>)]*/g;
/**
 * A finding's text with what changes from one visit to the next taken out, so one thing is listed once: live
 * percentages such as a share price move, and IDs and query values in addresses. Parameter names stay, because the
 * fix depends on them.
 */
const stableText = (text) => text.replace(/[+-]\d+(?:[.,]\d+)*%/g, '…%').replace(ADDRESS, (address) => {
    const [, url, end] = /^(.*?)([.,;:]*)$/.exec(address);
    const [, path, query, hash] = /^([^?#]*)(\?[^#]*)?(#.*)?$/.exec(url);
    // Salesforce record IDs are 15 or 18 letters and digits, too mixed for the pattern above.
    const steady = (0, exports.stableIds)(path).replace(/\/(?=[a-z]*\d)(?:[a-z0-9]{18}|[a-z0-9]{15})(?=\/|$)/gi, '/…');
    const names = query?.slice(1).split('&').filter(Boolean).map((pair) => {
        const [name, ...value] = pair.split('=');
        return value.length ? `${name}=${value.join('=') === '[redacted]' ? '[redacted]' : '…'}` : name;
    });
    return `${steady}${names ? `?${[...new Set(names)].join('&')}` : ''}${hash ?? ''}${end}`;
});
exports.stableText = stableText;
/** A finding's places, both as text and one by one. */
const listed = (what) => ({ detail: what.join('\n'), items: what.map((w) => ({ what: w })) });
exports.listed = listed;
