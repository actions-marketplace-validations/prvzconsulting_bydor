"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.isSameOrigin = isSameOrigin;
exports.isFirstParty = isFirstParty;
exports.onDomain = onDomain;
exports.isLoopback = isLoopback;
/** Exact scheme + host + port comparison. `origin` is a `URL.origin` value. */
function isSameOrigin(url, origin) {
    try {
        return new URL(url).origin === origin;
    }
    catch {
        return false;
    }
}
/** The site's own hosts: the hostname (ignoring `www.`) and its subdomains. */
function isFirstParty(url, siteUrl) {
    try {
        const host = (u) => new URL(u).hostname.replace(/^www\./, '');
        const site = host(siteUrl);
        return host(url) === site || host(url).endsWith(`.${site}`);
    }
    catch {
        return false;
    }
}
/** The URL's host is one of `domains` or a subdomain of one. */
function onDomain(url, domains) {
    try {
        const host = new URL(url).hostname;
        return domains.some((d) => host === d || host.endsWith(`.${d}`));
    }
    catch {
        return false;
    }
}
/** localhost and loopback addresses, where plain HTTP is expected. */
function isLoopback(url) {
    try {
        return /^(?:(?:.+\.)?localhost|127(?:\.\d+){3}|\[::1\])$/.test(new URL(url).hostname);
    }
    catch {
        return false;
    }
}
