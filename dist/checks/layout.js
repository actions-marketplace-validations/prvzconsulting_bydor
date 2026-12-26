"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkLayout = void 0;
const secrets_1 = require("./secrets");
const async_1 = require("../utils/async");
const origin_1 = require("../utils/origin");
const listed_1 = require("../utils/listed");
// Every element is checked, so a very large page needs time.
const EVALUATE_TIMEOUT_MS = 60_000;
/**
 * True when another site's image was withheld from the scanner rather than shown to be missing: it answered 401, 403 or
 * 429, or Chromium discarded a non-image reply (which is how such a refusal usually arrives). Image hosts often turn away
 * automated browsers while serving visitors normally.
 */
function refusedToScanner(visit, src, origin) {
    if (!/^https?:/i.test(src) || (0, origin_1.isFirstParty)(src, origin))
        return false;
    return (visit.resources ?? []).some((r) => r.url === src && [401, 403, 429].includes(r.status))
        || (visit.requests ?? []).some((r) => r.url === src && /ERR_BLOCKED_BY_ORB/.test(r.failure ?? ''));
}
/** Names the images and, for those on another site, which site serves them. */
function imageList(sources, origin) {
    const elsewhere = [...new Set(sources.filter((u) => /^https?:/i.test(u) && !(0, origin_1.isFirstParty)(u, origin)).map((u) => new URL(u).hostname))];
    return `${sources.map(secrets_1.redactUrl).join(', ')}${elsewhere.length ? `. Served by ${elsewhere.join(', ')}; the page to fix is yours, which links to ${sources.length === 1 ? 'it' : 'them'}` : ''}`;
}
async function measure(visit) {
    const { page } = visit;
    // Encourage lazy images to load before measuring.
    await (0, async_1.withTimeout)(page.evaluate(() => document.querySelectorAll('img[loading="lazy"]').forEach((i) => (i.loading = 'eager'))), 5_000).catch(() => { });
    await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => { });
    return (0, async_1.withTimeout)(page.evaluate(() => {
        const describe = (el) => {
            const e = el;
            const cls = typeof e.className === 'string' ? e.className.trim().split(/\s+/).filter(Boolean).slice(0, 2).join('.') : '';
            const full = (e.innerText || e.value || '').replace(/\s+/g, ' ').trim();
            const txt = full.length > 24 ? `${full.slice(0, 24).trimEnd()}…` : full;
            const tag = el.tagName.toLowerCase();
            // Words a person can find on the page come first; the selector is only for what has no text.
            const kind = tag === 'a' ? 'link' : tag === 'button' ? 'button' : /^(input|select|textarea)$/.test(tag) ? 'form field' : 'text';
            return txt ? `${kind} “${txt}”` : `\`${tag}${e.id ? '#' + e.id : ''}${cls ? '.' + cls : ''}\``;
        };
        const de = document.documentElement;
        const vw = de.clientWidth;
        const scrollWidth = Math.max(de.scrollWidth, document.body?.scrollWidth ?? 0);
        const clippedByAncestor = (el) => {
            for (let p = el.parentElement; p && p !== document.body && p !== de; p = p.parentElement) {
                const ox = getComputedStyle(p).overflowX;
                if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip')
                    return true;
            }
            return false;
        };
        const offenders = [];
        if (scrollWidth > vw + 1) {
            const all = Array.from(document.body.querySelectorAll('*'));
            for (const el of all) {
                const r = el.getBoundingClientRect();
                if (r.width > 0 && r.right > vw + 1 && getComputedStyle(el).display !== 'none' && !clippedByAncestor(el)) {
                    offenders.push({ d: describe(el), right: Math.round(r.right) });
                }
            }
            offenders.sort((a, b) => b.right - a.right);
        }
        const INTERACTIVE = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link]';
        const obscured = [];
        const els = Array.from(document.querySelectorAll(INTERACTIVE));
        // An open pop-up window is meant to block the page behind it.
        const modals = Array.from(document.querySelectorAll('[aria-modal="true"],dialog:modal')).filter((d) => !d.checkVisibility || d.checkVisibility({ visibilityProperty: true, opacityProperty: true }));
        for (const el of els) {
            if (modals.length && !modals.some((d) => d.contains(el)))
                continue;
            const h = el;
            const cs = getComputedStyle(h);
            if (h.disabled || h.closest('[aria-hidden="true"],[inert]'))
                continue;
            if (cs.visibility === 'hidden' || cs.display === 'none' || cs.pointerEvents === 'none' || Number(cs.opacity) === 0)
                continue;
            // Inside a folded-up section the element still has a box, but nobody can see it, so nothing "covers" it.
            if (h.checkVisibility && !h.checkVisibility())
                continue;
            // "Skip to content" links are clipped out of sight until they get the keyboard: nothing is covering them.
            if (/^rect\((?:0|1)px/.test(cs.clip) || /^inset\((?:50|100)%/.test(cs.clipPath))
                continue;
            let r = h.getBoundingClientRect();
            if (r.width < 4 || r.height < 4)
                continue;
            h.scrollIntoView({ block: 'center', inline: 'nearest' });
            r = h.getBoundingClientRect();
            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            if (cx < 0 || cy < 0 || cx > window.innerWidth || cy > window.innerHeight)
                continue; // off-screen: covered by overflow check
            const top = document.elementFromPoint(cx, cy);
            if (!top || h.contains(top) || top.contains(h))
                continue;
            const other = top.closest(INTERACTIVE);
            obscured.push(`${describe(h)} is ${other ? 'overlapped by' : 'covered by'} ${describe(other ?? top)}`);
        }
        window.scrollTo(0, 0);
        const brokenImages = Array.from(document.images)
            .filter((i) => i.complete && i.naturalWidth === 0 && (i.currentSrc || i.src))
            .map((i) => i.currentSrc || i.src);
        return {
            overflow: { scrollWidth, clientWidth: vw, offenders: offenders.map((o) => `${o.d} (right edge ${o.right}px)`) },
            obscured,
            brokenImages,
        };
    }), EVALUATE_TIMEOUT_MS, 'the page did not respond');
}
/**
 * A browser error in the form a developer acts on. A security policy block is about the host, however many
 * addresses on it were refused.
 */
function plainError(s) {
    // Chrome words a block one of these ways, and a long address can cut the message off before it names the policy.
    const host = /(?:Connecting to|Loading the \w+|Fetch API cannot load) '?(https?:\/\/[^/\s'"?]+)/.exec(s)?.[1]
        ?? (/Content Security Policy/i.test(s) ? /(https?:\/\/[^/\s'"?]+)/.exec(s)?.[1] : undefined);
    if (host)
        return `console.error: Blocked by the Content Security Policy: ${host}`;
    return s.replace(/violates the following Content Security Policy directive:[\s\S]*$/i, 'is blocked by the Content Security Policy').trim();
}
const checkLayout = async (ctx) => {
    const out = [];
    const main = ctx.visits[0];
    const loc = (v) => `${ctx.targetUrl} [${v.name} ${v.width}x${v.height}]`;
    if (ctx.authenticated && main.mainStatus === 403) {
        // Signed in and refused is usually a page this account is meant not to open: worth saying, not a blocker.
        out.push({
            id: 'layout/access-refused', category: 'layout', severity: 'warning',
            title: 'Access refused to the signed-in account (HTTP 403)',
            detail: `${ctx.targetUrl} refused this account, so the page itself was not checked. That is correct if the account should not open it.`,
            remediation: 'If this account should have access, fix the permission; to check the page itself, scan with an account that may open it.',
            location: ctx.targetUrl,
        });
    }
    else if (main.mainStatus >= 400) {
        // 401 while signed in means the session did not count, so it stays a failure: the scan did not see what it was meant to.
        const rejected = ctx.authenticated && main.mainStatus === 401;
        // A dead link found while crawling is worth fixing, but only a failing entry page or server error blocks.
        const linked = !main.isEntry && main.mainStatus < 500;
        out.push({
            id: linked ? 'layout/broken-link' : 'layout/main-status', category: 'layout', severity: linked ? 'warning' : 'critical',
            title: linked ? `Linked page returned HTTP ${main.mainStatus}` : rejected ? 'The signed-in session was not accepted (HTTP 401)' : `Main document returned HTTP ${main.mainStatus}`,
            detail: `${ctx.targetUrl} did not load successfully, so other results may be incomplete.`,
            remediation: 'Verify the URL, deployment status, and any preview protection (use `extra-headers` / `basic-auth` inputs).',
            location: ctx.targetUrl,
        });
    }
    for (const v of ctx.visits) {
        const before = out.length;
        const tag = `${v.name} ${v.width}x${v.height}`;
        // A frozen page still has network and console results worth reporting.
        const m = await measure(v).catch((e) => {
            out.push({
                id: `layout/unmeasured-${v.name}`, category: 'layout', severity: 'warning',
                title: `Layout could not be measured at ${tag}`,
                detail: e.message.split('\n')[0],
                remediation: 'Check the page for long-running or looping scripts that block the main thread.',
                location: loc(v),
            });
            return { overflow: { scrollWidth: 0, clientWidth: 0, offenders: [] }, obscured: [], brokenImages: [] };
        });
        if (m.overflow.scrollWidth > m.overflow.clientWidth + 1) {
            out.push({
                id: `layout/overflow-${v.name}`, category: 'layout', severity: 'warning',
                title: `Horizontal overflow at ${tag}`,
                detail: `The page is ${m.overflow.scrollWidth}px wide on a ${m.overflow.clientWidth}px screen, so it scrolls sideways.${m.overflow.offenders.length ? ' Widest: ' + m.overflow.offenders.join('; ') : ''}`,
                remediation: 'Constrain the offending element (`max-width: 100%`, flexible widths, `overflow-wrap`) and test with browser devtools at this width.',
                location: loc(v),
            });
        }
        if (m.obscured.length) {
            out.push({
                id: `layout/obscured-${v.name}`, category: 'layout', severity: 'warning',
                title: `${m.obscured.length} interactive element(s) overlapped or obscured at ${tag}`,
                ...(0, listed_1.listed)(m.obscured),
                remediation: 'Fix z-index/positioning so controls are not covered by banners, sticky bars, or other elements; ensure they stay clickable.',
                location: loc(v),
            });
        }
        const images = [...new Set(m.brokenImages)];
        const refused = images.filter((u) => refusedToScanner(v, u, ctx.origin));
        const broken = images.filter((u) => !refused.includes(u));
        if (broken.length) {
            out.push({
                id: `layout/broken-images-${v.name}`, category: 'layout', severity: 'warning',
                title: `${broken.length} broken image(s) on this page at ${tag}`,
                detail: imageList(broken, ctx.origin),
                remediation: 'Fix the image URLs/paths on your page or remove the elements; check deploy artifacts include the assets.',
                location: loc(v),
            });
        }
        if (refused.length) {
            out.push({
                id: `layout/broken-images-${v.name}`, category: 'layout', severity: 'info',
                title: `${refused.length} image(s) from another site could not be checked at ${tag}`,
                detail: `${imageList(refused, ctx.origin)}. The image host refused the scanner, which some do to automated browsers, so visitors may see the image normally.`,
                remediation: 'Open the page in your own browser. If the image is missing there too, fix the link; serving your own copy avoids depending on the other site.',
                location: loc(v),
            });
        }
        // Our own failures block the release; a subdomain's are a warning; other people's are only noted.
        const fiveXX = v.resources.filter((r) => r.status >= 500);
        const groups = [
            { list: fiveXX.filter((r) => (0, origin_1.isSameOrigin)(r.url, ctx.origin)), from: '' },
            { list: fiveXX.filter((r) => !(0, origin_1.isSameOrigin)(r.url, ctx.origin) && (0, origin_1.isFirstParty)(r.url, ctx.origin)), from: ' from a subdomain or sibling origin' },
            { list: fiveXX.filter((r) => !(0, origin_1.isFirstParty)(r.url, ctx.origin)), from: ' from third parties' },
        ];
        for (const [i, { list, from }] of groups.entries()) {
            if (!list.length)
                continue;
            const hard = list.some((r) => ['document', 'xhr', 'fetch'].includes(r.resourceType));
            out.push({
                id: `layout/http-5xx-${v.name}`, category: 'layout', severity: i === 2 ? 'info' : i === 0 && hard ? 'critical' : 'warning',
                title: `${list.length} HTTP 5xx response(s)${from} at ${tag}`,
                ...(0, listed_1.listed)(list.map((r) => `${r.status} ${r.method} ${(0, secrets_1.redactUrl)(r.url)}`)),
                remediation: i === 2 ? 'Check that the page still works when this third-party service fails.' : 'Check server logs for these endpoints; a release should not ship with failing backend calls.',
                location: loc(v),
            });
        }
        const errs = [...v.pageErrors.map((e) => `uncaught: ${(0, secrets_1.redactText)(e, v.cookies)}`), ...v.consoleErrors.map((e) => `console.error: ${(0, secrets_1.redactText)(e, v.cookies)}`)];
        if (errs.length) {
            out.push({
                id: `layout/console-errors-${v.name}`, category: 'layout', severity: 'warning',
                title: `${errs.length} uncaught/console error(s) at ${tag}`,
                ...(0, listed_1.listed)([...new Set(errs.map(plainError))]),
                remediation: 'Open devtools on this page, reproduce, and fix the thrown errors before release.',
                location: loc(v),
            });
        }
        if (out.length === before) {
            out.push({
                id: `layout/ok-${v.name}`, category: 'layout', severity: 'pass',
                title: `Layout OK at ${tag}`,
                detail: 'No overflow, obscured controls, broken images, 5xx or console errors.', remediation: '—',
            });
        }
    }
    return out;
};
exports.checkLayout = checkLayout;
