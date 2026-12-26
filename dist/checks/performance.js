"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkPerformance = exports.performanceChecked = exports.HASHED_FILE = exports.isPerfName = exports.perfChecksFor = exports.LIMITS = void 0;
/**
 * How the site is delivered, read from what loading the page already fetched: no extra requests, no timings and no score.
 * Every finding is information, so none of it fails a build. Limits are fixed on purpose: there is nothing to configure.
 */
const types_1 = require("../types");
const async_1 = require("../utils/async");
const secrets_1 = require("./secrets");
exports.LIMITS = {
    uncompressedBytes: 2 * 1024,
    cacheSeconds: 30 * 86_400,
    imageScale: 2,
    imageWastedBytes: 100 * 1024,
    scriptBytes: 500 * 1024,
    repeats: 3,
};
/** `performance` is every check; `perf-<name>` is one. */
const perfChecksFor = (frameworks) => types_1.PERF_CHECKS.filter((c) => frameworks.includes('performance') || frameworks.includes(`perf-${c}`));
exports.perfChecksFor = perfChecksFor;
const isPerfName = (name) => name === 'performance' || name.startsWith('perf-');
exports.isPerfName = isPerfName;
const kb = (bytes) => (bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : `${Math.max(bytes ? 1 : 0, Math.round(bytes / 1024))} KB`);
const sizeOf = (r) => r.transferBytes || Number(r.headers['content-length']) || (r.body ? Buffer.byteLength(r.body) : 0);
const own = (url, origin) => { try {
    return new URL(url).origin === origin;
}
catch {
    return false;
} };
const all = (ctx) => ctx.visits.flatMap((v) => v.resources);
/** One entry per address, whichever screen loaded it. */
const unique = (list) => [...new Map(list.map((r) => [r.url, r])).values()];
function finding(id, title, remediation, items, url) {
    return { id, category: 'performance', severity: 'info', title, remediation, items, detail: items.map((i) => i.what).join('\n'), location: url };
}
const TEXTUAL = /^(?:text\/|application\/(?:javascript|x-javascript|json|xml|manifest\+json)|image\/svg)/i;
function compression(ctx) {
    return unique(all(ctx)).filter((r) => r.status === 200 && own(r.url, ctx.origin) && TEXTUAL.test(r.contentType) && !/event-stream/i.test(r.contentType)
        && !r.headers['content-encoding'] && sizeOf(r) > exports.LIMITS.uncompressedBytes)
        .map((r) => ({ what: `${(0, secrets_1.redactUrl)(r.url)} — ${kb(sizeOf(r))} sent uncompressed` }));
}
/** A build hash in a file name, such as `index-C3z3_r5X.js`: the name changes when the file does, so it can be kept. */
exports.HASHED_FILE = /[.\-_](?=[A-Za-z0-9_]*\d[A-Za-z0-9_]*\d)(?=[A-Za-z0-9_]*[A-Za-z])[A-Za-z0-9_]{8,}(?:\.chunk|\.min)?\.(?:js|mjs|css|woff2?|png|jpe?g|webp|avif|gif|svg)$/;
function caching(ctx) {
    return unique(all(ctx)).filter((r) => {
        if (r.status !== 200 || !own(r.url, ctx.origin) || !exports.HASHED_FILE.test(new URL(r.url).pathname))
            return false;
        const cc = (r.headers['cache-control'] ?? '').toLowerCase();
        if (/\bimmutable\b/.test(cc))
            return false;
        if (/no-store|no-cache/.test(cc))
            return true;
        return Number(/(?:^|[\s,])max-age\s*=\s*(\d+)/.exec(cc)?.[1] ?? 0) < exports.LIMITS.cacheSeconds;
    }).map((r) => ({ what: `${(0, secrets_1.redactUrl)(r.url)} — Cache-Control: ${r.headers['cache-control'] || 'none'}` }));
}
async function images(ctx) {
    const largest = new Map();
    for (const v of ctx.visits) {
        const found = await (0, async_1.withTimeout)(v.page.evaluate(() => Array.from(document.images).map((i) => {
            const box = i.getBoundingClientRect();
            return { url: i.currentSrc || i.src, natural: [i.naturalWidth, i.naturalHeight], shown: [box.width * devicePixelRatio, box.height * devicePixelRatio] };
        })), 10_000).catch(() => []);
        for (const i of found) {
            if (!i.natural[0] || !i.shown[0] || !i.shown[1])
                continue; // not loaded, or not on screen
            const seen = largest.get(i.url);
            if (!seen || i.shown[0] * i.shown[1] > seen.shown[0] * seen.shown[1])
                largest.set(i.url, i);
        }
    }
    const bytes = new Map(all(ctx).filter((r) => r.resourceType === 'image' && !/svg/i.test(r.contentType)).map((r) => [r.url, sizeOf(r)]));
    return [...largest.values()].flatMap((i) => {
        const size = bytes.get(i.url) ?? 0;
        const [nw, nh] = i.natural, [sw, sh] = i.shown;
        // Measured against what a high-density screen needs, not the box itself, so the figure does not overstate.
        const wasted = size * (1 - (sw * sh * exports.LIMITS.imageScale ** 2) / (nw * nh));
        if (nw <= sw * exports.LIMITS.imageScale || nh <= sh * exports.LIMITS.imageScale || wasted < exports.LIMITS.imageWastedBytes)
            return [];
        return [{ what: `${(0, secrets_1.redactUrl)(i.url)} — ${nw}x${nh} shown at ${Math.round(sw)}x${Math.round(sh)} at most, about ${kb(wasted)} wasted` }];
    });
}
function scripts(ctx) {
    // The heavier of the two screens: they are loads of the same page, not two downloads for one visitor.
    const loads = ctx.visits.map((v) => {
        const js = unique(v.resources.filter((r) => r.resourceType === 'script'));
        const sum = (list) => list.reduce((n, r) => n + sizeOf(r), 0);
        return { total: sum(js), mine: sum(js.filter((r) => own(r.url, ctx.origin))), files: js };
    }).sort((a, b) => b.total - a.total);
    const top = loads[0];
    if (!top || top.total <= exports.LIMITS.scriptBytes)
        return [];
    return [
        { what: `${kb(top.total)} of script to open this page: ${kb(top.mine)} from this site, ${kb(top.total - top.mine)} from other hosts` },
        ...[...top.files].sort((a, b) => sizeOf(b) - sizeOf(a)).slice(0, 5).map((r) => ({ what: `${(0, secrets_1.redactUrl)(r.url)} — ${kb(sizeOf(r))}` })),
    ];
}
function repeatedCalls(ctx) {
    const found = new Map();
    for (const v of ctx.visits) {
        const count = new Map();
        for (const r of v.resources) {
            if (!['fetch', 'xhr'].includes(r.resourceType) || r.method === 'OPTIONS' || !own(r.url, ctx.origin))
                continue;
            const key = `${r.method} ${r.url} ${r.requestBody ?? ''}`;
            count.set(key, { n: (count.get(key)?.n ?? 0) + 1, r });
        }
        for (const [key, { n, r }] of count)
            if (n >= exports.LIMITS.repeats)
                found.set(key, `${r.method} ${(0, secrets_1.redactUrl)(r.url)} — ${n} identical calls in one page load`);
    }
    return [...found.values()].map((what) => ({ what }));
}
const LOCAL = /^(?:localhost|127(?:\.\d+){3}|\[::1\]|0\.0\.0\.0|.+\.local(?:host)?)$/i;
/** Signs that a development server or a development build is what visitors get. Running one on your own computer is normal. */
function devBuild(ctx) {
    if (LOCAL.test(new URL(ctx.origin).hostname))
        return [];
    const signs = new Set();
    for (const v of ctx.visits) {
        const urls = [...v.requests.map((r) => r.url), ...(v.webSockets ?? [])];
        for (const url of urls) {
            if (own(url, ctx.origin) && /\/@vite\/client\b/.test(url))
                signs.add('The Vite development server is live (/@vite/client was loaded)');
            if (/\/_next\/(?:static\/development\/|webpack-hmr)/.test(url))
                signs.add('The Next.js development server is live (hot reloading was requested)');
            const file = /\/(react(?:-dom)?(?:[.\-][\w\-]+)*\.development\.js)(?:\?|$)/.exec(url)?.[1];
            if (file)
                signs.add(`A React development file is loaded (${file})`);
        }
        for (const m of v.consoleMessages) {
            if (/Download the React DevTools/i.test(m.text))
                signs.add('React is running its development build (it asks for React DevTools in the console)');
            if (/You are running (?:a development build of Vue|Vue in development mode)/i.test(m.text))
                signs.add('Vue is running its development build (it says so in the console)');
        }
    }
    return [...signs].map((what) => ({ what }));
}
const CHECKS = {
    compression: { id: 'perf/compression', title: 'Files are sent without compression', fix: 'Turn on Brotli or gzip for text, scripts, styles and JSON on your server or CDN.', run: compression },
    caching: { id: 'perf/caching', title: 'Versioned files are not cached by the browser', fix: 'Send `Cache-Control: public, max-age=31536000, immutable` for files with a hash in their name.', run: caching },
    images: { id: 'perf/images', title: 'Images are much larger than they are shown', fix: 'Resize images to the size they are displayed at (twice that for high-density screens), or use `srcset`. For images on someone else\'s server, ask it for a smaller size (often a width in the address) or serve them through your own image resizer.', run: images },
    scripts: { id: 'perf/scripts', title: 'The page sends a lot of script', fix: 'Split the code so each page loads what it uses, and remove libraries and third-party tags you do not need.', run: scripts },
    'repeated-calls': { id: 'perf/repeated-calls', title: 'The same API call is made several times on one page load', fix: 'Make the call once and share the result; check for effects that run on every render. Ignore this if the page polls on purpose.', run: repeatedCalls },
    'dev-build': { id: 'perf/dev-build', title: 'A development build is being served to visitors', fix: 'Build for production (for example `npm run build`) and deploy the output, with NODE_ENV set to production.', run: devBuild },
};
const CHECKED = {
    compression: 'compression (text files over 2 KB)',
    caching: 'caching (versioned files kept 30 days or more)',
    images: 'image size (over twice the size shown, 100 KB or more to save)',
    scripts: 'script size (over 500 KB to open a page)',
    'repeated-calls': 'repeated calls to your own API (3 or more in one load)',
    'dev-build': 'development builds (skipped on localhost)',
};
/** The sentence every report prints when performance ran, whether or not anything was found. */
const performanceChecked = (frameworks) => {
    const chosen = (0, exports.perfChecksFor)(frameworks);
    return chosen.length ? `Performance checks run: ${chosen.map((c) => CHECKED[c]).join('; ')}. Speed and load were not measured.` : undefined;
};
exports.performanceChecked = performanceChecked;
const checkPerformance = async (ctx) => {
    const chosen = (0, exports.perfChecksFor)(ctx.frameworks);
    const out = [];
    for (const name of chosen) {
        const items = await CHECKS[name].run(ctx);
        if (items.length)
            out.push(finding(CHECKS[name].id, CHECKS[name].title, CHECKS[name].fix, items, ctx.targetUrl));
    }
    if (!out.length && chosen.length) {
        out.push({ id: 'perf/ok', category: 'performance', severity: 'pass', title: `No delivery problems found (${chosen.join(', ')})`, detail: 'Checked from one page load; this says nothing about speed.', remediation: '—', location: ctx.targetUrl });
    }
    return out;
};
exports.checkPerformance = checkPerformance;
