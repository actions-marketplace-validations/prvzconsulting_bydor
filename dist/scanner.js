"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.pageCheckOrder = void 0;
exports.refreshedSessionSecrets = refreshedSessionSecrets;
exports.mergeFindings = mergeFindings;
exports.runScan = runScan;
const playwright_1 = require("playwright");
const types_1 = require("./types");
const titles_1 = require("./utils/titles");
const config_1 = require("./config");
const auth_1 = require("./auth");
const crawler_1 = require("./crawler");
const secrets_1 = require("./checks/secrets");
const headers_1 = require("./checks/headers");
const cors_1 = require("./checks/cors");
const api_qa_1 = require("./checks/api-qa");
const dom_security_1 = require("./checks/dom-security");
const exposure_1 = require("./checks/exposure");
const layout_1 = require("./checks/layout");
const hipaa_hygiene_1 = require("./checks/hipaa-hygiene");
const payment_hygiene_1 = require("./checks/payment-hygiene");
const privacy_a11y_1 = require("./checks/privacy-a11y");
const wcag_1 = require("./checks/wcag");
const fiori_hygiene_1 = require("./checks/fiori-hygiene");
const salesforce_hygiene_1 = require("./checks/salesforce-hygiene");
const ai_hygiene_1 = require("./checks/ai-hygiene");
const phi_mask_1 = require("./utils/phi-mask");
const async_1 = require("./utils/async");
const origin_1 = require("./utils/origin");
const network_guard_1 = require("./utils/network-guard");
const origin_headers_1 = require("./utils/origin-headers");
const probe_1 = require("./utils/probe");
const VIEWPORTS = [
    { name: 'desktop', width: 1440, height: 900 },
    { name: 'mobile', width: 390, height: 844 },
];
const MAX_BODY = 5 * 1024 * 1024;
// xhr/fetch text that is not JSON may be a stream of any length.
const MAX_STREAM_BODY = 512 * 1024;
const BODY_TIMEOUT_MS = 5_000;
const TEXTUAL = /json|javascript|ecmascript|text\/|html|xml|multipart\/mixed/i;
const BODY_TYPES = new Set(['document', 'script', 'xhr', 'fetch']);
/** Run against every scanned page. */
const PAGE_CHECKS = [
    { name: 'secrets', category: 'secrets', run: secrets_1.checkSecrets },
    { name: 'dom-security', category: 'dom', run: dom_security_1.checkDomSecurity },
    { name: 'source-maps', category: 'headers', run: exposure_1.checkSourceMaps },
    { name: 'libraries', category: 'dom', run: exposure_1.checkLibraries },
    { name: 'page-data', category: 'headers', run: exposure_1.checkPageData },
    // Before layout, which scrolls the page and switches lazy images to eager.
    { name: 'payment-hygiene', category: 'pci', run: payment_hygiene_1.checkPaymentHygiene, module: 'pci' },
    { name: 'hipaa-hygiene', category: 'hipaa', run: hipaa_hygiene_1.checkHipaaHygiene, module: 'hipaa' },
    { name: 'privacy-a11y', category: 'gdpr', run: privacy_a11y_1.checkPrivacyA11y, module: 'gdpr' },
    // Dormant unless the page is SAPUI5 (or --framework fiori).
    { name: 'fiori-hygiene', category: 'fiori', run: fiori_hygiene_1.checkFioriHygiene },
    // Dormant unless the page is Salesforce Experience Cloud / Lightning (or --framework salesforce).
    { name: 'salesforce-hygiene', category: 'salesforce', run: salesforce_hygiene_1.checkSalesforceHygiene },
    // Dormant unless the page talks to an LLM or holds a provider key in storage (or --framework ai).
    { name: 'ai-hygiene', category: 'ai', run: ai_hygiene_1.checkAiHygiene },
    // axe-core runs on the settled page, before layout scrolls it.
    { name: 'wcag', category: 'a11y', run: wcag_1.checkWcag, module: 'a11y' },
    { name: 'layout', category: 'layout', run: layout_1.checkLayout },
];
/** Names of the per-page checks in run order. Exposed so tests can pin the ordering (axe before layout). */
/**
 * Secrets from sessions that were refreshed during the scan, so they can be scrubbed from the output. Best effort: reading a
 * heavy page's session state can be slow, and by this point every check has finished, so a slow or failing read must never
 * discard the finished scan. It only means that context's refreshed values are not added to the scrub list.
 */
async function refreshedSessionSecrets(contexts, timeoutMs = 10_000) {
    const out = [];
    for (const context of contexts) {
        const state = await (0, async_1.withTimeout)(context.storageState(), timeoutMs).catch(() => undefined);
        out.push(...(0, auth_1.authSecrets)(undefined, [state]));
    }
    return out;
}
const pageCheckOrder = () => PAGE_CHECKS.map((c) => c.name);
exports.pageCheckOrder = pageCheckOrder;
/** Run once for the whole origin. */
const SITE_CHECKS = [
    { name: 'headers', category: 'headers', run: headers_1.checkHeaders },
    { name: 'cors', category: 'cors', run: cors_1.checkCors },
    { name: 'api-qa', category: 'api', run: api_qa_1.checkApiQa },
];
function headerMap(arr) {
    const map = {};
    const cookies = [];
    for (const { name, value } of arr) {
        const k = name.toLowerCase();
        if (k === 'set-cookie') {
            cookies.push(...value.split('\n').filter(Boolean));
            map[k] = map[k] ? `${map[k]}\n${value}` : value;
        }
        else {
            map[k] = map[k] ? `${map[k]}, ${value}` : value;
        }
    }
    return { map, cookies };
}
async function runChecks(checks, ctx) {
    const all = [];
    for (const c of checks) {
        try {
            all.push(...(await c.run(ctx)));
        }
        catch (e) {
            all.push({
                id: `${c.category}/check-error`,
                category: c.category,
                severity: 'warning',
                title: `The ${c.name} check could not complete`,
                detail: `Internal error: ${e.message}`,
                remediation: 'Re-run the scan; if it persists, open an issue with the scan log.',
            });
        }
    }
    return all;
}
/** Differing evidence listed on one grouped finding before the rest are only counted. */
const MAX_DETAILS = 10;
const unique = (items) => [...new Set(items)];
const pathLabel = (route) => { try {
    const u = new URL(route);
    return u.pathname + u.search;
}
catch {
    return route;
} };
/** Layout runs once per viewport. A mobile result that says exactly what the desktop one says is folded into it. */
function mergeViewports(findings) {
    const same = (a, b) => a.severity === b.severity && a.detail === b.detail && [...(a.routes ?? [])].sort().join(' ') === [...(b.routes ?? [])].sort().join(' ');
    const out = [...findings];
    for (const mobile of findings) {
        if (mobile.severity === 'pass' || !/^layout\/.+-mobile$/.test(mobile.id))
            continue;
        const id = mobile.id.replace(/-mobile$/, '-desktop');
        const at = out.findIndex((f) => f.id === id && same(f, mobile) && mobile.title.replace(/mobile \d+x\d+/, '') === f.title.replace(/desktop \d+x\d+/, ''));
        if (at < 0)
            continue;
        const viewport = /mobile \d+x\d+/.exec(mobile.title)?.[0];
        if (!viewport)
            continue;
        out[at] = { ...out[at], title: `${out[at].title} and ${viewport}`, location: unique([out[at].location, mobile.location].filter((l) => !!l)).join(' ') || undefined };
        out.splice(out.indexOf(mobile), 1);
    }
    return out;
}
const AXE_DETAIL = /^([^\n]*rule `[^`]+` \([a-z]+\)), \d+ element\(s\)\. Guidance: (\S+)\n(• .*)$/is;
const FIX = '. Fix: ';
/** Every page is written out, so a reader can match a problem to the page without guessing what "and 2 more" hides. */
const pagesLine = (routes, pages) => routes.length === pages ? `Found on all ${pages} pages scanned.` : `Found on: ${routes.map(pathLabel).join(', ')}`;
/**
 * Accessibility evidence arranged by fix: each fix is said once, with the problems it solves under it and the pages each
 * problem is on. Problems that need different changes stay apart.
 */
function axeDetail(group, pages) {
    const parsed = group.map((f) => ({ match: AXE_DETAIL.exec(f.detail), routes: f.routes ?? [] }));
    if (!parsed.every((p) => p.match && p.match[1] === parsed[0].match[1]))
        return undefined;
    const fixes = new Map();
    const more = [];
    for (const p of parsed) {
        for (const line of p.match[3].split('\n')) {
            const at = line.lastIndexOf(FIX);
            if (!line.startsWith('• ') || at < 0) {
                if (line.startsWith('(+'))
                    more.push('(Some pages have further elements that are not listed.)');
                continue;
            }
            const problem = line.slice(2, at), fix = line.slice(at + FIX.length);
            const problems = fixes.get(fix) ?? new Map();
            problems.set(problem, unique([...(problems.get(problem) ?? []), ...p.routes]));
            fixes.set(fix, problems);
        }
    }
    const blocks = [...fixes].map(([fix, problems], i) => [
        `Fix ${i + 1}: ${fix}`,
        ...[...problems].map(([problem, routes]) => `• ${problem}.${pages > 1 && routes.length ? `\n  ${pagesLine(routes, pages)}` : ''}`),
    ].join('\n'));
    return [`${parsed[0].match[1]}. Guidance: ${parsed[0].match[2]}`, ...blocks, ...(more.length ? [unique(more).join('\n')] : [])].join('\n\n');
}
/**
 * The evidence of one finding with, under each piece of it, the pages it was seen on. Where one fix serves them all it is
 * left to "How to fix"; where pages need different changes, each fix is stated with its own evidence and pages.
 */
function groupedDetail(group, pages) {
    const fixes = unique(group.map((f) => f.remediation));
    const block = (members, bullet) => {
        const details = unique(members.map((f) => f.detail));
        const lines = details.slice(0, MAX_DETAILS).map((detail) => {
            const routes = unique(members.filter((f) => f.detail === detail).flatMap((f) => f.routes ?? []));
            const mark = bullet || details.length > 1 ? '• ' : '';
            return `${mark}${detail}${pages > 1 && routes.length ? `\n${mark && '  '}${pagesLine(routes, pages)}` : ''}`;
        });
        const rest = details.slice(MAX_DETAILS);
        if (rest.length) {
            const routes = unique(members.filter((f) => rest.includes(f.detail)).flatMap((f) => f.routes ?? []));
            lines.push(`(+${rest.length} more${pages > 1 && routes.length ? `, on ${routes.map(pathLabel).join(', ')}` : ''})`);
        }
        return lines.join('\n');
    };
    if (fixes.length === 1)
        return { detail: block(group, false), severalFixes: false };
    return { detail: fixes.map((fix, i) => `Fix ${i + 1}: ${fix}\n${block(group.filter((f) => f.remediation === fix), true)}`).join('\n\n'), severalFixes: true };
}
/**
 * Some messages quote the address of the page they happened on, or count that page's elements, which would make the same
 * problem read differently on every page of a large site. Both are taken out before findings are compared.
 */
function withoutOwnAddress(f) {
    let detail = f.detail;
    for (const route of f.routes ?? []) {
        const exact = route.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        detail = detail.replace(new RegExp(`${exact}(?=['"\\s),;]|\\.(?:\\s|$)|$)`, 'g'), 'this page');
    }
    if (f.id === 'a11y/wcag-summary')
        detail = detail.replace(/\d+ (moderate|minor) element\(s\)/g, '$1 elements');
    return detail === f.detail ? f : { ...f, detail };
}
/**
 * One finding per problem: the same rule, severity and title on several pages (or endpoints) becomes a single finding that
 * lists every route and, where the evidence differs, the first few pieces of it.
 */
function mergeFindings(findings, pages = 1) {
    if (pages > 1)
        findings = findings.map(withoutOwnAddress);
    const groups = new Map();
    for (const f of findings) {
        const key = JSON.stringify(f.severity === 'pass' ? [f.id, f.title] : [f.id, f.severity, (0, titles_1.problemTitle)(f.title)]);
        groups.set(key, [...(groups.get(key) ?? []), f]);
    }
    return mergeViewports([...groups.values()].map((group) => {
        const [first] = group;
        const merged = { ...first, routes: unique(group.flatMap((f) => f.routes ?? [])) };
        if (first.severity === 'pass')
            return merged;
        // Pages with different counts share one finding, so its title cannot quote any one of them.
        if (group.some((f) => f.title !== first.title))
            merged.title = (0, titles_1.problemTitle)(first.title);
        const byElement = axeDetail(group, pages);
        if (byElement) {
            merged.detail = byElement;
        }
        else {
            const { detail, severalFixes } = groupedDetail(group, pages);
            merged.detail = detail;
            if (severalFixes)
                merged.remediation = 'These pages need different changes; each is listed under Evidence.';
        }
        if (unique(group.map((f) => f.detail)).length === 1)
            return merged;
        merged.location = unique(group.flatMap((f) => (f.location ? f.location.split(' ') : []))).join(' ') || undefined;
        return merged;
    }));
}
/** Attributes a site-wide finding to the page(s) that produced the traffic it is about. */
function routesFor(f, visits, entry) {
    const tokens = new Set((f.location ?? '').split(' '));
    const cookie = /cookie:(.+)$/.exec(f.location ?? '')?.[1];
    const matches = (url) => tokens.has((0, secrets_1.redactUrl)(url)) || tokens.has((0, secrets_1.redactUrl)(url.split('?')[0]));
    const routes = visits.filter((v) => cookie
        ? v.resources.some((r) => r.setCookies.some((c) => c.startsWith(`${cookie}=`)))
        : (f.category === 'cors' || f.category === 'api') && v.requests.some((r) => matches(r.url))).map((v) => v.route);
    return routes.length ? [...new Set(routes)] : [entry];
}
async function loadVisit(openPage, vp, url, targetUrl, isEntry, idleMs = 8_000) {
    const page = await openPage();
    page.setDefaultTimeout(30_000);
    const visit = {
        route: (0, secrets_1.redactUrl)(url), url, isEntry, name: vp.name, width: vp.width, height: vp.height, page,
        mainStatus: 0, mainHeaders: {}, mainSetCookies: [],
        resources: [], requests: [], consoleMessages: [], cookies: [], consoleErrors: [], pageErrors: [],
    };
    const tasks = [];
    const requests = new Map();
    page.on('request', (req) => {
        const entry = {
            url: req.url(), method: req.method(), resourceType: req.resourceType(), responded: false,
            isTarget: req.isNavigationRequest() && req.url() === targetUrl.split('#')[0],
        };
        requests.set(req, entry);
        visit.requests.push(entry);
    });
    page.on('requestfailed', (req) => {
        const entry = requests.get(req);
        if (entry)
            entry.failure = req.failure()?.errorText ?? 'request failed';
    });
    page.on('console', (m) => {
        if (visit.consoleMessages.length < 500)
            visit.consoleMessages.push({ type: m.type(), text: m.text().slice(0, 4000), ...(m.args().length ? {} : { fromBrowser: true }) });
        if (m.type() === 'error' && !/^Failed to load resource/i.test(m.text())) {
            visit.consoleErrors.push(m.text().slice(0, 300));
        }
    });
    page.on('websocket', (ws) => { (visit.webSockets ??= []).length < 20 && visit.webSockets.push(ws.url()); });
    page.on('pageerror', (e) => visit.pageErrors.push(String(e.message ?? e).slice(0, 300)));
    page.on('response', (resp) => {
        const entry = requests.get(resp.request());
        if (entry)
            entry.responded = true;
        tasks.push(captureResponse(resp, vp.name).then((c) => { if (c)
            visit.resources.push(c); }));
    });
    let main;
    try {
        main = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45_000 });
    }
    catch (e) {
        await (0, async_1.withTimeout)(page.close(), 5_000).catch(() => { });
        throw new Error(e.message.split('\n')[0]);
    }
    // A page held open by a stalled asset may never fire `load`, and one that streams or long-polls (a Salesforce
    // /webruntime/log/metrics beacon, say) never goes network-idle. This wait covers both (idle implies load) with a
    // limit, and the page is then scanned as it is.
    await page.waitForLoadState('networkidle', { timeout: idleMs }).catch(() => { });
    visit.url = page.url();
    if (main) {
        const h = headerMap(await (0, async_1.withTimeout)(main.headersArray(), 5_000).catch(() => []));
        visit.mainStatus = main.status();
        visit.mainHeaders = h.map;
        visit.mainSetCookies = h.cookies;
    }
    // A page that keeps polling adds tasks forever, so settling is bounded as a whole.
    const settle = async () => {
        for (let seen = -1; seen !== tasks.length;) {
            seen = tasks.length;
            await Promise.allSettled(tasks);
        }
    };
    await (0, async_1.withTimeout)(settle(), BODY_TIMEOUT_MS * 2).catch(() => { });
    visit.cookies = (await (0, async_1.withTimeout)(page.context().cookies(), 5_000).catch(() => [])).filter((c) => !c.httpOnly).map(({ name, value }) => ({ name, value }));
    return visit;
}
async function closeVisit(visit) {
    // Closing aborts in-flight requests; that must not be recorded as a network failure.
    visit.page.removeAllListeners('requestfailed');
    await (0, async_1.withTimeout)(visit.page.close(), 5_000).catch(() => { });
}
function collectResources(visits) {
    const seen = new Map();
    for (const v of visits)
        for (const r of v.resources) {
            const k = `${r.method} ${r.url}`;
            if (!seen.has(k))
                seen.set(k, r);
        }
    return [...seen.values()];
}
function scrubFinding(f, secrets) {
    const s = (t) => (0, auth_1.scrub)(t, secrets);
    // Credentials first, then patient identifiers and card numbers, whichever check produced the text.
    return (0, phi_mask_1.maskFinding)({ ...f, title: s(f.title), detail: s(f.detail), remediation: s(f.remediation), location: f.location && s(f.location), routes: f.routes?.map(s) });
}
async function runScan(opts) {
    // Filled as credentials become known; applied to everything that leaves this function.
    const secrets = (0, auth_1.authSecrets)(opts.auth?.login?.password ?? opts.basicAuth?.password, []);
    secrets.push(...Object.values(opts.extraHeaders).filter((v) => v.length >= 8));
    const deadline = opts.deadlineMs ?? (5 + (opts.maxPages ?? 1)) * 60_000;
    const abort = new AbortController();
    try {
        return await (0, async_1.withTimeout)(scan(opts, secrets, abort.signal), deadline, `Scan exceeded its ${Math.round(deadline / 1000)}s deadline; the target may be hanging.`);
    }
    catch (e) {
        throw new Error((0, auth_1.scrub)(e.message, secrets));
    }
    finally {
        abort.abort(); // closes the browser and cancels probes if the scan is still running
    }
}
async function scan(opts, secrets, signal) {
    const started = Date.now();
    const log = (msg) => opts.log?.((0, phi_mask_1.maskSensitive)((0, auth_1.scrub)(msg, secrets)));
    const selection = opts.compliance ?? { auto: true, modules: types_1.COMPLIANCE_MODULES };
    const framework = opts.framework ?? 'auto';
    const pageChecks = PAGE_CHECKS.filter((c) => !c.module || selection.modules.includes(c.module));
    let state = opts.auth?.storageStatePath ? (0, auth_1.loadStorageState)(opts.auth.storageStatePath) : undefined;
    secrets.push(...(0, auth_1.authSecrets)(undefined, [state]));
    const maxPages = opts.maxPages ?? 1;
    // Fast mode: nothing waits longer than this for a request or spinner that is not finishing.
    const stallMs = opts.fast ? 5_000 : undefined;
    const idleMs = opts.fast ? 5_000 : 8_000;
    if (opts.blockPrivateNetworks)
        await (0, network_guard_1.assertPublicUrl)(opts.targetUrl, opts.networkGuard?.resolve);
    const safeFetch = opts.blockPrivateNetworks ? (0, network_guard_1.guardedFetch)(opts.networkGuard) : undefined;
    const origin = new URL(opts.targetUrl).origin;
    const authHeader = opts.basicAuth
        ? { authorization: 'Basic ' + Buffer.from(`${opts.basicAuth.username}:${opts.basicAuth.password}`).toString('base64') }
        : {};
    // Extra headers / credentials are only ever sent to the target origin, never to third parties.
    const sameOriginHeaders = { ...opts.extraHeaders };
    const prober = (0, probe_1.createProber)({ targetOrigin: origin, extraHeaders: sameOriginHeaders, authHeader, signal, fetch: safeFetch });
    // Loaded before the browser starts, so a bad document fails fast.
    const openapi = opts.openapi ? await (0, api_qa_1.loadSpec)(opts.openapi, origin, { ...sameOriginHeaders, ...authHeader }, prober(origin), safeFetch) : undefined;
    const hasCredentials = !!opts.basicAuth || Object.keys(sameOriginHeaders).some((k) => probe_1.CREDENTIAL_HEADER.test(k));
    const makeContext = (site, visits, targetUrl) => ({
        targetUrl,
        origin: site,
        visits,
        resources: () => collectResources(visits),
        openapi,
        authenticated: !!opts.auth,
        compliance: selection,
        framework,
        hasCredentials: hasCredentials && site === origin,
        probe: prober(site),
    });
    let guard;
    if (opts.blockPrivateNetworks)
        guard = await (0, network_guard_1.startNetworkGuard)(opts.networkGuard);
    const browser = await playwright_1.chromium.launch({ headless: true, args: guard ? network_guard_1.GUARD_BROWSER_ARGS : [] }).catch(async (e) => { await guard?.close(); throw e; });
    const stop = () => void browser.close().catch(() => { });
    signal.addEventListener('abort', stop);
    try {
        signal.throwIfAborted();
        const openPage = (context) => async () => {
            const page = await context.newPage();
            await (0, origin_headers_1.scopeHeaders)(page, origin, sameOriginHeaders);
            return page;
        };
        const contexts = [];
        const trackersIn = (visit) => privacy_a11y_1.AD_TRACKERS.filter((t) => visit.requests.some((r) => t.match(r.url))).map((t) => t.name);
        const loadWithGpc = async (url) => {
            const context = await browser.newContext({
                viewport: { width: VIEWPORTS[0].width, height: VIEWPORTS[0].height },
                httpCredentials: opts.basicAuth ? { ...opts.basicAuth, origin, send: 'always' } : undefined,
                serviceWorkers: 'block',
                acceptDownloads: false,
                extraHTTPHeaders: { 'sec-gpc': '1' },
                proxy: guard && { server: guard.server },
            });
            try {
                await context.addInitScript('window.__name = window.__name || ((f) => f); Object.defineProperty(Navigator.prototype, "globalPrivacyControl", { get: () => true, configurable: true });');
                return trackersIn(await loadVisit(openPage(context), VIEWPORTS[0], url, opts.targetUrl, true, idleMs));
            }
            finally {
                await (0, async_1.withTimeout)(context.close(), 5_000).catch(() => { });
            }
        };
        for (const vp of opts.fast ? VIEWPORTS.slice(0, 1) : VIEWPORTS) {
            const context = await browser.newContext({
                viewport: { width: vp.width, height: vp.height },
                httpCredentials: opts.basicAuth ? { ...opts.basicAuth, origin, send: 'always' } : undefined,
                serviceWorkers: 'block',
                acceptDownloads: false,
                storageState: state,
                proxy: guard && { server: guard.server },
            }).catch(() => { throw new Error('The auth state could not be loaded into the browser (check the cookie entries).'); });
            // tsx/esbuild may inject a __name helper into page.evaluate callbacks; define it in the page.
            await context.addInitScript('window.__name = window.__name || ((f) => f);');
            contexts.push(context);
            // Sign in once, then hand the session to the other viewport.
            if (opts.auth?.login && contexts.length === 1) {
                log('Signing in');
                await (0, auth_1.performLogin)(context, opts.auth.login, openPage(context));
                state = await context.storageState();
                secrets.push(...(0, auth_1.authSecrets)(undefined, [state]));
            }
        }
        const frontier = new crawler_1.Frontier(opts.targetUrl);
        const pages = [];
        const found = [];
        const allVisits = [];
        let crawlOrigin = origin;
        // Pages scanned, plus loads wasted on redirects to an already scanned route.
        let used = 0;
        for (let url = frontier.next(); url && used < maxPages; url = frontier.next()) {
            const isEntry = pages.length === 0;
            const route = (0, secrets_1.redactUrl)(url);
            const visits = [];
            try {
                log(`Loading ${route} (page ${pages.length + 1}, max ${maxPages})`);
                // Both viewports load at the same time: they are separate browser contexts, and waiting for one before starting the
                // other doubled the loading time of every page.
                const second = contexts[1] ? loadVisit(openPage(contexts[1]), VIEWPORTS[1], url, opts.targetUrl, isEntry, idleMs) : undefined;
                second?.catch(() => { }); // awaited below; a desktop failure must not leave this one unhandled
                const desktop = await loadVisit(openPage(contexts[0]), VIEWPORTS[0], url, opts.targetUrl, isEntry, idleMs).catch(async (e) => {
                    const other = await second?.catch(() => undefined);
                    if (other)
                        await closeVisit(other);
                    throw e;
                });
                visits.push(desktop);
                if (second)
                    visits.push(await second);
                const final = desktop.page.url();
                if (isEntry && opts.auth && new URL(final).pathname !== new URL(url).pathname && (await (0, auth_1.hasVisiblePasswordField)(desktop.page))) {
                    throw new Error('Authentication was not accepted: the target redirected to a login form (expired auth state?).');
                }
                if (isEntry) {
                    // Follow http->https or www redirects, but never wander off to another site (e.g. SSO).
                    if ((0, crawler_1.sameSite)(final, opts.targetUrl))
                        crawlOrigin = new URL(final).origin;
                    if (crawlOrigin !== origin && (opts.basicAuth || Object.keys(sameOriginHeaders).length)) {
                        log(`Warning: the target redirected to ${crawlOrigin}. Extra headers and Basic auth are only sent to ${origin}; use the final URL as the target to send them there.`);
                    }
                    frontier.claim(url, final);
                }
                else {
                    const offSite = !(0, origin_1.isSameOrigin)(final, crawlOrigin);
                    const duplicate = !offSite && !frontier.claim(url, final);
                    if (duplicate)
                        used++;
                    if (offSite || duplicate || !/html/i.test(desktop.mainHeaders['content-type'] ?? '')) {
                        log(`Skipping ${route}: redirected off-site, already scanned, or not an HTML page`);
                        for (const v of visits)
                            await closeVisit(v);
                        continue;
                    }
                }
                // US opt-out signal: if the entry page loaded trackers, load it once more as a fresh visitor who sends Global Privacy
                // Control, and record what still runs. A failed second load only means there is nothing to report about it.
                if (isEntry && !opts.auth && selection.modules.includes('gdpr') && trackersIn(desktop).length) {
                    log('Repeating the first page with the Global Privacy Control signal');
                    desktop.gpcTrackers = await loadWithGpc(url).catch(() => undefined);
                }
                // SAPUI5 renders asynchronously: wait (bounded) for it before any check judges the page.
                for (const v of visits) {
                    await (0, fiori_hygiene_1.prepareUi5)(v, framework, stallMs);
                    await (0, salesforce_hygiene_1.prepareSalesforce)(v, framework, stallMs);
                    await (0, ai_hygiene_1.prepareAi)(v, framework, stallMs);
                }
            }
            catch (e) {
                const reason = e.message;
                for (const v of visits)
                    await closeVisit(v);
                if (isEntry)
                    throw new Error(`Could not load ${opts.targetUrl}: ${reason}`);
                if (/download is starting/i.test(reason))
                    continue;
                used++;
                pages.push(route);
                found.push({
                    id: 'layout/page-unreachable', category: 'layout', severity: 'warning',
                    title: 'Linked page could not be loaded', detail: `${route}: ${(0, secrets_1.redactUrl)(reason)}`,
                    remediation: 'Fix or remove the link, or check that the page finishes loading.', location: route, routes: [route],
                });
                continue;
            }
            used++;
            pages.push(route);
            log(`Checking ${route}`);
            const pageFindings = await runChecks(pageChecks, makeContext(crawlOrigin, visits, isEntry ? url : route));
            found.push(...pageFindings.map((f) => ({ ...f, routes: [route] })));
            if (maxPages > 1) {
                for (const v of visits)
                    frontier.add(await (0, crawler_1.extractLinks)(v.page).catch(() => []), crawlOrigin);
            }
            for (const v of visits)
                await closeVisit(v);
            allVisits.push(...visits);
        }
        log('Running origin-wide checks');
        const site = await runChecks(SITE_CHECKS, makeContext(crawlOrigin, allVisits, opts.targetUrl));
        found.push(...site.map((f) => ({ ...f, routes: f.routes ?? routesFor(f, allVisits, pages[0]) })));
        // Sessions can be refreshed during the scan.
        secrets.push(...(await refreshedSessionSecrets(contexts)));
        // Allowlist first, so ignoring one route does not hide the same issue on another.
        const { kept, ignored } = (0, config_1.applyConfig)(found, opts.config);
        return { targetUrl: (0, phi_mask_1.maskSensitive)(opts.targetUrl), pages: pages.map((p) => (0, phi_mask_1.maskSensitive)((0, auth_1.scrub)(p, secrets))), findings: mergeFindings(kept.map((f) => scrubFinding(f, secrets)), pages.length), ignoredCount: ignored, durationMs: Date.now() - started, screens: [...new Set(allVisits.map((v) => v.name))] };
    }
    finally {
        signal.removeEventListener('abort', stop);
        await (0, async_1.withTimeout)(browser.close(), 15_000).catch(() => { });
        await guard?.close();
    }
}
async function captureResponse(resp, viewport) {
    try {
        const req = resp.request();
        const rt = req.resourceType();
        const { map, cookies } = headerMap(await (0, async_1.withTimeout)(resp.headersArray(), BODY_TIMEOUT_MS));
        const contentType = map['content-type'] ?? '';
        let reqHeaders = {};
        try {
            reqHeaders = await (0, async_1.withTimeout)(req.allHeaders(), BODY_TIMEOUT_MS);
        }
        catch {
            reqHeaders = req.headers();
        }
        let body;
        let requestBody;
        if ((rt === 'xhr' || rt === 'fetch') && /^(?:POST|PUT|PATCH)$/i.test(req.method())) {
            try {
                requestBody = req.postData()?.slice(0, 64 * 1024) ?? undefined;
            }
            catch { /* binary or unavailable */ }
        }
        const len = Number(map['content-length'] ?? 0);
        const textual = !contentType || TEXTUAL.test(contentType);
        if (BODY_TYPES.has(rt) && textual && !/event-stream/i.test(contentType) && len <= MAX_BODY && resp.status() !== 204) {
            const max = (rt === 'xhr' || rt === 'fetch') && !/json/i.test(contentType) ? MAX_STREAM_BODY : MAX_BODY;
            try {
                // Playwright cannot read part of a body, so a response that never ends is abandoned.
                body = (await (0, async_1.withTimeout)(resp.text(), BODY_TIMEOUT_MS)).slice(0, max);
            }
            catch {
                body = undefined; // redirects, aborted or never-ending bodies
            }
        }
        return {
            url: resp.url(), method: req.method(), status: resp.status(), resourceType: rt,
            contentType, headers: map, setCookies: cookies, requestHeaders: reqHeaders, body, requestBody, viewport,
        };
    }
    catch {
        return null;
    }
}
