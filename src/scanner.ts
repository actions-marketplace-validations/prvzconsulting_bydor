import { chromium, type BrowserContext, type Page, type Request } from 'playwright';
import { type BydorConfig, type CapturedRequest, type CapturedResponse, type Check, type ComplianceModule, type Finding, type Framework, type ScanContext, type ScanResult, type Visit } from './types';
import { mergeFindings } from './merge';
import { applyConfig } from './config';
import { authSecrets, hasVisiblePasswordField, loadStorageState, performLogin, scrub, type AuthOptions, type StorageState } from './auth';
import { extractLinks, Frontier, listedPages, sameSite } from './crawler';
import { MAX_PAGES_LIMIT } from './options';
import { collectControls, pageControls } from './untested';
import { accessNotTested, checkOtherUsersData, recordPattern } from './checks/access';
import { checkSecrets, redactUrl } from './checks/secrets';
import { checkHeaders } from './checks/headers';
import { checkCors } from './checks/cors';
import { checkApiQa, loadSpec } from './checks/api-qa';
import { checkDomSecurity } from './checks/dom-security';
import { checkLibraries, checkPageData, checkSourceMaps } from './checks/exposure';
import { checkLayout } from './checks/layout';
import { checkPerformance, isPerfName, performanceChecked, perfChecksFor } from './checks/performance';
import { checkHipaaHygiene } from './checks/hipaa-hygiene';
import { checkPaymentHygiene } from './checks/payment-hygiene';
import { AD_TRACKERS, checkPrivacyA11y } from './checks/privacy-a11y';
import { checkWcag } from './checks/wcag';
import { checkFioriHygiene, detectUi5, prepareUi5 } from './checks/fiori-hygiene';
import { checkSalesforceHygiene, detectSalesforce, prepareSalesforce } from './checks/salesforce-hygiene';
import { checkAiHygiene, detectAi, prepareAi } from './checks/ai-hygiene';
import { complianceFor } from './options';
import { maskFinding, maskSensitive } from './utils/phi-mask';
import { withTimeout } from './utils/async';
import { isFirstParty, isSameOrigin } from './utils/origin';
import { assertPublicUrl, guardedFetch, GUARD_BROWSER_ARGS, startNetworkGuard, type GuardOptions, type NetworkGuard } from './utils/network-guard';
import { scopeHeaders } from './utils/origin-headers';
import { createProber, CREDENTIAL_HEADER } from './utils/probe';

/** Says how a crawl picked its pages. Keep it true to Frontier in crawler.ts. */
const pageSelection = (limit: number, types: { covered: number; found: number }) => `Page selection: same-origin links grouped into page types by address pattern and sampled evenly across types in a fixed order (top-level pages first, then the types with the most addresses), up to ${limit} pages; ${types.covered} of ${types.found} page types found were covered. Routes are normalised and de-duplicated; sign-out, delete and cart actions and file downloads are excluded.`;

const listedSelection = (listed: number, limit: number) => `Page selection: the start address and the ${listed} address(es) listed for this scan, in the order given; ${
  limit > listed + 1 ? `then same-origin links up to ${limit} pages` : 'no links were followed'}.`;

export interface ScanProgress { done: number; max: number; findings: Finding[] }

export interface ScanOptions {
  /** Called after each page with what has been found so far. */
  onPage?: (progress: ScanProgress) => void;
  targetUrl: string;
  extraHeaders: Record<string, string>;
  basicAuth?: { username: string; password: string };
  config: BydorConfig;
  /** Pages to scan, following same-origin links from the entry page. Default 1. */
  maxPages?: number;
  /** Addresses to scan after the entry page, on the same site. Every one is scanned; `maxPages` only adds followed links beyond them. */
  pages?: string[];
  /** Path or URL of an OpenAPI 3 / Swagger 2 JSON document. */
  openapi?: string;
  /** Sign in before scanning. */
  auth?: AuthOptions;
  /** A second user's saved session, to check they cannot read what the first one saw. Needs `auth`. */
  secondAuth?: { storageStatePath: string };
  log?: (msg: string) => void;
  /** What to check the site as. Basic checks always run; anything else runs only when named here. */
  /** Required from users (CLI, Action, API); only internal callers may leave it out. */
  frameworks?: Framework[];
  /** Names of checks (CHECK_NAMES) switched off for this scan. The report says which. */
  disabledChecks?: string[];
  /** Hard limit for the whole scan. Default 5 minutes plus 1 minute per page. */
  deadlineMs?: number;
  /** Refuse targets, and every connection, that resolve to private, loopback or link-local addresses (SSRF guard for web UIs). */
  blockPrivateNetworks?: boolean;
  /** Tests only: how the guard resolves and reaches names. */
  networkGuard?: GuardOptions;
  /** Quick mode for development: desktop viewport only, and a 5s ceiling on every wait for a stalled request or spinner. */
  fast?: boolean;
}

const VIEWPORTS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'mobile', width: 390, height: 844 },
] as const;

const MAX_BODY = 5 * 1024 * 1024;
// xhr/fetch text that is not JSON may be a stream of any length.
const MAX_STREAM_BODY = 512 * 1024;
const BODY_TIMEOUT_MS = 5_000;
const TEXTUAL = /json|javascript|ecmascript|text\/|html|xml|multipart\/mixed/i;
const BODY_TYPES = new Set(['document', 'script', 'xhr', 'fetch']);

type NamedCheck = { name: string; category: Finding['category']; run: Check; module?: ComplianceModule; framework?: Framework };
/** Run against every scanned page. */
const PAGE_CHECKS: NamedCheck[] = [
  { name: 'secrets', category: 'secrets', run: checkSecrets },
  { name: 'dom-security', category: 'dom', run: checkDomSecurity },
  { name: 'source-maps', category: 'headers', run: checkSourceMaps },
  { name: 'libraries', category: 'dom', run: checkLibraries },
  { name: 'page-data', category: 'headers', run: checkPageData },
  // Before layout, which scrolls the page and switches lazy images to eager.
  { name: 'payment-hygiene', category: 'pci', run: checkPaymentHygiene, module: 'pci' },
  { name: 'hipaa-hygiene', category: 'hipaa', run: checkHipaaHygiene, module: 'hipaa' },
  { name: 'privacy-a11y', category: 'gdpr', run: checkPrivacyA11y, module: 'gdpr' },
  { name: 'fiori-hygiene', category: 'fiori', run: checkFioriHygiene, framework: 'fiori' },
  { name: 'salesforce-hygiene', category: 'salesforce', run: checkSalesforceHygiene, framework: 'salesforce' },
  { name: 'ai-hygiene', category: 'ai', run: checkAiHygiene, framework: 'ai' },
  // axe-core runs on the settled page, before layout scrolls it.
  { name: 'wcag', category: 'a11y', run: checkWcag, module: 'a11y' },
  { name: 'layout', category: 'layout', run: checkLayout },
  { name: 'performance', category: 'performance', run: checkPerformance },
];
/** Names of the per-page checks in run order. Exposed so tests can pin the ordering (axe before layout). */
/**
 * Secrets from sessions that were refreshed during the scan, so they can be scrubbed from the output. Best effort: reading a
 * heavy page's session state can be slow, and by this point every check has finished, so a slow or failing read must never
 * discard the finished scan. It only means that context's refreshed values are not added to the scrub list.
 */
export async function refreshedSessionSecrets(contexts: readonly Pick<BrowserContext, 'storageState'>[], timeoutMs = 10_000): Promise<string[]> {
  const out: string[] = [];
  for (const context of contexts) {
    const state = await withTimeout(context.storageState(), timeoutMs).catch(() => undefined);
    out.push(...authSecrets(undefined, [state]));
  }
  return out;
}

export const pageCheckOrder = (): string[] => PAGE_CHECKS.map((c) => c.name);
/** Run once for the whole origin. */
const SITE_CHECKS: NamedCheck[] = [
  { name: 'headers', category: 'headers', run: checkHeaders },
  { name: 'cors', category: 'cors', run: checkCors },
  { name: 'api-qa', category: 'api', run: checkApiQa },
];

function headerMap(arr: { name: string; value: string }[]): { map: Record<string, string>; cookies: string[] } {
  const map: Record<string, string> = {};
  const cookies: string[] = [];
  for (const { name, value } of arr) {
    const k = name.toLowerCase();
    if (k === 'set-cookie') {
      cookies.push(...value.split('\n').filter(Boolean));
      map[k] = map[k] ? `${map[k]}\n${value}` : value;
    } else {
      map[k] = map[k] ? `${map[k]}, ${value}` : value;
    }
  }
  return { map, cookies };
}

/** Frameworks seen on a page that the user did not name. Looking only: none of their checks run. */
async function unnamedFrameworks(visit: Visit, named: Framework[]): Promise<Framework[]> {
  const seen: Framework[] = [];
  const look = async (f: Framework, detected: () => Promise<boolean>) => {
    if (!named.includes(f) && (await detected().catch(() => false))) seen.push(f);
  };
  await look('fiori', async () => (await detectUi5(visit)).signals.length > 0);
  await look('salesforce', async () => (await detectSalesforce(visit)).size >= 2);
  await look('ai', async () => (await detectAi(visit)).signals.size > 0);
  return seen;
}

const FRAMEWORK_LABEL: Record<Framework, string> = { web: 'Web', salesforce: 'Salesforce', fiori: 'SAP Fiori', ai: 'AI / LLM', hipaa: 'HIPAA', pci: 'PCI-DSS', gdpr: 'GDPR', wcag: 'WCAG',
  performance: 'Performance', 'perf-compression': 'Performance', 'perf-caching': 'Performance', 'perf-images': 'Performance', 'perf-scripts': 'Performance', 'perf-repeated-calls': 'Performance', 'perf-dev-build': 'Performance' };

/** The named frameworks' waits. One that crashes must not fail the scan; its check then reports on what is there. */
async function prepareVisit(visit: Visit, named: Framework[], off: Set<string>, stallMs: number | undefined, log: (m: string) => void): Promise<void> {
  const steps = [['fiori', 'fiori-hygiene', prepareUi5], ['salesforce', 'salesforce-hygiene', prepareSalesforce], ['ai', 'ai-hygiene', prepareAi]] as const;
  for (const [framework, check, prepare] of steps) {
    if (!named.includes(framework) || off.has(check)) continue;
    await prepare(visit, true, stallMs).catch(() => log(`The ${FRAMEWORK_LABEL[framework]} wait could not complete`));
  }
}

async function runChecks(checks: NamedCheck[], ctx: ScanContext, failed: Set<string>): Promise<Finding[]> {
  const all: Finding[] = [];
  for (const c of checks) {
    try {
      all.push(...(await c.run(ctx)).map((f) => ({ ...f, check: c.name })));
    } catch (e) {
      failed.add(c.name);
      all.push({
        id: `${c.category}/check-error`,
        category: c.category,
        severity: 'warning',
        title: `The ${c.name} check could not complete`,
        detail: `Internal error: ${(e as Error).message}`,
        remediation: 'Re-run the scan; if it persists, open an issue with the scan log.',
      });
    }
  }
  return all;
}

/** Attributes a site-wide finding to the page(s) that produced the traffic it is about. */
function routesFor(f: Finding, visits: Visit[], entry: string): string[] {
  const tokens = new Set((f.location ?? '').split(' '));
  const cookie = /cookie:(.+)$/.exec(f.location ?? '')?.[1];
  const matches = (url: string) => tokens.has(redactUrl(url)) || tokens.has(redactUrl(url.split('?')[0]));
  const routes = visits.filter((v) => cookie
    ? v.resources.some((r) => r.setCookies.some((c) => c.startsWith(`${cookie}=`)))
    : (f.category === 'cors' || f.category === 'api') && v.requests.some((r) => matches(r.url))).map((v) => v.route);
  return routes.length ? [...new Set(routes)] : [entry];
}

async function loadVisit(openPage: () => Promise<Page>, vp: (typeof VIEWPORTS)[number], url: string, targetUrl: string, isEntry: boolean, idleMs = 8_000) {
  const page = await openPage();
  page.setDefaultTimeout(30_000);
  const visit: Visit = {
    route: redactUrl(url), url, isEntry, name: vp.name, width: vp.width, height: vp.height, page,
    mainStatus: 0, mainHeaders: {}, mainSetCookies: [],
    resources: [], requests: [], consoleMessages: [], cookies: [], consoleErrors: [], pageErrors: [],
  };
  const tasks: Promise<void>[] = [];
  const requests = new Map<Request, CapturedRequest>();
  page.on('request', (req) => {
    const entry: CapturedRequest = {
      url: req.url(), method: req.method(), resourceType: req.resourceType(), responded: false,
      isTarget: req.isNavigationRequest() && req.url() === targetUrl.split('#')[0],
    };
    requests.set(req, entry);
    visit.requests.push(entry);
  });
  page.on('requestfailed', (req) => {
    const entry = requests.get(req);
    if (entry) entry.failure = req.failure()?.errorText ?? 'request failed';
  });
  page.on('console', (m) => {
    if (visit.consoleMessages.length < 500) visit.consoleMessages.push({ type: m.type(), text: m.text().slice(0, 4000), ...(m.args().length ? {} : { fromBrowser: true }) });
    if (m.type() === 'error' && !/^Failed to load resource/i.test(m.text())) {
      visit.consoleErrors.push(m.text().slice(0, 300));
    }
  });
  page.on('websocket', (ws) => { (visit.webSockets ??= []).length < 20 && visit.webSockets.push(ws.url()); });
  page.on('pageerror', (e) => visit.pageErrors.push(String(e.message ?? e).slice(0, 300)));
  page.on('response', (resp) => {
    const entry = requests.get(resp.request());
    if (entry) entry.responded = true;
    tasks.push(captureResponse(resp, vp.name).then((c) => { if (c) visit.resources.push(c); }));
  });

  let main;
  try {
    main = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45_000 });
  } catch (e) {
    await withTimeout(page.close(), 5_000).catch(() => {});
    throw new Error((e as Error).message.split('\n')[0]);
  }
  // A page held open by a stalled asset may never fire `load`, and one that streams or long-polls (a Salesforce
  // /webruntime/log/metrics beacon, say) never goes network-idle. This wait covers both (idle implies load) with a
  // limit, and the page is then scanned as it is.
  await page.waitForLoadState('networkidle', { timeout: idleMs }).catch(() => {});
  visit.url = page.url();
  if (main) {
    const h = headerMap(await withTimeout(main.headersArray(), 5_000).catch(() => []));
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
  await withTimeout(settle(), BODY_TIMEOUT_MS * 2).catch(() => {});
  visit.cookies = (await withTimeout(page.context().cookies(), 5_000).catch(() => [])).filter((c) => !c.httpOnly).map(({ name, value }) => ({ name, value }));
  return visit;
}

async function closeVisit(visit: Visit): Promise<void> {
  // Closing aborts in-flight requests; that must not be recorded as a network failure.
  visit.page.removeAllListeners('requestfailed');
  await withTimeout(visit.page.close(), 5_000).catch(() => {});
}

function collectResources(visits: Visit[]): CapturedResponse[] {
  const seen = new Map<string, CapturedResponse>();
  for (const v of visits) for (const r of v.resources) {
    const k = `${r.method} ${r.url}`;
    if (!seen.has(k)) seen.set(k, r);
  }
  return [...seen.values()];
}

function scrubFinding(f: Finding, secrets: string[]): Finding {
  const s = (t: string) => scrub(t, secrets);
  // Credentials first, then patient identifiers and card numbers, whichever check produced the text.
  return maskFinding({ ...f, title: s(f.title), detail: s(f.detail), remediation: s(f.remediation), location: f.location && s(f.location), routes: f.routes?.map(s),
    items: f.items?.map((i) => ({ what: s(i.what), pages: i.pages?.map(s) })) });
}

export async function runScan(input: ScanOptions): Promise<ScanResult> {
  const listed = input.pages?.length ? listedPages(input.targetUrl, input.pages) : [];
  if (listed.length >= MAX_PAGES_LIMIT) throw new Error(`Too many listed addresses: ${listed.length}. One run scans at most ${MAX_PAGES_LIMIT} pages.`);
  const opts: ScanOptions = listed.length ? { ...input, pages: listed, maxPages: Math.max(input.maxPages ?? 1, listed.length + 1) } : { ...input, pages: undefined };
  // Filled as credentials become known; applied to everything that leaves this function.
  const secrets = authSecrets(opts.auth?.login?.password ?? opts.basicAuth?.password, []);
  secrets.push(...Object.values(opts.extraHeaders).filter((v) => v.length >= 8));
  const deadline = opts.deadlineMs ?? (5 + (opts.maxPages ?? 1)) * 60_000;
  const abort = new AbortController();
  try {
    return await withTimeout(scan(opts, secrets, abort.signal), deadline,
      `Scan exceeded its ${Math.round(deadline / 1000)}s deadline; the target may be hanging.`);
  } catch (e) {
    throw new Error(scrub((e as Error).message, secrets));
  } finally {
    abort.abort(); // closes the browser and cancels probes if the scan is still running
  }
}

async function scan(opts: ScanOptions, secrets: string[], signal: AbortSignal): Promise<ScanResult> {
  const started = Date.now();
  const log = (msg: string) => opts.log?.(maskSensitive(scrub(msg, secrets)));
  const frameworks = opts.frameworks ?? ['web'];
  const selection = complianceFor(frameworks);
  const off = new Set(opts.disabledChecks ?? []);
  // Naming only performance asks for performance alone; naming anything with it keeps the basic checks.
  const performanceOnly = frameworks.length > 0 && frameworks.every(isPerfName);
  const perf = perfChecksFor(frameworks).length > 0;
  const wanted = (c: NamedCheck) => !off.has(c.name) && (!c.framework || frameworks.includes(c.framework))
    && (c.name === 'performance' ? perf : !performanceOnly);
  const pageChecks = PAGE_CHECKS.filter((c) => wanted(c) && (!c.module || selection.modules.includes(c.module)));
  const unnamed = new Set<Framework>();
  const failedChecks = new Set<string>();
  let state: StorageState | undefined = opts.auth?.storageStatePath ? loadStorageState(opts.auth.storageStatePath) : undefined;
  secrets.push(...authSecrets(undefined, [state]));
  if (opts.secondAuth && !opts.auth) throw new Error('A second user needs a first one: sign in with auth-state or a login form as well.');
  const secondState = opts.secondAuth ? loadStorageState(opts.secondAuth.storageStatePath) : undefined;
  secrets.push(...authSecrets(undefined, [secondState]));
  const maxPages = opts.maxPages ?? 1;
  // Fast mode: nothing waits longer than this for a request or spinner that is not finishing.
  const stallMs = opts.fast ? 5_000 : undefined;
  const idleMs = opts.fast ? 5_000 : 8_000;
  if (opts.blockPrivateNetworks) await assertPublicUrl(opts.targetUrl, opts.networkGuard?.resolve);
  const safeFetch = opts.blockPrivateNetworks ? guardedFetch(opts.networkGuard) : undefined;
  const origin = new URL(opts.targetUrl).origin;
  const authHeader: Record<string, string> = opts.basicAuth
    ? { authorization:'Basic ' + Buffer.from(`${opts.basicAuth.username}:${opts.basicAuth.password}`).toString('base64') }
    : ({} as Record<string, string>);
  // Extra headers / credentials are only ever sent to the target origin, never to third parties.
  const sameOriginHeaders: Record<string, string> = { ...opts.extraHeaders };
  const prober = createProber({ targetOrigin: origin, extraHeaders: sameOriginHeaders, authHeader, signal, fetch: safeFetch });

  // Loaded before the browser starts, so a bad document fails fast.
  const openapi = opts.openapi ? await loadSpec(opts.openapi, origin, { ...sameOriginHeaders, ...authHeader }, prober(origin), safeFetch) : undefined;
  const hasCredentials = !!opts.basicAuth || Object.keys(sameOriginHeaders).some((k) => CREDENTIAL_HEADER.test(k));

  const makeContext = (site: ScanContext['origin'], visits: Visit[], targetUrl: string): ScanContext => ({
    targetUrl,
    origin: site,
    visits,
    resources: () => collectResources(visits),
    openapi,
    authenticated: !!opts.auth,
    compliance: selection,
    frameworks,
    hasCredentials: hasCredentials && site === origin,
    probe: prober(site),
  });

  let guard: NetworkGuard | undefined;
  if (opts.blockPrivateNetworks) guard = await startNetworkGuard(opts.networkGuard);
  const browser = await chromium.launch({ headless: true, args: guard ? GUARD_BROWSER_ARGS : [] }).catch(async (e) => { await guard?.close(); throw e; });
  const stop = () => void browser.close().catch(() => {});
  signal.addEventListener('abort', stop);
  try {
    signal.throwIfAborted();
    const openPage = (context: BrowserContext) => async () => {
      const page = await context.newPage();
      await scopeHeaders(page, origin, sameOriginHeaders);
      return page;
    };
    const contexts: BrowserContext[] = [];
    const trackersIn = (visit: Visit) => AD_TRACKERS.filter((t) => visit.requests.some((r) => t.match(r.url))).map((t) => t.name);
    const loadWithGpc = async (url: string): Promise<string[]> => {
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
      } finally {
        await withTimeout(context.close(), 5_000).catch(() => {});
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
        await performLogin(context, opts.auth.login, openPage(context));
        state = await context.storageState();
        secrets.push(...authSecrets(undefined, [state]));
      }
    }

    const asSecondUser = async (session: StorageState, site: string, firstVisits: Visit[]): Promise<Finding[]> => {
      const context = await browser.newContext({
        viewport: { width: VIEWPORTS[0].width, height: VIEWPORTS[0].height },
        httpCredentials: opts.basicAuth ? { ...opts.basicAuth, origin, send: 'always' } : undefined,
        serviceWorkers: 'block',
        acceptDownloads: false,
        storageState: session,
        proxy: guard && { server: guard.server },
      }).catch(() => { throw new Error('The second auth state could not be loaded into the browser (check the cookie entries).'); });
      try {
        await context.addInitScript('window.__name = window.__name || ((f) => f);');
        // A start address that names a record would make the second user ask for the first user's record themselves.
        const start = recordPattern(opts.targetUrl) ? new URL('/', site).toString() : opts.targetUrl;
        const own = new Frontier(start);
        const seen: CapturedResponse[] = [];
        for (let url: string | undefined, used = 0; used < maxPages && (url = own.next()); used++) {
          const visit = await loadVisit(openPage(context), VIEWPORTS[0], url, opts.targetUrl, used === 0, idleMs).catch((e) => { if (used === 0) throw e; return undefined; });
          if (!visit) continue;
          try {
            if (used === 0 && (await hasVisiblePasswordField(visit.page))) return [accessNotTested('The second session was shown a login form. It may have expired; save it again.')];
            seen.push(...visit.resources);
            own.claim(url, visit.page.url());
            if (maxPages > 1) own.add(await extractLinks(visit.page).catch(() => []), site);
          } finally {
            await closeVisit(visit);
          }
        }
        return await checkOtherUsersData({
          origin: site,
          first: collectResources(firstVisits),
          second: { resources: seen, cookieFor: async (url) => (await context.cookies(url)).map((c) => `${c.name}=${c.value}`).join('; ') },
          probe: prober(site),
        });
      } finally {
        secrets.push(...(await refreshedSessionSecrets([context])));
        await withTimeout(context.close(), 5_000).catch(() => {});
      }
    };

    const frontier = new Frontier(opts.targetUrl);
    const listed = new Set(opts.pages ?? []);
    frontier.list([...listed]);
    // A listed address that was not scanned is always said, never dropped.
    const notScanned = (route: string, why: string) => found.push({
      id: 'layout/page-unreachable', category: 'layout', severity: 'warning',
      title: 'Listed address was not scanned', detail: `${route}: ${why}`,
      remediation: 'Check the address, and that the signed-in user may open it.', location: route, routes: [route],
    });
    const pages: string[] = [];
    const found: Finding[] = [];
    const controls: { page: string; screens: Awaited<ReturnType<typeof collectControls>>[] }[] = [];
    const allVisits: Visit[] = [];
    let crawlOrigin = origin;
    // Pages scanned, plus loads wasted on redirects to an already scanned route.
    let used = 0;

    for (let url: string | undefined; used < maxPages && (url = frontier.next()); ) {
      const isEntry = pages.length === 0;
      const route = redactUrl(url);
      const visits: Visit[] = [];
      try {
        log(`Loading ${route} (page ${pages.length + 1}, max ${maxPages})`);
        // Both viewports load at the same time: they are separate browser contexts, and waiting for one before starting the
        // other doubled the loading time of every page.
        const second = contexts[1] ? loadVisit(openPage(contexts[1]), VIEWPORTS[1], url, opts.targetUrl, isEntry, idleMs) : undefined;
        second?.catch(() => {}); // awaited below; a desktop failure must not leave this one unhandled
        const desktop = await loadVisit(openPage(contexts[0]), VIEWPORTS[0], url, opts.targetUrl, isEntry, idleMs).catch(async (e) => {
          const other = await second?.catch(() => undefined);
          if (other) await closeVisit(other);
          throw e;
        });
        visits.push(desktop);
        if (second) visits.push(await second);
        const final = desktop.page.url();
        if (isEntry && opts.auth && new URL(final).pathname !== new URL(url).pathname && (await hasVisiblePasswordField(desktop.page))) {
          throw new Error('Authentication was not accepted: the target redirected to a login form (expired auth state?).');
        }
        if (isEntry) {
          // Follow http->https or www redirects, but never wander off to another site (e.g. SSO).
          if (sameSite(final, opts.targetUrl)) crawlOrigin = new URL(final).origin;
          if (crawlOrigin !== origin && (opts.basicAuth || Object.keys(sameOriginHeaders).length)) {
            log(`Warning: the target redirected to ${crawlOrigin}. Extra headers and Basic auth are only sent to ${origin}; use the final URL as the target to send them there.`);
          }
          frontier.claim(url, final);
        } else {
          const offSite = !isSameOrigin(final, crawlOrigin);
          const duplicate = !offSite && !frontier.claim(url, final);
          if (listed.has(url)) {
            const moved = new URL(final).pathname !== new URL(url).pathname;
            const why = offSite ? 'it redirected to another site' : duplicate ? 'it redirected to a page already scanned'
              : opts.auth && moved && (await hasVisiblePasswordField(desktop.page)) ? 'it showed a sign-in form'
                : !/html/i.test(desktop.mainHeaders['content-type'] ?? '') && desktop.mainStatus < 400 ? 'it is not a web page' : '';
            if (why) {
              used++;
              notScanned(route, why);
              for (const v of visits) await closeVisit(v);
              continue;
            }
          }
          if (duplicate) used++;
          if (offSite || duplicate || (!listed.has(url) && !/html/i.test(desktop.mainHeaders['content-type'] ?? ''))) {
          log(`Skipping ${route}: redirected off-site, already scanned, or not an HTML page`);
          for (const v of visits) await closeVisit(v);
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
          await prepareVisit(v, frameworks, off, stallMs, log);
          if (!performanceOnly) for (const f of await unnamedFrameworks(v, frameworks)) unnamed.add(f);
        }
      } catch (e) {
        const reason = (e as Error).message;
        for (const v of visits) await closeVisit(v);
        if (isEntry) throw new Error(`Could not load ${opts.targetUrl}: ${reason}`);
        if (listed.has(url)) { used++; notScanned(route, redactUrl(reason)); continue; }
        if (/download is starting/i.test(reason)) continue;
        used++;
        pages.push(route);
        found.push({
          id: 'layout/page-unreachable', category: 'layout', severity: 'warning',
          title: 'Linked page could not be loaded', detail: `${route}: ${redactUrl(reason)}`,
          remediation: 'Fix or remove the link, or check that the page finishes loading.', location: route, routes: [route],
        });
        continue;
      }

      // Without the layout check nothing else would say the page itself failed to load.
      if (performanceOnly && isEntry && visits[0].mainStatus >= 400) throw new Error(`Could not load ${redactUrl(opts.targetUrl)}: HTTP ${visits[0].mainStatus}`);

      used++;
      pages.push(route);
      log(`Checking ${route}`);
      // Before the checks, which scroll the page.
      controls.push({ page: route, screens: await Promise.all(visits.map((v) => collectControls(v.page).catch(() => ({ buttons: [], forms: [] })))) });
      const pageFindings = await runChecks(pageChecks, makeContext(crawlOrigin, visits, isEntry ? url : route), failedChecks);
      found.push(...pageFindings.map((f) => ({ ...f, routes: [route] })));
      if (maxPages > 1) {
        for (const v of visits) frontier.add(await extractLinks(v.page).catch(() => []), crawlOrigin);
      }
      for (const v of visits) await closeVisit(v);
      allVisits.push(...visits);
      opts.onPage?.({ done: pages.length, max: maxPages, findings: mergeFindings(applyConfig(found, opts.config).kept.map((f) => scrubFinding(f, secrets)), pages.length) });
    }

    // The second user browses on their own from the start page, so what their own pages show is known to be theirs or shared.
    let accessRan = false;
    if (secondState && !off.has('access') && !performanceOnly) {
      log('Browsing as the second user');
      try {
        found.push(...(await asSecondUser(secondState, crawlOrigin, allVisits)).map((f) => ({ ...f, routes: [pages[0]], location: pages[0] })));
        accessRan = true;
      } catch (e) {
        found.push({ ...accessNotTested(`The second user's pages could not be loaded: ${(e as Error).message}`), routes: [pages[0]], location: pages[0] });
      }
    }

    log('Running origin-wide checks');
    const site = await runChecks(SITE_CHECKS.filter(wanted), makeContext(crawlOrigin, allVisits, opts.targetUrl), failedChecks);
    found.push(...site.map((f) => ({ ...f, routes: f.routes ?? routesFor(f, allVisits, pages[0]) })));

    for (const f of unnamed) {
      found.push({
        id: 'scan/framework-not-named', category: 'layout', severity: 'warning',
        title: `${FRAMEWORK_LABEL[f]} was seen but its checks did not run`,
        detail: `This site shows signs of ${FRAMEWORK_LABEL[f]}, which was not named in the framework setting, so none of the ${FRAMEWORK_LABEL[f]} checks ran.`,
        remediation: `Scan again with ${f} in the framework setting, for example framework: ${[...frameworks.filter((n) => n !== 'web'), f].join(',')}.`,
        location: pages[0], routes: [pages[0]],
      });
    }
    if (off.size) {
      found.push({
        id: 'scan/checks-off', category: 'layout', severity: 'info', title: 'Some checks were switched off',
        detail: `Not run for this scan: ${[...off].join(', ')}. A pass says nothing about what they would have found.`,
        remediation: 'Remove the names from the disable-checks setting to run them again.', location: pages[0], routes: [pages[0]],
      });
    }

    if (performanceOnly) {
      found.push({
        id: 'scan/performance-only', category: 'performance', severity: 'info', title: 'Only performance was checked',
        detail: 'No security, layout or compliance check ran. A pass says nothing about those.',
        remediation: 'Add web (or your platform) to the framework setting to run the other checks too.', location: pages[0], routes: [pages[0]],
      });
    }

    // Sessions can be refreshed during the scan.
    secrets.push(...(await refreshedSessionSecrets(contexts)));

    // Allowlist first, so ignoring one route does not hide the same issue on another.
    const { kept, ignored } = applyConfig(found, opts.config);
    const suppressed = found.filter((f) => !kept.includes(f)).map((f) => scrubFinding(f, secrets));
    const checksRun = [...pageChecks, ...SITE_CHECKS.filter(wanted)].map((c) => c.name).concat(accessRan ? ['access'] : []).filter((n) => !failedChecks.has(n));
    const notClicked = controls.map((c) => ({ page: maskSensitive(scrub(c.page, secrets)), ...pageControls(c.screens, (name) => maskSensitive(scrub(name, secrets))) }))
      .filter((c) => c.buttons.length || c.forms.length);

    return { ...(notClicked.length && !performanceOnly ? { notClicked } : {}), checksRun, ...(suppressed.length ? { suppressed } : {}), ...(opts.auth ? { signedIn: true } : {}), ...(performanceOnly ? { performanceOnly: true } : {}), ...(perf && !off.has('performance') ? { performanceChecked: performanceChecked(frameworks) } : {}), targetUrl: maskSensitive(opts.targetUrl), pages: pages.map((p) => maskSensitive(scrub(p, secrets))), findings: mergeFindings(kept.map((f) => scrubFinding(f, secrets)), pages.length), ignoredCount: ignored, durationMs: Date.now() - started, screens: [...new Set(allVisits.map((v) => v.name))],
      ...(listed.size ? { pageSelection: listedSelection(listed.size, maxPages) } : maxPages > 1 ? { pageSelection: pageSelection(maxPages, frontier.coverage()) } : {}) };
  } finally {
    signal.removeEventListener('abort', stop);
    await withTimeout(browser.close(), 15_000).catch(() => {});
    await guard?.close();
  }
}

async function captureResponse(resp: import('playwright').Response, viewport: string): Promise<CapturedResponse | null> {
  try {
    const req = resp.request();
    const rt = req.resourceType();
    const { map, cookies } = headerMap(await withTimeout(resp.headersArray(), BODY_TIMEOUT_MS));
    const contentType = map['content-type'] ?? '';
    let reqHeaders: Record<string, string> = {};
    try {
      reqHeaders = await withTimeout(req.allHeaders(), BODY_TIMEOUT_MS);
    } catch {
      reqHeaders = req.headers();
    }
    let body: string | undefined;
    let requestBody: string | undefined;
    if ((rt === 'xhr' || rt === 'fetch') && /^(?:POST|PUT|PATCH)$/i.test(req.method())) {
      try { requestBody = req.postData()?.slice(0, 64 * 1024) ?? undefined; } catch { /* binary or unavailable */ }
    }
    const len = Number(map['content-length'] ?? 0);
    const textual = !contentType || TEXTUAL.test(contentType);
    if (BODY_TYPES.has(rt) && textual && !/event-stream/i.test(contentType) && len <= MAX_BODY && resp.status() !== 204) {
      const max = (rt === 'xhr' || rt === 'fetch') && !/json/i.test(contentType) ? MAX_STREAM_BODY : MAX_BODY;
      try {
        // Playwright cannot read part of a body, so a response that never ends is abandoned.
        body = (await withTimeout(resp.text(), BODY_TIMEOUT_MS)).slice(0, max);
      } catch {
        body = undefined; // redirects, aborted or never-ending bodies
      }
    }
    return {
      url: resp.url(), method: req.method(), status: resp.status(), resourceType: rt,
      contentType, headers: map, setCookies: cookies, requestHeaders: reqHeaders, body, requestBody, viewport,
      transferBytes: /event-stream/i.test(contentType) ? undefined : await withTimeout(req.sizes(), 2_000).then((z) => z.responseBodySize, () => undefined),
    };
  } catch {
    return null;
  }
}

export type { Page };
