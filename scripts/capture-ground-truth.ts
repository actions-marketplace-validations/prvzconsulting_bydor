/**
 * Captures ground-truth data from YOUR OWN Salesforce Experience Cloud sites (one Aura, one LWR) so Bydor's synthetic
 * fixtures and regexes can be checked against real behaviour. Run it only against sites you own or are authorised to test.
 *
 *   npx tsx scripts/capture-ground-truth.ts --aura https://x.my.site.com/aura/s/ --lwr https://y.my.site.com/lwr/ \
 *       [--storage-state auth.json | --pause] [--out ground-truth.json] [--throttle slow3g|fast3g|off] [--apex-class BydorProbe]
 *
 * Read-only by construction: the script only calls `page.goto` and in-page reads. It never uses an HTTP client of its
 * own, so every request on the wire is either a GET navigation or something the page's own scripts chose to send
 * (including Aura/LWR POSTs). Cookie values, tokens, session IDs, org IDs, emails and record field values are redacted,
 * and the file is not written at all if a captured secret would still appear in it.
 */
import * as fs from 'node:fs';
import * as readline from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { chromium, type BrowserContext, type Page, type Response } from 'playwright';
import {
  extractApexControllers, isAuraPath, isLwrPath, isSalesforceDataUrl, recordObjects, SF_SPINNER_SELECTOR, unwrapUiApi, verboseErrorKinds, weakScriptSources,
} from '../src/checks/salesforce-hygiene';
import {
  findLeaks, formStructure, parseSetCookie, redactText, redactUrl, splitAuraPrefix, typeStructure, type RedactContext, type StructureOptions,
} from './lib/redact';

export interface CaptureSite { label: 'aura' | 'lwr'; url: string }
export interface CaptureOptions {
  sites: CaptureSite[];
  storageState?: string;
  /** Headful: log in by hand, press Enter, and the authenticated pass reuses that browser session. */
  pause?: boolean;
  out: string;
  throttle: 'slow3g' | 'fast3g' | 'off';
  apexClass: string;
  /** Longest wait for spinners to clear after the load event. */
  maxSettleMs?: number;
  loadTimeoutMs?: number;
  /** How long to wait for the `load` event after DOMContentLoaded. A page that never fires it is captured anyway. */
  loadEventWaitMs?: number;
  /** Longest wait for one response body. A long-poll or stream that never ends is flagged, not awaited. */
  bodyTimeoutMs?: number;
  /** Longest wait for outstanding response handlers once the page has settled. */
  pendingWaitMs?: number;
  /** Hard ceiling for one whole load; past it the load is recorded as an error and the run moves on. */
  watchdogMs?: number;
  headless?: boolean;
  log?: (message: string) => void;
}

export class LeakError extends Error {}

const TIMED_OUT = Symbol('timed out');
/** Resolves with the promise's value, or TIMED_OUT. Never rejects and never waits longer than `ms`. */
async function race<T>(p: Promise<T>, ms: number): Promise<T | typeof TIMED_OUT | undefined> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<typeof TIMED_OUT>((resolve) => { timer = setTimeout(() => resolve(TIMED_OUT), ms); });
  try { return await Promise.race([p.catch(() => undefined), timeout]); } finally { clearTimeout(timer); }
}
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

const THROTTLE = {
  slow3g: { latency: 400, down: (500 * 1024) / 8, up: (500 * 1024) / 8, label: 'latency 400 ms, 500 kbit/s down and up' },
  fast3g: { latency: 150, down: (1.6 * 1024 * 1024) / 8, up: (750 * 1024) / 8, label: 'latency 150 ms, 1.6 Mbit/s down, 750 kbit/s up' },
} as const;

// The selector prepareSalesforce uses, so the capture reports whether Bydor would have matched each spinner it saw.
const BYDOR_SPINNERS = SF_SPINNER_SELECTOR;

/** Injected before any page script. Reports every spinner-like element, in light DOM and open shadow roots. */
const SAMPLER = `(() => {
  if (window.__bydorSampler) return; window.__bydorSampler = true;
  const CAND = /spinner|loading|busy|ball|progress|skeleton/i;
  const SEL = ${JSON.stringify(BYDOR_SPINNERS)};
  const state = new Map();
  const shown = (el) => { try { const cs = getComputedStyle(el); return el.getClientRects().length > 0 && cs.visibility !== 'hidden' && cs.display !== 'none'; } catch (e) { return false; } };
  const walk = (root, depth, out, inShadow) => {
    let all; try { all = root.querySelectorAll('*'); } catch (e) { return; }
    for (const el of all) {
      let cls = ''; try { cls = typeof el.className === 'string' ? el.className : (el.getAttribute('class') || ''); } catch (e) {}
      const busy = el.getAttribute && el.getAttribute('aria-busy') === 'true';
      if (CAND.test(el.localName) || CAND.test(cls) || busy) out.push({ el, inShadow, cls, busy });
      if (el.shadowRoot && depth < 5) walk(el.shadowRoot, depth + 1, out, true);
    }
  };
  const tick = () => {
    const found = []; walk(document, 0, found, false);
    const now = new Map();
    for (const f of found) {
      const desc = f.el.localName + (f.cls ? '.' + f.cls.trim().split(/\\s+/).slice(0, 6).join('.') : '') + (f.busy ? '[aria-busy=true]' : '') + (f.inShadow ? ' (shadow)' : '');
      const vis = shown(f.el); const prev = now.get(desc);
      let match = false; try { match = f.el.matches(SEL); } catch (e) {}
      now.set(desc, { vis: (prev && prev.vis) || vis, match });
    }
    for (const [desc, v] of now) {
      const old = state.get(desc);
      if (!old || old.vis !== v.vis) { state.set(desc, v); try { window.__bydorSpin({ t: Date.now(), desc: desc.slice(0, 200), visible: v.vis, matchesBydor: v.match, path: location.pathname }); } catch (e) {} }
    }
    for (const [desc, old] of state) if (!now.has(desc) && old.vis !== null) { state.set(desc, { vis: null }); try { window.__bydorSpin({ t: Date.now(), desc: desc.slice(0, 200), visible: false, gone: true, path: location.pathname }); } catch (e) {} }
  };
  setInterval(tick, 150);
})()`;

const GLOBALS = `(() => {
  const deep = (sel, root = document, d = 0) => {
    const out = Array.from(root.querySelectorAll(sel));
    if (d > 4) return out;
    for (const el of Array.from(root.querySelectorAll('*'))) if (el.shadowRoot) out.push(...deep(sel, el.shadowRoot, d + 1));
    return out;
  };
  const all = deep('*');
  const names = new Set(all.map((e) => e.localName).filter((n) => n.includes('-')));
  const auraAttrs = new Set(all.flatMap((e) => Array.from(e.attributes).map((a) => a.name).filter((n) => n.startsWith('data-aura'))));
  const hrefs = deep('a[href]').map((a) => a.getAttribute('href') || '');
  return {
    globals: { $A: typeof window.$A, Aura: typeof window.Aura, LWR: typeof window.LWR, $Lightning: typeof window.$Lightning, aura: typeof window.aura },
    auraAttributes: { names: Array.from(auraAttrs).slice(0, 20), elementsWithAny: all.filter((e) => Array.from(e.attributes).some((a) => a.name.startsWith('data-aura'))).length },
    customElements: {
      total: names.size,
      lightning: Array.from(names).filter((n) => n.startsWith('lightning-')).slice(0, 40),
      c: Array.from(names).filter((n) => n.startsWith('c-')).slice(0, 40),
      community: Array.from(names).filter((n) => /^(community_|forcecommunity-|comm-)/.test(n)).slice(0, 40),
      other: Array.from(names).filter((n) => !/^(lightning-|c-|community_|forcecommunity-|comm-)/.test(n)).slice(0, 40),
    },
    openShadowHosts: all.filter((e) => e.shadowRoot).length,
    documentCookieNames: document.cookie ? document.cookie.split('; ').map((c) => c.split('=')[0]) : [],
    selfRegisterLink: hrefs.some((h) => /selfregister/i.test(h)),
    metaCsp: Array.from(document.querySelectorAll('meta[http-equiv]')).map((m) => ({ header: m.httpEquiv, content: m.content })),
  };
})()`;

interface Raw {
  method: string; url: string; status: number; rt: string; ct: string; headers: Record<string, string>;
  reqHeaderNames: string[]; post?: string; body?: string; nav: boolean; bodyTimedOut?: boolean;
}
interface SpinEvent { t: number; desc: string; visible: boolean; matchesBydor?: boolean; gone?: boolean; path: string }

const hostOf = (u: string): string => { try { return new URL(u).host; } catch { return ''; } };
const around = (body: string, i: number, before = 80, after = 120) => body.slice(Math.max(0, i - before), i + after).replace(/\s+/g, ' ');

async function loadOnce(
  context: BrowserContext, site: CaptureSite, name: string, throttle: CaptureOptions['throttle'], o: CaptureOptions,
  rctx: RedactContext, secrets: Set<string>, replaced: Set<string>, log: (m: string) => void,
) {
  const page = await context.newPage();
  const raw: Raw[] = [];
  const pending: Promise<void>[] = [];
  const spin: SpinEvent[] = [];
  const live = new Map<string, boolean>();
  await page.exposeFunction('__bydorSpin', (e: SpinEvent) => { spin.push(e); live.set(e.desc, e.visible); });

  if (throttle !== 'off') {
    const cdp = await context.newCDPSession(page);
    const p = THROTTLE[throttle];
    await cdp.send('Network.enable');
    await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
    await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: p.latency, downloadThroughput: p.down, uploadThroughput: p.up });
  }
  page.on('response', (resp: Response) => {
    pending.push((async () => {
      try {
        const req = resp.request();
        const headers = (await race(resp.allHeaders(), 5_000)) as Record<string, string> | typeof TIMED_OUT | undefined;
        const h = headers && headers !== TIMED_OUT ? headers : {};
        const ct = h['content-type'] ?? '';
        const rt = req.resourceType();
        // Recorded before the body is read, so a body that never arrives costs only itself.
        const rec: Raw = { method: req.method(), url: resp.url(), status: resp.status(), rt, ct, headers: h, reqHeaderNames: [], post: req.postData() ?? undefined, nav: req.isNavigationRequest() };
        raw.push(rec);
        const names = await race(req.allHeaders(), 5_000);
        rec.reqHeaderNames = names && names !== TIMED_OUT ? Object.keys(names) : [];
        const wantBody = /javascript|ecmascript|json|html|text\/plain/i.test(ct) && (['script', 'document', 'xhr', 'fetch'].includes(rt) || /javascript/i.test(ct));
        if (wantBody && !(resp.status() >= 300 && resp.status() < 400)) {
          const buf = await race(resp.body(), o.bodyTimeoutMs ?? 8_000);
          if (buf === TIMED_OUT) rec.bodyTimedOut = true;
          else if (buf && buf.length <= 4_000_000) rec.body = buf.toString('utf8');
        }
      } catch { /* a response that vanished mid-capture is not evidence */ }
    })());
  });

  await page.addInitScript(SAMPLER);
  const t0 = Date.now();
  let navError: string | undefined;
  let main: Response | null = null;
  // Wait for the document, then give the load event a bounded chance: a page held open by a stream or a stalled asset still gets captured.
  try { main = await page.goto(site.url, { waitUntil: 'domcontentloaded', timeout: o.loadTimeoutMs ?? 180_000 }); } catch (e) { navError = redactText((e as Error).message.split('\n')[0], rctx); }
  const loadEventFired = (await race(page.waitForLoadState('load', { timeout: o.loadEventWaitMs ?? 45_000 }).then(() => true), (o.loadEventWaitMs ?? 45_000) + 2_000)) === true;
  const loadedAt = Date.now() - t0;

  // Wait for every spinner-like element to be gone for 2 s, or give up.
  const limit = Date.now() + (o.maxSettleMs ?? (throttle === 'off' ? 12_000 : 30_000));
  let quietSince = Date.now();
  while (Date.now() < limit) {
    if ([...live.values()].some(Boolean)) quietSince = Date.now();
    else if (Date.now() - quietSince >= 2_000) break;
    await sleep(250);
  }
  const settled = ![...live.values()].some(Boolean);
  const lastChange = spin.length ? Math.max(...spin.map((e) => e.t)) - t0 : 0;

  const g = await race(page.evaluate(GLOBALS), 10_000);
  const globals = g && g !== TIMED_OUT ? g as Record<string, unknown> : undefined;
  const j = await race(context.cookies(), 10_000);
  const jar = j && j !== TIMED_OUT ? j : [];
  const finished = await race(Promise.allSettled(pending), o.pendingWaitMs ?? 10_000);
  const finalUrl = page.url();
  const mh = main ? await race(main.allHeaders(), 5_000) : undefined;
  const mainHeaders: Record<string, string> = mh && mh !== TIMED_OUT ? mh : {};
  await race(page.close(), 5_000);
  const timedOut = raw.filter((r) => r.bodyTimedOut).length;
  log(`  ${site.label} ${name}: ${raw.length} responses, ${spin.length} spinner events, settled=${settled}${loadEventFired ? '' : ', load event did not fire'}${timedOut ? `, ${timedOut} response(s) never finished` : ''}`);

  // ── Redacted summaries ────────────────────────────────────────────────────
  const sopts: StructureOptions = { ctx: rctx, replaced, secrets };
  for (const c of jar) if (c.value.length >= 6) secrets.add(c.value);

  const setCookieHeaders = raw.flatMap((r) => (r.headers['set-cookie'] ?? '').split('\n').filter(Boolean).map((h) => ({ h, rt: r.rt, url: r.url })));
  const cookiesSeen = new Map<string, Record<string, unknown>>();
  for (const { h, rt, url } of setCookieHeaders) {
    const { secretValue, ...facts } = parseSetCookie(h, rctx);
    if (secretValue.length >= 6) secrets.add(secretValue);
    const key = `${facts.name}|${facts.domain ?? ''}`;
    const prev = cookiesSeen.get(key);
    if (prev) { (prev.seenOn as string[]).includes(rt) || (prev.seenOn as string[]).push(rt); continue; }
    cookiesSeen.set(key, { ...facts, seenOn: [rt], firstSeenAt: redactUrl(url, rctx).split('?')[0] });
  }

  const mainRaw = raw.find((r) => main && r.url === main.url() && r.nav) ?? raw.find((r) => r.nav);
  const headers = Object.fromEntries(Object.entries(mainHeaders)
    .filter(([k]) => k !== 'set-cookie').map(([k, v]) => [k, redactText(String(v), rctx).slice(0, 1_200)]));
  const redirects: string[] = [];
  for (let r = main?.request().redirectedFrom() ?? null; r; r = r.redirectedFrom()) redirects.unshift(redactUrl(r.url(), rctx));
  const csp = mainHeaders['content-security-policy'];

  const bodies = raw.filter((r) => r.body && (/javascript|ecmascript/i.test(r.ct) || r.rt === 'script')).slice(0, 60);
  const classRe = new RegExp(o.apexClass.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g');
  const patterns: [string, RegExp][] = [['apex://…/ACTION$', /apex:\/\/[\w.]+\/ACTION\$\w+/g], ['@salesforce/apex/…', /@salesforce\/apex\/[\w.]+/g], [`class name "${o.apexClass}"`, classRe]];
  const apexHits: Record<string, { files: number; total: number; samples: string[] }> = {};
  for (const [label, re] of patterns) {
    const hit = { files: 0, total: 0, samples: [] as string[] };
    for (const r of [...bodies, ...(mainRaw?.body ? [mainRaw] : [])]) {
      const found = [...(r.body ?? '').matchAll(new RegExp(re.source, 'g'))];
      if (!found.length) continue;
      hit.files++; hit.total += found.length;
      for (const m of found.slice(0, 2)) if (hit.samples.length < 6) hit.samples.push(`${redactUrl(r.url, rctx).split('?')[0]} :: ${redactText(around(r.body!, m.index ?? 0), rctx)}`);
    }
    apexHits[label] = hit;
  }
  const markerSource = [...bodies.map((r) => r.body!), mainRaw?.body ?? ''].join('\n');
  const markers = Object.fromEntries(['isDebugMode', '"mode":"', 'fwuid', 'siteforce:communityApp', 'webruntime', 'LWR', 'aura.context', 'forceCommunity:'].map((m) => [m, markerSource.split(m).length - 1]));

  const dataRaw = raw.filter((r) => isSalesforceDataUrl(r.url));
  const exchanges: unknown[] = [];
  const seenShape = new Set<string>();
  for (const r of dataRaw) {
    const { prefix, json } = splitAuraPrefix(r.body ?? '');
    let parsed: unknown;
    try { parsed = JSON.parse(json); } catch { /* not JSON */ }
    const structure = parsed === undefined ? undefined : typeStructure(parsed, sopts);
    const requestForm = r.post ? formStructure(r.post, sopts) : undefined;
    const sig = JSON.stringify([r.method, r.status, structure, requestForm]);
    if (seenShape.has(sig) || exchanges.length >= 40) continue;
    seenShape.add(sig);
    const messages: string[] = [];
    const walk = (v: unknown, k: string, d: number) => {
      if (d > 10 || !v || typeof v !== 'object') { if (typeof v === 'string' && k === 'message' && messages.length < 5) messages.push(redactText(v, rctx).slice(0, 500)); return; }
      for (const [kk, x] of Object.entries(v)) walk(x, kk, d + 1);
    };
    walk(parsed, '', 0);
    exchanges.push({
      method: r.method, url: redactUrl(r.url, rctx), status: r.status, contentType: r.ct, requestHeaderNames: r.reqHeaderNames.filter((n) => !/^(cookie|authorization)$/i.test(n)),
      cacheControl: r.headers['cache-control'], cors: { allowOrigin: r.headers['access-control-allow-origin'], allowCredentials: r.headers['access-control-allow-credentials'] },
      bodyPrefix: prefix || undefined, bodyBytes: (r.body ?? '').length, requestForm, responseShape: structure, errorMessages: messages,
      bydorView: parsed === undefined ? undefined : { records: recordObjects(unwrapUiApi(parsed)), verboseErrorKinds: verboseErrorKinds(r.body ?? '') },
    });
  }

  const requests = [...new Map(raw.map((r) => [`${r.method} ${r.rt} ${r.status} ${redactUrl(r.url, rctx)}`, {
    method: r.method, type: r.rt, status: r.status, url: redactUrl(r.url, rctx), contentType: r.ct.split(';')[0],
    bodyTimedOut: r.bodyTimedOut || undefined,
    kind: isAuraPath(safePath(r.url)) ? 'aura' : isLwrPath(safePath(r.url)) ? 'lwr' : isSalesforceDataUrl(r.url) ? 'data' : undefined,
  }])).values()].slice(0, 300);

  const shape = new Map<string, { first: number; last: number; everVisible: boolean; matchesBydor: boolean }>();
  for (const e of spin) {
    const cur = shape.get(e.desc) ?? { first: e.t - t0, last: e.t - t0, everVisible: false, matchesBydor: false };
    cur.last = e.t - t0; cur.everVisible ||= e.visible; cur.matchesBydor ||= !!e.matchesBydor;
    shape.set(e.desc, cur);
  }

  return {
    name, throttle: throttle === 'off' ? 'off' : `${throttle} (${THROTTLE[throttle].label})`, navigationError: navError, loadEventFired, loadEventAtMs: loadedAt,
    incomplete: { responseBodiesTimedOut: timedOut, handlersStillRunning: finished === TIMED_OUT, note: 'A response that never finishes (long-poll, stream) is listed without a body; everything else was still captured.' },
    spinners: {
      settled, lastSpinnerChangeAtMs: lastChange, samplerIntervalMs: 150,
      distinct: [...shape].map(([desc, v]) => ({ selector: redactText(desc, rctx), firstSeenMs: v.first, lastChangeMs: v.last, everVisible: v.everVisible, bydorSelectorMatches: v.matchesBydor })),
      timeline: spin.slice(0, 200).map((e) => ({ ms: e.t - t0, selector: redactText(e.desc, rctx), visible: e.visible, gone: e.gone || undefined, path: redactText(e.path, rctx) })),
    },
    mainDocument: {
      status: main?.status(), finalUrl: redactUrl(finalUrl, rctx), redirects, headers, contentSecurityPolicy: csp ? redactText(csp, rctx) : null,
      metaCsp: (globals?.metaCsp as unknown) ?? [], shellHead: (mainRaw?.body ?? '').split('\n').slice(0, 60).map((l) => redactText(l.slice(0, 300), rctx)),
    },
    cookies: { setCookieHeaders: [...cookiesSeen.values()], jar: jar.map((c) => ({
      name: redactText(c.name, rctx), domain: redactText(c.domain, rctx), path: c.path, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite,
      lifetime: c.expires < 0 ? 'session' : `${Math.round((c.expires * 1000 - Date.now()) / 86400000)}d`, valueLength: c.value.length,
    })), scriptReadableNames: ((globals?.documentCookieNames as string[]) ?? []).map((n) => redactText(n, rctx)) },
    domMarkers: { globals: globals?.globals, auraAttributes: globals?.auraAttributes, customElements: globals?.customElements, openShadowHosts: globals?.openShadowHosts, selfRegisterLink: globals?.selfRegisterLink },
    scripts: { count: bodies.length, files: bodies.slice(0, 40).map((r) => ({ url: redactUrl(r.url, rctx).split('?')[0], bytes: r.body!.length })), apexReferences: apexHits, markers },
    dataExchanges: exchanges,
    requests,
    bydorView: {
      cspWeakSources: csp ? weakScriptSources(csp) : null, auraPathRequests: raw.filter((r) => isAuraPath(safePath(r.url))).length, lwrPathRequests: raw.filter((r) => isLwrPath(safePath(r.url))).length,
      apex: extractApexControllers(markerSource),
    },
  };
}
const safePath = (u: string): string => { try { return new URL(u).pathname; } catch { return u; } };

/** Serialises the result and refuses (throws LeakError) if any captured secret or Salesforce-shaped identifier remains. */
export function finalize(result: unknown, rctx: RedactContext, secrets: Set<string>): string {
  const text = redactText(JSON.stringify(result, null, 1), rctx);
  const leaks = findLeaks(text, secrets);
  if (leaks.length) throw new LeakError(`Refusing to write the file: it still contains ${leaks.join(', ')}.`);
  return text;
}

export async function capture(o: CaptureOptions): Promise<{ text: string; summary: string[] }> {
  const log = o.log ?? (() => undefined);
  const rctx: RedactContext = { hosts: o.sites.map((s) => hostOf(s.url)) };
  const secrets = new Set<string>();
  const replaced = new Set<string>();
  const browser = await chromium.launch({ headless: o.headless ?? !o.pause });
  const sites: unknown[] = [];
  try {
    for (const site of o.sites) {
      log(`${site.label}: ${redactUrl(site.url, rctx)}`);
      const passes: unknown[] = [];
      const passList: ('guest' | 'authenticated')[] = ['guest', ...(o.storageState || o.pause ? (['authenticated'] as const) : [])];
      for (const pass of passList) {
        let shared: BrowserContext | undefined;
        if (pass === 'authenticated' && o.pause) {
          shared = await browser.newContext({ viewport: { width: 1280, height: 800 } });
          const login = await shared.newPage();
          await login.goto(site.url).catch(() => undefined);
          const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
          await rl.question(`\nLog in to the ${site.label} site in the browser window, then press Enter here... `);
          rl.close();
          await login.close();
        }
        const loads: unknown[] = [];
        for (const [name, throttle] of (o.throttle === 'off' ? [['normal', 'off']] : [['throttled', o.throttle], ['normal', 'off']]) as ['throttled' | 'normal', CaptureOptions['throttle']][]) {
          const context = shared ?? await browser.newContext({ viewport: { width: 1280, height: 800 }, storageState: pass === 'authenticated' ? o.storageState : undefined });
          log(`  ${site.label} ${name}: loading...`);
          const ceiling = o.watchdogMs ?? (o.loadTimeoutMs ?? 180_000) + (o.loadEventWaitMs ?? 45_000) + (o.maxSettleMs ?? 30_000) + (o.pendingWaitMs ?? 10_000) + 60_000;
          try {
            const done = await race(loadOnce(context, site, name, throttle, o, rctx, secrets, replaced, log).catch((e: Error) => ({ name, error: redactText(e.message.split('\n')[0], rctx) })), ceiling);
            if (done === TIMED_OUT || done === undefined) { log(`  ${site.label} ${name}: gave up after ${Math.round(ceiling / 1000)}s`); loads.push({ name, error: `watchdog: the load did not finish within ${Math.round(ceiling / 1000)}s` }); }
            else loads.push(done);
          } catch (e) { loads.push({ name, error: redactText((e as Error).message.split('\n')[0], rctx) }); }
          finally { if (!shared) await race(context.close(), 10_000); }
        }
        await shared?.close().catch(() => undefined);
        passes.push({ pass, loads });
      }
      sites.push({ label: site.label, host: '<mydomain>.' + hostOf(site.url).split('.').slice(1).join('.'), passes });
    }
  } finally { await race(browser.close(), 15_000); }

  const result = {
    meta: {
      tool: 'bydor capture-ground-truth', capturedAt: new Date().toISOString(), node: process.version, playwright: '1.66.1',
      throttleRequested: o.throttle, apexClass: o.apexClass,
      redaction: 'cookie values, tokens, session and org IDs, record IDs, emails and field values are replaced; query values are dropped; the site label is shown as <mydomain>',
      residualValueCheck: `${[...replaced].filter((v) => v.length >= 8).length} replaced strings; hard secrets checked: ${secrets.size}`,
      notes: ['The spinner sampler polls every 150 ms, so very short spinners can be missed.', 'The script sent no request of its own except page navigations.'],
    },
    sites,
  };
  const text = finalize(result, rctx, secrets);
  const summary = (sites as { label: string; passes: { pass: string; loads: { name: string; spinners?: { settled: boolean; distinct: unknown[] }; cookies?: { setCookieHeaders: unknown[] } }[] }[] }[])
    .flatMap((s) => s.passes.flatMap((p) => p.loads.map((l) => `${s.label}/${p.pass}/${l.name}: ${l.spinners ? `${l.spinners.distinct.length} spinner selector(s), settled=${l.spinners.settled}` : 'failed'}; ${l.cookies?.setCookieHeaders.length ?? 0} Set-Cookie name(s)`)));
  return { text, summary };
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      aura: { type: 'string' }, lwr: { type: 'string' }, 'storage-state': { type: 'string' }, pause: { type: 'boolean' }, out: { type: 'string' },
      throttle: { type: 'string' }, 'apex-class': { type: 'string' }, help: { type: 'boolean' },
    },
  });
  const usage = 'Usage: tsx scripts/capture-ground-truth.ts --aura <url> --lwr <url> [--storage-state <file> | --pause] [--out <file>] [--throttle slow3g|fast3g|off] [--apex-class <Name>]';
  if (values.help || (!values.aura && !values.lwr)) { console.log(usage); process.exit(values.help ? 0 : 2); }
  const sites: CaptureSite[] = [];
  for (const [label, url] of [['aura', values.aura], ['lwr', values.lwr]] as const) {
    if (!url) continue;
    if (!/^https?:\/\//i.test(url)) { console.error(`--${label} must be an http(s) URL`); process.exit(2); }
    sites.push({ label, url });
  }
  const throttle = (values.throttle ?? 'slow3g') as CaptureOptions['throttle'];
  if (!['slow3g', 'fast3g', 'off'].includes(throttle)) { console.error('--throttle must be slow3g, fast3g or off'); process.exit(2); }
  if (values['storage-state'] && !fs.existsSync(values['storage-state'])) { console.error('--storage-state file not found'); process.exit(2); }
  if (values['storage-state'] && values.pause) { console.error('Use either --storage-state or --pause, not both'); process.exit(2); }
  console.log('Capturing from your own sites only. This run is read-only; cookie values, tokens and IDs are redacted before anything is written.');
  try {
    const { text, summary } = await capture({
      sites, storageState: values['storage-state'], pause: values.pause, out: values.out ?? 'ground-truth.json', throttle,
      apexClass: values['apex-class'] ?? 'BydorProbe', log: (m) => console.log(m),
    });
    const out = values.out ?? 'ground-truth.json';
    fs.writeFileSync(out, text);
    console.log(`\n${summary.join('\n')}\n\nWrote ${out} (${Math.round(text.length / 1024)} KB). Review it, then paste it back.`);
  } catch (e) {
    console.error((e as Error).message);
    process.exit(e instanceof LeakError ? 3 : 1);
  }
}

if (require.main === module) void main();
