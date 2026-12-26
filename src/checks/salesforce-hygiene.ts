/**
 * Salesforce Experience Cloud (Aura and Lightning Web Runtime) and Lightning hygiene. Dormant unless the page is
 * Salesforce (or --framework salesforce).
 *
 * Strictly passive: it reads traffic the page already made. The only requests Bydor itself sends are anonymous GETs
 * (at most two, for the self-registration page). It never POSTs to an Aura endpoint, never fetches files or records,
 * and never repeats an ID, email address or field value in a finding: only object types and counts.
 * A technical pre-merge check, not a Salesforce security audit.
 */
import type { CapturedResponse, Check, Finding, Visit } from '../types';
import { withTimeout } from '../utils/async';
import { isFirstParty, onDomain } from '../utils/origin';
import { piiFields, sensitiveFields } from '../utils/sensitive';
import { redactUrl } from './secrets';
import { TRACKERS } from './hipaa-hygiene';
import { AD_TRACKERS } from './privacy-a11y';

export const SF_SETTLE_TIMEOUT_MS = 10_000;
/**
 * Loading indicators seen on real Aura sites (`.slds-spinner`, `.siteforceLoadingBalls`, the `loading` class on the body
 * while the app boots, `.auraLoadingBox`) plus the documented LWC spinner. Lightning Web Runtime showed none.
 */
export const SF_SPINNER_SELECTOR = '.slds-spinner_container, .slds-spinner, .siteforceLoadingBalls, lightning-spinner, .forceLoadingSpinner, .auraLoadingBox, body.loading';
/** Quiet window and polling step for the network/DOM settle. */
const QUIET_MS = 400;
const POLL_MS = 150;
/** Telemetry and logging calls that stay open or repeat forever and say nothing about whether the page has rendered. */
const BEACON = /\/log\/metrics|\/o11y\/|\/_\/commcsp|NetworkTracking\.createLogRecord|InstrumentationBeacon\.sendData|\/beacon\b/i;

/** Resolves true once nothing but beacons is in flight, no request has started and the DOM has stopped growing for QUIET_MS; false if `budgetMs` runs out first. */
export async function waitQuiet(visit: Pick<Visit, 'page' | 'requests'>, budgetMs: number): Promise<boolean> {
  const end = Date.now() + Math.max(0, budgetMs);
  let lastRequests = -1; let lastNodes = -1; let stableFor = 0;
  while (Date.now() < end) {
    const inflight = visit.requests.filter((r) => !r.responded && !r.failure && !BEACON.test(r.url)).length;
    const nodes = await withTimeout(visit.page.evaluate('document.getElementsByTagName("*").length') as Promise<number>, 1_500).catch(() => -1);
    const steady = inflight === 0 && visit.requests.length === lastRequests && nodes === lastNodes;
    stableFor = steady ? stableFor + POLL_MS : 0;
    if (stableFor >= QUIET_MS) return true;
    lastRequests = visit.requests.length; lastNodes = nodes;
    await new Promise<void>((r) => setTimeout(r, POLL_MS));
  }
  return false;
}

const pathOf = (url: string): string => { try { return new URL(url).pathname; } catch { return url; } };
const safeDecode = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };
const decodeTwice = (s: string): string => safeDecode(safeDecode(s));

// ── Detection ────────────────────────────────────────────────────────────────

/** Aura endpoint (`/aura`, `/s/sfsites/aura`), Aura framework and bundle paths. */
export const isAuraPath = (path: string): boolean => /\/aura$/i.test(path) || /\/auraFW\//.test(path) || /\/sfsites\/(?:aura|l)(?:\/|$)/i.test(path);
export const isLwrPath = (path: string): boolean => /\/webruntime(?:\/|$)/i.test(path);
/** Data endpoints whose responses are worth reading: Aura actions, LWR services, UI API. */
export const isSalesforceDataUrl = (url: string): boolean => {
  const p = pathOf(url);
  return /\/(?:sfsites\/)?aura$/i.test(p) || /\/webruntime\/api\//i.test(p) || /\/services\/data\/v\d+/i.test(p) || /\/ui-api\//i.test(p);
};

const DOC_AURA = /siteforce:communityApp|"fwuid"|aura\.context|auraFW\/|\/sfsites\/aura/i;
const DOC_LWR = /\bwindow\.LWR\b|\bLWR\s*\.\s*(?:define|init|bootstrap)|\/webruntime\//i;
const DOC_LIGHTNING = /one:one|\/lightning\/(?:page|r|o|n)\//i;

/** The site path prefix, e.g. `/support` for `/support/s/login`. Empty for a site at the root. */
export function sitePrefix(url: string): string {
  const m = /^((?:\/[^/]+)?)\/s(?:\/|$)/.exec(pathOf(url));
  return m ? m[1] : '';
}

/** Signals found without running any code in the page. Two distinct signals are needed to call a page Salesforce. */
export function trafficSignals(visit: Pick<Visit, 'requests' | 'resources'>): Set<string> {
  const found = new Set<string>();
  for (const r of visit.requests) {
    const p = pathOf(r.url);
    if (isAuraPath(p)) found.add('aura-traffic');
    if (isLwrPath(p)) found.add('lwr-traffic');
  }
  for (const r of visit.resources) {
    if (r.resourceType !== 'document' || !r.body) continue;
    if (DOC_AURA.test(r.body)) found.add('aura-markup');
    if (DOC_LWR.test(r.body)) found.add('lwr-markup');
    if (DOC_LIGHTNING.test(r.body)) found.add('lightning-markup');
  }
  return found;
}

/** Looks inside the page, including open shadow roots. Kept small and side-effect free. */
function readFramework() {
  const w = window as unknown as Record<string, unknown>;
  const deep = (sel: string, root: ParentNode = document, depth = 0): Element[] => {
    const out = Array.from(root.querySelectorAll(sel));
    if (depth > 4) return out;
    for (const el of Array.from(root.querySelectorAll('*'))) if (el.shadowRoot) out.push(...deep(sel, el.shadowRoot, depth + 1));
    return out;
  };
  return {
    aura: !!(w.$A || w.Aura) || !!document.querySelector('[data-aura-rendered-by], [data-aura-class]'),
    lwr: !!w.LWR,
    lwc: deep('*').some((e) => e.localName.startsWith('lightning-') || e.localName.startsWith('c-') || e.localName.startsWith('community_')),
  };
}

/**
 * Detects Salesforce on a loaded page and waits (bounded) for its loading spinners to clear, so later checks,
 * including layout and axe, never judge a half-rendered page. Writes the outcome to `visit.salesforce`.
 * On pages with no Salesforce traffic or markup it costs one small in-page property check.
 */
/** Signs that a page is Salesforce; two are needed. Reads the page at most once; waits for nothing. */
export async function detectSalesforce(visit: Visit, forced = false) {
  const signals = trafficSignals(visit);
  if (!forced && signals.size < 2) {
    const seen = await withTimeout(visit.page.evaluate(readFramework), 3_000).catch(() => undefined);
    if (seen?.aura) signals.add('aura-dom');
    if (seen?.lwr) signals.add('lwr-dom');
    if (seen?.lwc) signals.add('lwc-dom');
  }
  return signals;
}

export async function prepareSalesforce(visit: Visit, forced: boolean, timeoutMs = SF_SETTLE_TIMEOUT_MS): Promise<void> {
  const signals = await detectSalesforce(visit, forced);
  if (!forced && signals.size < 2) { visit.salesforce = { detected: false, prefix: '', settled: true, waitedMs: 0 }; return; }

  const aura = [...signals].some((s) => s.startsWith('aura'));
  const lwr = [...signals].some((s) => s.startsWith('lwr'));
  const lightning = signals.has('lightning-markup') || /\/lightning\//.test(pathOf(visit.url));
  const surface: SurfaceName = lightning && aura && !lwr ? 'lightning' : lwr && !aura ? 'lwr' : 'aura';

  const started = Date.now();
  const deadline = started + timeoutMs;
  const cleared = await withTimeout(visit.page.evaluate(async ({ budget, SPINNERS }) => {
    const t0 = Date.now();
    const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
    const shown = (el: Element) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none';
    const deep = (root: ParentNode, depth = 0): Element[] => {
      const out = Array.from(root.querySelectorAll(SPINNERS));
      if (depth > 4) return out;
      for (const el of Array.from(root.querySelectorAll('*'))) if (el.shadowRoot) out.push(...deep(el.shadowRoot, depth + 1));
      return out;
    };
    let quiet = 0;
    while (Date.now() - t0 < budget) {
      quiet = deep(document).some(shown) ? 0 : quiet + 1;
      if (quiet >= 2) return true;
      await sleep(100);
    }
    return false;
  }, { budget: timeoutMs, SPINNERS: SF_SPINNER_SELECTOR }), timeoutMs + 3_000).catch(() => false);
  // Lightning Web Runtime shows no spinner at all, so also wait (best effort, within the same budget) for the network and
  // the DOM to go quiet. Only the spinner decides `settled`: a page that polls forever must not be reported as unsettled.
  if (cleared) await waitQuiet(visit, deadline - Date.now());
  const settled = cleared;

  visit.salesforce = { detected: true, surface, prefix: sitePrefix(visit.url), settled, waitedMs: Date.now() - started };
}
type SurfaceName = NonNullable<NonNullable<Visit['salesforce']>['surface']>;

// ── Record IDs and emails ────────────────────────────────────────────────────

const CHECKSUM_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345';
/** The 3-character case suffix that turns a 15-character Salesforce ID into the 18-character form. */
export function idChecksum(id15: string): string {
  let out = '';
  for (let chunk = 0; chunk < 3; chunk++) {
    let bits = 0;
    for (let i = 0; i < 5; i++) {
      const c = id15[chunk * 5 + i];
      if (c >= 'A' && c <= 'Z') bits |= 1 << i;
    }
    out += CHECKSUM_ALPHABET[bits];
  }
  return out;
}
export const isValidId18 = (id: string): boolean => /^[A-Za-z0-9]{18}$/.test(id) && idChecksum(id.slice(0, 15)) === id.slice(15);

const KEY_PREFIXES: Record<string, string> = {
  '001': 'Account', '003': 'Contact', '005': 'User', '006': 'Opportunity', '00D': 'Organization', '00G': 'Group', '00O': 'Report',
  '00P': 'Attachment', '00Q': 'Lead', '00T': 'Task', '00U': 'Event', '00e': 'Profile', '01Z': 'Dashboard', '068': 'ContentVersion',
  '069': 'ContentDocument', '500': 'Case', '701': 'Campaign', '800': 'Contract', '801': 'Order',
};
const knownPrefix = (id: string): boolean => id.slice(0, 3) in KEY_PREFIXES || /^a[0-9a-zA-Z]{2}$/.test(id.slice(0, 3));
const labelOf = (id: string): string => KEY_PREFIXES[id.slice(0, 3)] ?? 'custom object';

const ID18 = /(?<![A-Za-z0-9])[A-Za-z0-9]{18}(?![A-Za-z0-9])/g;
const ID15_CONTEXT = /(?:[?&#;](?:id|recordId|retURL|recId|caseId|accountId|contactId|c__recordId|c__id)=|\/(?:detail|case|account|contact|opportunity|lead|r\/[A-Za-z_]+|[a-z]+__c)\/)([A-Za-z0-9]{15})(?![A-Za-z0-9])/gi;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;

/**
 * Object types of the Salesforce record IDs in a URL (one entry per distinct ID, so the count is meaningful).
 * An 18-character ID must pass the case checksum. A 15-character ID must sit in a record-looking URL position and
 * start with a known key prefix, which keeps random tokens from matching. IDs themselves are never returned.
 */
export const recordIdTypes = (text: string): string[] => [...recordIds(text).values()];
/** Distinct IDs (by their 15-character form) mapped to an object type. Internal: never put the keys in a finding. */
export function recordIds(text: string): Map<string, string> {
  const t = decodeTwice(text);
  const seen = new Map<string, string>();
  for (const m of t.matchAll(ID18)) if (isValidId18(m[0])) seen.set(m[0].slice(0, 15), labelOf(m[0]));
  for (const m of t.matchAll(ID15_CONTEXT)) if (knownPrefix(m[1]) && !seen.has(m[1])) seen.set(m[1], labelOf(m[1]));
  return seen;
}
const emailsIn = (text: string): Set<string> => new Set((decodeTwice(text).match(EMAIL) ?? []).map((e) => e.toLowerCase()));
export const emailCount = (text: string): number => emailsIn(text).size;

// ── Aura / UI API payloads ───────────────────────────────────────────────────

/** Parses an Aura or REST response body, tolerating the `while(1);` guard and error-comment prefixes Aura can add. */
export function parseSalesforceBody(body: string): unknown {
  const t = body.replace(/^\s*(?:\/\*ERROR\*\/)?\s*(?:while\s*\(\s*1\s*\)\s*;)?\s*/, '');
  try { return JSON.parse(t); } catch { return undefined; }
}

/** UI API wraps field values as `{ value, displayValue }`; unwrap them so field-name checks see the value. */
export function unwrapUiApi(v: unknown, depth = 0): unknown {
  if (depth > 12 || !v || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => unwrapUiApi(x, depth + 1));
  const o = v as Record<string, unknown>;
  if ('value' in o && 'displayValue' in o && Object.keys(o).length <= 3 && (o.value === null || typeof o.value !== 'object')) return o.value;
  return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, unwrapUiApi(x, depth + 1)]));
}

/**
 * Custom fields carry a `__c` suffix and, in managed packages, a namespace (`ns__Email__c`). Strip both so `Email__c` is
 * recognised as an email field. Apex returns such keys as is, which is how a real Aura or LWR guest response looks.
 */
export function normalizeKeys(v: unknown, depth = 0): unknown {
  if (depth > 12 || !v || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => normalizeKeys(x, depth + 1));
  return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k.replace(/__[a-z]$/i, '').replace(/^[A-Za-z0-9]+__/, '') || k, normalizeKeys(x, depth + 1)]));
}

const EXTRA_PII = /^(?:mobilephone|homephone|otherphone|birthdate|mailingstreet|otherstreet|firstname|lastname)$/;
/** Extra Salesforce contact fields on top of the shared PII list. */
function extraPii(json: unknown): string[] {
  const found = new Set<string>();
  const walk = (v: unknown, depth: number, budget: { n: number }) => {
    if (depth > 12 || budget.n-- <= 0 || !v || typeof v !== 'object') return;
    for (const [k, x] of Object.entries(v)) {
      if (!Array.isArray(v) && EXTRA_PII.test(k.replace(/[_-]/g, '').toLowerCase()) && typeof x === 'string' && x !== '') found.add(k);
      walk(x, depth + 1, budget);
    }
  };
  walk(json, 0, { n: 20_000 });
  return [...found];
}

/** Record objects in a payload: UI API (`apiName` + `fields`), REST (`attributes.type`) and Aura (`sobjectType`). */
export function recordObjects(json: unknown): { count: number; types: string[] } {
  const types = new Set<string>();
  let count = 0;
  const walk = (v: unknown, depth: number, budget: { n: number }) => {
    if (depth > 12 || budget.n-- <= 0 || !v || typeof v !== 'object') return;
    const o = v as Record<string, unknown>;
    if (!Array.isArray(v)) {
      const attrs = o.attributes as Record<string, unknown> | undefined;
      // An Apex method that returns sObjects serialises them as plain objects with an `Id`: no `attributes`, no `apiName`.
      const id = typeof o.Id === 'string' ? o.Id : typeof o.id === 'string' ? o.id : '';
      const type = typeof o.apiName === 'string' && o.fields && typeof o.fields === 'object' ? o.apiName
        : typeof attrs?.type === 'string' ? attrs.type
        : typeof o.sobjectType === 'string' ? o.sobjectType
        : isValidId18(id) && Object.keys(o).length >= 2 ? labelOf(id) : undefined;
      if (type) { count++; types.add(type); }
    }
    for (const x of Object.values(o)) walk(x, depth + 1, budget);
  };
  walk(json, 0, { n: 20_000 });
  return { count, types: [...types].sort() };
}

const AURA_ERROR = /"state"\s*:\s*"ERROR"/;
const VERBOSE: [string, RegExp][] = [
  ['an Apex stack frame', /\b(?:Class|Trigger)\.[\w.]+: line \d+, column \d+/],
  ['an Apex or system exception name', /\b(?:System|Database|Auth|Aura)\.\w*Exception\b|\b(?:DmlException|QueryException|NullPointerException|LimitException|AuraHandledException)\b|Script-thrown exception/],
  ['SOQL query text', /\bSELECT\s+[\w.,\s]+\s+FROM\s+\w+/i],
];
export function verboseErrorKinds(body: string): string[] {
  // Messages sit inside JSON strings, where a line break is the two characters `\n`; it would hide the word boundary.
  const text = body.replace(/\\[nrt]/g, ' ');
  return VERBOSE.filter(([, re]) => re.test(text)).map(([name]) => name);
}

export const hasDebugMode = (body: string): boolean => /"isDebugMode"\s*:\s*true/.test(body)
  || (/"fwuid"|aura\.context|"context"\s*:\s*\{/.test(body) && /"mode"\s*:\s*"(?:DEV|DEBUG|JSTEST|AUTOJSTEST|STATS|PTEST)"/.test(body));

// ── Apex controllers ─────────────────────────────────────────────────────────

const APEX_AURA = /apex:\/\/([A-Za-z_][\w.]*)\/ACTION\$(\w+)/g;
const APEX_LWC = /@salesforce\/apex\/([A-Za-z_][\w.]*)\.(\w+)/g;
const PLATFORM_NS = /^(?:aura|ui|force|forceCommunity|lightning|lightningcommunity|siteforce|flexipage|one|sfdc|communities|salesforce|ConnectApi|Support|runtime_\w+)(?:\.|$)/;

export interface ApexExposure { custom: string[]; packaged: number; platform: number }
/** Apex controller methods named in served JavaScript. Names only, nothing is called. */
export function extractApexControllers(source: string): ApexExposure {
  const custom = new Set<string>(); const packaged = new Set<string>(); const platform = new Set<string>();
  const file = (cls: string, method: string) => {
    const name = `${cls}.${method}`;
    if (PLATFORM_NS.test(cls)) platform.add(name);
    else if (/__/.test(cls) || cls.includes('.')) packaged.add(name);
    else custom.add(name);
  };
  for (const m of source.matchAll(APEX_AURA)) file(m[1], m[2]);
  for (const m of source.matchAll(APEX_LWC)) file(m[1], m[2]);
  return { custom: [...custom].sort(), packaged: packaged.size, platform: platform.size };
}

// ── CSP ──────────────────────────────────────────────────────────────────────

/** Weak script-src sources: `'unsafe-eval'`, and `'unsafe-inline'` when no nonce or hash neutralises it. */
export function weakScriptSources(csp: string): string[] {
  const directives = new Map(csp.split(';').map((d) => d.trim().split(/\s+/)).filter((p) => p[0]).map(([n, ...v]) => [n.toLowerCase(), v] as const));
  const sources = directives.get('script-src') ?? directives.get('default-src');
  if (!sources) return ['no script-src or default-src'];
  const lower = sources.map((s) => s.toLowerCase());
  const out: string[] = [];
  if (lower.includes("'unsafe-eval'")) out.push("'unsafe-eval'");
  const neutralised = lower.some((s) => /^'(?:nonce-|sha(?:256|384|512)-)/.test(s));
  if (lower.includes("'unsafe-inline'") && !neutralised) out.push("'unsafe-inline'");
  return out;
}

// ── Page reading ─────────────────────────────────────────────────────────────

function readSurface() {
  const deep = (sel: string, root: ParentNode = document, depth = 0): Element[] => {
    const out = Array.from(root.querySelectorAll(sel));
    if (depth > 4) return out;
    for (const el of Array.from(root.querySelectorAll('*'))) if (el.shadowRoot) out.push(...deep(sel, el.shadowRoot, depth + 1));
    return out;
  };
  const hrefs = deep('a[href]').map((a) => a.getAttribute('href') ?? '');
  return {
    selfRegister: hrefs.some((h) => /selfregister/i.test(h)),
    datatables: deep('lightning-datatable').length,
    fileLinks: hrefs.filter((h) => /\/sfc\/servlet\.shepherd\//i.test(h)).length,
  };
}

const RECORD_COMPONENT = /forceCommunity:(?:recordList|relatedList|objectHome|listView)\b/g;
const SHEPHERD = /\/sfc\/servlet\.shepherd\//i;

const trackerOf = (url: string): string | undefined =>
  AD_TRACKERS.find((t) => t.match(url))?.name ?? TRACKERS.find((d) => onDomain(url, [d]));

// ── The check ────────────────────────────────────────────────────────────────

export const checkSalesforceHygiene: Check = async (ctx) => {
  const visits = ctx.visits.filter((v) => v.salesforce?.detected);
  if (!visits.length) return []; // dormant: not a Salesforce page
  const desktop = visits.find((v) => v.name === 'desktop') ?? visits[0];
  const sf = desktop.salesforce!;
  const surface: SurfaceName = sf.surface ?? 'aura';
  const route = desktop.url;
  const resources = ctx.resources();
  const sameSite = (r: CapturedResponse) => isFirstParty(r.url, route);
  const out: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], title: string, detail: string, remediation: string) =>
    out.push({ id: `salesforce/${id}`, category: 'salesforce', severity, title, detail, remediation, location: ctx.targetUrl });
  const list = (items: string[]) => items.join('; ');
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;
  // ctx.resources() keeps one response per method+URL, but Aura sends every action to one URL, so read each visit's
  // responses instead and drop only exact duplicates. Record counts below use the largest single response, because the same call
  // seen on desktop and mobile differs in action ids and would otherwise be counted twice.
  const seenBodies = new Set<string>();
  const dataResponses = visits.flatMap((v) => v.resources).filter((r) => {
    if (!sameSite(r) || !isSalesforceDataUrl(r.url) || r.status <= 0) return false;
    const key = `${r.method} ${r.url} ${r.status} ${r.body ?? ''}`;
    if (seenBodies.has(key)) return false;
    seenBodies.add(key);
    return true;
  });

  // 1. Apex controllers named in served JavaScript.
  const apex: ApexExposure = { custom: [], packaged: 0, platform: 0 };
  const custom = new Set<string>();
  for (const r of resources) {
    if (!r.body || !sameSite(r) || !['script', 'document'].includes(r.resourceType)) continue;
    const found = extractApexControllers(r.body);
    found.custom.forEach((c) => custom.add(c));
    apex.packaged += found.packaged; apex.platform += found.platform;
  }
  apex.custom = [...custom].sort();
  if (apex.custom.length) {
    add('apex-controller-exposure', 'info', `${plural(apex.custom.length, 'custom Apex controller method')} named in served JavaScript`,
      `${list(apex.custom)}${apex.packaged ? `; ${plural(apex.packaged, 'managed-package method')} not listed` : ''}. Anyone can read these names. Bydor called none of them.`,
      'Treat every @AuraEnabled method as a public endpoint: enforce object and field security with WITH USER_MODE or WITH SECURITY_ENFORCED, and check the guest profile can reach only what the page needs.');
  }

  // 2. Guest-facing surfaces. Only meaningful when the scan is not signed in.
  if (!ctx.authenticated) {
    const seen = await withTimeout(desktop.page.evaluate(readSurface), 10_000).catch(() => ({ selfRegister: false, datatables: 0, fileLinks: 0 }));
    const markup = resources.filter((r) => r.body && sameSite(r) && ['script', 'document'].includes(r.resourceType));
    const components = new Set<string>();
    for (const r of markup) for (const m of r.body!.matchAll(RECORD_COMPONENT)) components.add(m[0]);
    const fileRequests = new Set(desktop.requests.filter((r) => SHEPHERD.test(pathOf(r.url))).map((r) => pathOf(r.url)));
    const surfaces: string[] = [];
    if (components.size) surfaces.push(`record components (${[...components].sort().join(', ')})`);
    if (seen.datatables) surfaces.push(`${plural(seen.datatables, 'lightning-datatable')}`);
    if (seen.fileLinks + fileRequests.size) surfaces.push(`${plural(seen.fileLinks + fileRequests.size, 'file download link')} under /sfc/servlet.shepherd/`);
    if (surfaces.length) {
      add('public-record-surface', 'info', 'Record lists, tables or file downloads are reachable without signing in',
        `${surfaces.join('; ')}. Bydor did not open, query or download any of them.`,
        'Confirm the guest user profile and sharing rules expose only the records and files this page is meant to show, and that file links are not enumerable.');
    }

    let registration = seen.selfRegister ? 'a link to /SelfRegister is on the page' : '';
    if (!registration && surface === 'aura') {
      const base = `${sf.prefix}/s/login`;
      const control = `${base}/bydor-control-${Math.random().toString(36).slice(2, 10)}`;
      const target = await ctx.probe(`${base}/SelfRegister`, {}, { anonymous: true }).catch(() => null);
      if (target?.status === 200 && /siteforce|fwuid|aura/i.test(target.body)) {
        const other = await ctx.probe(control, {}, { anonymous: true }).catch(() => null);
        // A catch-all shell answers every path alike, which proves nothing about self-registration.
        const alike = other?.status === 200 && Math.abs(other.body.length - target.body.length) <= Math.max(200, target.body.length * 0.1);
        if (!alike) registration = `GET ${base}/SelfRegister answers 200 where an unknown page does not`;
      }
    }
    if (registration) {
      add('self-registration-link', 'info', 'Self-registration is reachable by anyone',
        `${registration}. Anyone can create a community user, so what a new user can see matters.`,
        'If self-registration is not intended, turn it off in Experience Builder > Administration > Login & Registration. If it is, review the default profile and sharing for new users.');
    }
  }

  // 3. Guest-readable record payloads, from responses the page itself fetched.
  const payloads = new Map<string, { types: Set<string>; records: number; pii: Set<string>; secrets: Set<string> }>();
  const errors = new Map<string, Set<string>>();
  for (const r of dataResponses) {
    if (!r.body || !/json|javascript|text/i.test(r.contentType)) continue;
    const label = `${r.method} ${redactUrl(pathOf(r.url))}`;
    const json = parseSalesforceBody(r.body);
    if (json !== undefined) {
      const flat = normalizeKeys(unwrapUiApi(json));
      const objects = recordObjects(flat);
      const secrets = sensitiveFields(flat, { anonymous: !ctx.authenticated, path: pathOf(r.url) });
      const pii = !ctx.authenticated && objects.count ? [...new Set([...piiFields(flat), ...extraPii(flat)])] : [];
      if (secrets.length || pii.length) {
        const cur = payloads.get(label) ?? { types: new Set<string>(), records: 0, pii: new Set<string>(), secrets: new Set<string>() };
        objects.types.forEach((t) => cur.types.add(t));
        cur.records = Math.max(cur.records, objects.count); pii.forEach((p) => cur.pii.add(p)); secrets.forEach((s) => cur.secrets.add(s));
        payloads.set(label, cur);
      }
    }
    if (r.status >= 400 || AURA_ERROR.test(r.body)) {
      const kinds = verboseErrorKinds(r.body);
      if (kinds.length) errors.set(label, new Set(kinds));
    }
  }
  if (payloads.size) {
    const all = [...payloads.entries()];
    const secret = all.filter(([, p]) => p.secrets.size);
    const describe = ([label, p]: [string, (typeof all)[number][1]]) => {
      const fields = [...p.secrets, ...p.pii];
      return `${label} returned ${plural(p.records, 'record')}${p.types.size ? ` (${[...p.types].join(', ')})` : ''} with ${list(fields)} populated`;
    };
    add('guest-record-payload', secret.length ? 'critical' : 'warning',
      secret.length ? 'Secret-like fields are returned by Salesforce endpoints' : 'Personal data is returned to a visitor who is not signed in',
      `${list(all.map(describe))}. Field values are not repeated here.`,
      'Remove the field from the guest profile\'s field-level security, or stop querying it. Check guest sharing rules and make sure Apex runs in user mode so the guest profile limits what is read.');
  }
  if (errors.size) {
    add('verbose-error', 'warning', 'Salesforce error responses reveal Apex or query internals',
      `${list([...errors].map(([label, kinds]) => `${label}: ${[...kinds].join(', ')}`))}. Values are not repeated here.`,
      'Catch exceptions in @AuraEnabled methods and throw AuraHandledException with a generic message; keep detail in debug logs.');
  }

  // 4. Debug mode in the shipped page or an observed request.
  const debugSources = [
    ...resources.filter((r) => r.body && sameSite(r) && ['document', 'script'].includes(r.resourceType) && hasDebugMode(r.body)).map((r) => redactUrl(pathOf(r.url))),
    ...desktop.requests.filter((r) => /[?&]aura\.mode=(?:DEV|DEBUG|JSTEST|AUTOJSTEST|STATS|PTEST)\b/i.test(r.url)).map((r) => `${r.method} ${redactUrl(pathOf(r.url))}`),
  ];
  if (debugSources.length) {
    add('debug-mode', 'warning', 'Salesforce debug mode is on',
      `Found in ${list([...new Set(debugSources)])}. Debug builds serve unminified framework code and verbose errors.`,
      'Turn off Debug Mode for the user or site in Setup > Debug Mode, and remove aura.mode from site URLs.');
  }

  // 5. CSP: only the Salesforce-specific question of what script-src allows. A missing CSP is reported by headers/.
  const csp = desktop.mainHeaders['content-security-policy'];
  if (csp) {
    const weak = weakScriptSources(csp);
    if (weak.length) {
      // Both Aura and LWR sites ship with a CSP that has no script-src at all (verified on real sites), so that alone is the default, not a regression.
      const onlyMissing = weak.length === 1 && weak[0].startsWith('no script-src');
      add('csp-weak', surface === 'lwr' && !onlyMissing ? 'warning' : 'info', 'Content-Security-Policy allows weak script sources',
        onlyMissing
          ? "The CSP has no script-src or default-src, which is the platform default, so the CSP does not restrict where scripts load from. Informational."
          : `script-src: ${weak.join(', ')}${surface === 'lwr' ? '' : '. Aura sites need some of these today, so this is informational'}.`,
        surface === 'lwr' && !onlyMissing
          ? 'Lightning Web Runtime sites can run with a strict CSP: set Content Security Policy to strict in Experience Builder > Security, and drop unsafe-eval and unsafe-inline.'
          : 'Where the platform allows it, move to a stricter CSP in Experience Builder > Security and Lightning Web Security; trim Trusted Sites to the origins the site uses.');
    }
  }

  // 6. Caching of signed-in community pages and data.
  if (ctx.authenticated) {
    const uncached = new Set<string>();
    for (const v of visits.filter((x) => x.name === 'desktop')) {
      if (v.mainStatus === 200 && /html/i.test(v.mainHeaders['content-type'] ?? '') && !/no-store/i.test(v.mainHeaders['cache-control'] ?? '')) uncached.add(`GET ${redactUrl(pathOf(v.url))}`);
    }
    for (const r of dataResponses) {
      if (r.status === 200 && !/no-store/i.test(r.headers['cache-control'] ?? '')) uncached.add(`${r.method} ${redactUrl(pathOf(r.url))}`);
    }
    if (uncached.size) {
      add('session-cache-hygiene', 'warning', 'Signed-in community responses may be cached',
        `No \`Cache-Control: no-store\` on: ${list([...uncached])}.`,
        'Send `Cache-Control: no-store` on signed-in pages and the data they load. In a Salesforce site this is set in Setup > Session Settings (Enable caching and autocomplete on login page is separate) or on the CDN in front of it.');
    }
  }

  // 7. Record IDs and emails sent to ad and analytics hosts, in URLs and in Referer.
  // The values are held only to count distinct ones; they never reach a finding.
  const leaks = new Map<string, { ids: Map<string, string>; emails: Set<string>; via: Set<string> }>();
  const note = (tracker: string, text: string, via: string) => {
    const ids = recordIds(text);
    const emails = emailsIn(text);
    if (!ids.size && !emails.size) return;
    const cur = leaks.get(tracker) ?? { ids: new Map<string, string>(), emails: new Set<string>(), via: new Set<string>() };
    ids.forEach((label, id) => cur.ids.set(id, label)); emails.forEach((e) => cur.emails.add(e)); cur.via.add(via);
    leaks.set(tracker, cur);
  };
  for (const v of visits) {
    for (const r of v.requests) {
      const tracker = r.isTarget ? undefined : trackerOf(r.url);
      if (tracker) note(tracker, r.url, 'the request URL');
    }
    for (const r of v.resources) {
      const tracker = trackerOf(r.url);
      const referer = r.requestHeaders.referer;
      if (tracker && referer) { try { const u = new URL(referer); if (u.pathname !== '/' || u.search) note(tracker, u.pathname + u.search, 'the Referer header'); } catch { /* not a URL */ } }
    }
  }
  if (leaks.size) {
    const described = [...leaks].map(([tracker, l]) => {
      const types = [...new Set(l.ids.values())].sort();
      const parts = [l.ids.size ? `${plural(l.ids.size, 'record ID')} (${types.join(', ')})` : '', l.emails.size ? plural(l.emails.size, 'email address') : ''].filter(Boolean);
      return `${tracker}: ${parts.join(' and ')} via ${[...l.via].join(' and ')}`;
    });
    add('id-leak-to-third-party', 'warning', 'Salesforce record IDs or emails are sent to analytics or ad hosts',
      `${list(described)}. Values are not repeated here.`,
      'Keep record IDs and emails out of page URLs shared with trackers: use opaque tokens, strip parameters before analytics fire, and set `Referrer-Policy: strict-origin-when-cross-origin`.');
  }

  // Settlement is reported so a half-rendered page is never mistaken for a clean one.
  const unsettled = visits.filter((v) => !v.salesforce!.settled);
  if (unsettled.length) {
    add('not-settled', 'info', 'Salesforce spinners were still showing when the scan ran',
      `A loading spinner did not clear within ${SF_SETTLE_TIMEOUT_MS / 1000}s on ${unsettled.map((v) => v.name).join(' and ')}; results may reflect a partly rendered page.`,
      'Check that the page finishes loading for an anonymous visitor, or scan a signed-in session with --auth-state.');
  }
  if (!out.length) {
    add('ok', 'pass', 'Salesforce Experience Cloud hygiene checks passed',
      `${surface === 'lwr' ? 'Lightning Web Runtime' : surface === 'lightning' ? 'Lightning' : 'Aura'} site detected: no exposed Apex controllers, guest record payloads, verbose errors, debug mode, weak CSP or ID leaks seen.`, '—');
  }
  return out;
};
