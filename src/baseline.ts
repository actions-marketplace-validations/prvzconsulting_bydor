/**
 * Fail only on new findings. A baseline is a small file the user saves from a run they choose and commits to their own
 * repository: rule, severity, page path and one hash per place. Bydor writes it only when asked and never changes it.
 */
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { BaselineState, BaselineSummary, Finding, ScanResult, Severity } from './types';
import { stableText } from './utils/listed';
import { redactUrl } from './checks/secrets';
import { maskSensitive } from './utils/phi-mask';

export const DEFAULT_BASELINE = 'bydor-baseline.json';
const VERSION = 1;
/** Stands for every page: the problem belongs to the site, so which pages a crawl picked does not matter. */
const SITE = '*';

export interface BaselineEntry { rule: string; severity: 'critical' | 'warning'; page: string; check?: string; places: string[] }
export interface Baseline {
  version: typeof VERSION;
  bydor: string;
  savedAt: string;
  signedIn?: boolean;
  screens: string[];
  pages: string[];
  known: BaselineEntry[];
}

const bydorVersion = (): string => (JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;

const PAGE_HEADER_RULES = new Set(['headers/exposed-sourcemap', 'headers/private-data-in-page']);
const siteWide = (rule: string) => /^(?:cors|api|access)\//.test(rule) || (rule.startsWith('headers/') && !PAGE_HEADER_RULES.has(rule));
/** Desktop and phone results of one layout problem are one rule. */
const ruleOf = (id: string) => id.replace(/^(layout\/.+)-(?:desktop|mobile)$/, '$1');
/** Site-wide, but only seen if a page that makes the call is loaded. Headers come with every start page. */
const fromPageCalls = (rule: string) => /^(?:cors|api|access)\//.test(rule);
const rank = (s: Severity) => (s === 'critical' ? 2 : s === 'warning' ? 1 : 0);
/** A finding that says Bydor itself fell short is never accepted as known. */
const canBeKnown = (f: Finding) => rank(f.severity) > 0 && f.id !== 'scan/failed' && !f.id.endsWith('/check-error');
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function originsOf(result: ScanResult): string[] {
  const out = new Set<string>();
  for (const url of [result.targetUrl, ...result.pages]) {
    try { out.add(new URL(url).origin); } catch { /* not an address */ }
  }
  return [...out];
}

/** Preview deployments change the host on every pull request, so no address in a baseline keeps it. */
function withoutOrigins(text: string, origins: string[]): string {
  for (const origin of origins) {
    text = text.replaceAll(origin, '').replaceAll(origin.replace(/^https?:\/\//, ''), '');
  }
  return text;
}

function pagePath(url: string, origins: string[]): string {
  return withoutOrigins(stableText(url), origins) || '/';
}

/** What changes from one build or visit to the next, taken out before a place is hashed. */
export function cleanPlace(what: string, own: string[], origins: string[]): string {
  let text = what;
  // A finding seen on several pages says "this page" where one seen on a single page quotes the address.
  for (const url of own) text = text.replace(new RegExp(`${escapeRe(url)}(?=['"\\s),;]|\\.(?:\\s|$)|$)`, 'g'), 'this page');
  return withoutOrigins(stableText(text), origins)
    // Build folders and build hashes in file names: app-DiwrgTda.js, main.3f9a2b1c.css.
    .replace(/(\/_next\/static\/)(?!chunks\/|css\/|media\/)[^/\s]+\//g, '$1…/')
    .replace(/([.\-_~])(?=[A-Za-z0-9]*(?:\d|[a-z][A-Z]))[A-Za-z0-9]{8,}(?=\.(?:m?js|css|map|json|png|jpe?g|gif|webp|avif|svg|woff2?)\b)/g, '$1…')
    // Generated class names.
    .replace(/\b(css|sc|jsx|svelte)-[a-z0-9]{5,}\b/gi, '$1-…')
    .replace(/(__)(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{5,}\b/g, '$1…')
    // Measurements and times.
    .replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z?/g, '…')
    .replace(/\d+(?:\.\d+)?\s?(?:KB|MB|GB|ms|px)\b|\b\d+x\d+\b/g, '…')
    .replace(/\s+/g, ' ').trim();
}

const hashOf = (text: string) => createHash('sha256').update(text).digest('hex').slice(0, 16);

interface Unit { page: string; hash: string; what: string }

function unitsOf(f: Finding, result: ScanResult, origins: string[]): Unit[] {
  const rule = ruleOf(f.id);
  const places = f.items?.length ? f.items : [{ what: f.detail, pages: f.routes }];
  return places.flatMap((place) => {
    const urls = place.pages?.length ? place.pages : f.routes?.length ? f.routes : [result.targetUrl];
    return urls.map((url) => {
      // A site-wide problem quotes the addresses it was seen at, such as an API's, so all of them are its own.
      const site = siteWide(rule);
      return { page: site ? SITE : pagePath(url, origins), hash: hashOf(cleanPlace(place.what, site ? urls : [url], origins)), what: place.what };
    });
  });
}

const pagesOf = (result: ScanResult, origins: string[]) => [...new Set(result.pages.map((p) => pagePath(p, origins)))];

export function toBaseline(result: ScanResult, now = new Date()): Baseline {
  const origins = originsOf(result);
  const entries = new Map<string, BaselineEntry>();
  for (const f of result.findings.filter(canBeKnown)) {
    const rule = ruleOf(f.id);
    for (const unit of unitsOf(f, result, origins)) {
      const key = JSON.stringify([rule, f.severity, unit.page]);
      const entry = entries.get(key) ?? { rule, severity: f.severity as BaselineEntry['severity'], page: unit.page, ...(f.check ? { check: f.check } : {}), places: [] };
      if (!entry.places.includes(unit.hash)) entry.places.push(unit.hash);
      entries.set(key, entry);
    }
  }
  // Sorted, so saving again shows only real changes in a diff.
  const known = [...entries.values()].map((e) => ({ ...e, places: e.places.sort() }))
    .sort((a, b) => a.rule.localeCompare(b.rule) || a.page.localeCompare(b.page) || a.severity.localeCompare(b.severity));
  return {
    version: VERSION, bydor: bydorVersion(), savedAt: now.toISOString().slice(0, 10),
    ...(result.signedIn ? { signedIn: true } : {}), screens: result.screens ?? ['desktop', 'mobile'], pages: pagesOf(result, origins).sort(), known,
  };
}

export const writeBaseline = (file: string, result: ScanResult): string => {
  const target = path.resolve(file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, `${JSON.stringify(toBaseline(result), null, 2)}\n`);
  return target;
};

const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

/** Throws on anything unexpected: a damaged file must never make findings count as known. Its text reaches reports. */
export function parseBaseline(text: string): Baseline {
  let raw: Record<string, unknown>;
  try { raw = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { throw new Error('it is not valid JSON'); }
  const bad = () => new Error('it is not a Bydor baseline');
  if (!raw || raw.version !== VERSION || !/^\d{4}-\d{2}-\d{2}$/.test(String(raw.savedAt)) || !/^[\w.+-]{1,30}$/.test(String(raw.bydor))) throw bad();
  if (!strings(raw.pages) || !strings(raw.screens) || !Array.isArray(raw.known)) throw bad();
  for (const e of raw.known as BaselineEntry[]) {
    if (!e || !/^[a-z0-9]+\/[a-z0-9-]+$/i.test(e.rule) || (e.severity !== 'critical' && e.severity !== 'warning') || typeof e.page !== 'string' || e.page.length > 2000) throw bad();
    if (!strings(e.places) || !e.places.every((p) => /^[0-9a-f]{16}$/.test(p)) || (e.check !== undefined && !/^[a-z0-9-]{1,40}$/.test(e.check))) throw bad();
  }
  return raw as unknown as Baseline;
}

export function loadBaseline(file: string): { baseline?: Baseline; warning?: string } {
  const gateNormally = 'Every finding counts.';
  try {
    return { baseline: parseBaseline(fs.readFileSync(path.resolve(file), 'utf8')) };
  } catch (e) {
    const reason = (e as NodeJS.ErrnoException).code === 'ENOENT' ? 'the file was not found' : (e as Error).message;
    return { warning: `The baseline ${file} was not used: ${reason}. ${gateNormally}` };
  }
}

/** Marks each critical and warning finding new or known, and says what became of everything in the baseline. */
export function compareWithBaseline(result: ScanResult, baseline: Baseline, confirmedBy?: string, now = new Date()): ScanResult {
  const origins = originsOf(result);
  const exact = new Map<string, number>();
  const anywhere = new Map<string, number>();
  const keep = (map: Map<string, number>, key: string, value: number) => map.set(key, Math.max(value, map.get(key) ?? 0));
  for (const e of baseline.known) {
    for (const hash of e.places) {
      keep(exact, JSON.stringify([e.rule, e.page, hash]), rank(e.severity));
      keep(anywhere, JSON.stringify([e.rule, hash]), rank(e.severity));
    }
  }
  const scannedBefore = new Set(baseline.pages);
  const findings = result.findings.map((f): Finding => {
    if (rank(f.severity) === 0) return f;
    if (!canBeKnown(f)) return { ...f, baseline: 'new' };
    const rule = ruleOf(f.id);
    const fresh = unitsOf(f, result, origins).filter((u) => {
      const seen = exact.get(JSON.stringify([rule, u.page, u.hash]))
        // A page the baseline never looked at, with a problem it knows from elsewhere: a shared template.
        ?? (u.page !== SITE && !scannedBefore.has(u.page) ? anywhere.get(JSON.stringify([rule, u.hash])) : undefined);
      return (seen ?? 0) < rank(f.severity);
    });
    return fresh.length ? { ...f, baseline: 'new', newPlaces: [...new Set(fresh.map((u) => u.what))] } : { ...f, baseline: 'known' };
  });

  // Allowlisted findings are still on the site, so they are never reported as gone.
  const present = new Set<string>();
  for (const f of [...result.findings, ...(result.suppressed ?? [])]) {
    if (rank(f.severity) > 0) for (const u of unitsOf(f, result, origins)) present.add(JSON.stringify([ruleOf(f.id), u.page, u.hash]));
  }
  const scannedNow = new Set(pagesOf(result, origins));
  const unread = new Set(result.findings.filter((f) => /^layout\/(?:main-status|access-refused|page-unreachable)$/.test(f.id))
    .flatMap((f) => f.routes ?? []).map((url) => pagePath(url, origins)));
  const screens = result.screens ?? ['desktop', 'mobile'];
  const read = (page: string) => scannedNow.has(page) && !unread.has(page);
  const missing = baseline.pages.filter((p) => !read(p)).length;
  const added = [...scannedNow].filter((p) => !scannedBefore.has(p)).length;
  const everyPageAgain = !missing;
  const rechecked = (e: BaselineEntry) => (!e.check || !result.checksRun || result.checksRun.includes(e.check))
    // Which page made the call is not kept, so only reading every earlier page again can show it has gone.
    && (e.page === SITE ? !fromPageCalls(e.rule) || everyPageAgain : read(e.page))
    && !(baseline.signedIn && !result.signedIn)
    && !(e.rule.startsWith('layout/') && baseline.screens.some((s) => !screens.includes(s as 'desktop' | 'mobile')));

  const rows = new Map<string, BaselineSummary['entries'][number]>();
  for (const e of baseline.known) {
    for (const hash of e.places) {
      const state: BaselineState = present.has(JSON.stringify([e.rule, e.page, hash])) ? 'still-present' : rechecked(e) ? 'not-found' : 'not-rechecked';
      const key = JSON.stringify([e.rule, e.severity, state]);
      const row = rows.get(key) ?? { rule: e.rule, severity: e.severity, state, places: 0, pages: [] };
      row.places++;
      const page = e.page === SITE ? 'whole site' : e.page;
      if (!row.pages.includes(page)) row.pages.push(page);
      rows.set(key, row);
    }
  }
  const current = bydorVersion();
  const by = maskSensitive(redactUrl((confirmedBy ?? '').replace(/\s+/g, ' ').trim())).slice(0, 100);
  return {
    ...result, findings,
    baseline: {
      savedAt: baseline.savedAt, bydor: baseline.bydor, ...(baseline.bydor !== current ? { currentBydor: current } : {}),
      new: findings.filter((f) => f.baseline === 'new').length, known: findings.filter((f) => f.baseline === 'known').length,
      entries: [...rows.values()],
      ...(added || missing ? { pagesDiffer: { added, missing } } : {}),
      ...(by ? { confirmed: { by, date: now.toISOString().slice(0, 10) } } : {}),
    },
  };
}
