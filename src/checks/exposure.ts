/**
 * What the browser was given that it did not need: original source code, libraries with published holes, and other people's
 * details embedded in the page. All passive apart from reading a script's own source map (a same-origin GET).
 * Each finding says what was seen and what Bydor cannot know.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Check, Finding } from '../types';
import { isFirstParty } from '../utils/origin';
import { redactUrl, scanText, VENDOR_SCRIPT } from './secrets';


// ---- Source maps

export const sourceMapReference = (body: string, headers: Record<string, string>): string | undefined =>
  [...body.matchAll(/^[ \t]*(?:\/\/[#@][ \t]*sourceMappingURL=(\S+)|\/\*[#@][ \t]*sourceMappingURL=(\S+?)[ \t]*\*\/)[ \t]*$/gm)]
    .map((m) => m[1] ?? m[2]).pop() ?? headers['sourcemap'] ?? headers['x-sourcemap'];

interface SourceMap { version?: number; sources?: unknown[]; sourcesContent?: unknown[] }

function parseMap(text: string): SourceMap | undefined {
  try {
    const map = JSON.parse(text.replace(/^\)\]\}'?/, '')) as SourceMap;
    return map.version === 3 && Array.isArray(map.sources) && map.sources.length ? map : undefined;
  } catch {
    return undefined;
  }
}

export const checkSourceMaps: Check = async (ctx) => {
  const scripts = ctx.resources().filter((r) => r.resourceType === 'script' && r.body && isFirstParty(r.url, ctx.origin) && !VENDOR_SCRIPT.test(r.url.split('?')[0]));
  const inBundles = new Set(ctx.resources().flatMap((r) => (r.body ? scanText(r.body).map((h) => h.ruleId) : [])));
  const exposed: { url: string; files: number; code: boolean }[] = [];
  const hidden = new Map<string, { title: string; preview: string; where: string }>();
  for (const script of scripts) {
    const ref = sourceMapReference(script.body!, script.headers);
    if (!ref) continue;
    let text: string | undefined;
    let where = redactUrl(script.url);
    if (ref.startsWith('data:')) {
      const comma = ref.indexOf(',');
      text = /;base64$/i.test(ref.slice(0, comma)) ? Buffer.from(ref.slice(comma + 1), 'base64').toString('utf8') : undefined;
    } else {
      let url: URL;
      try { url = new URL(ref, script.url); } catch { continue; }
      if (url.origin !== ctx.origin) continue; // Bydor only requests files from the scanned site
      const res = await ctx.probe(url.toString());
      if (res?.status !== 200) continue;
      text = res.body;
      where = redactUrl(url.toString());
    }
    const map = text ? parseMap(text) : undefined;
    if (!map) continue;
    const sources = (map.sourcesContent ?? []).map((c, i) => ({ name: String(map.sources![i] ?? ''), code: typeof c === 'string' ? c : '' }));
    const own = sources.filter((s) => s.code && !/node_modules/.test(s.name));
    exposed.push({ url: where, files: map.sources!.length, code: own.length > 0 });
    for (const s of own) for (const hit of scanText(s.code)) {
      if (!inBundles.has(hit.ruleId) && !hidden.has(hit.ruleId)) hidden.set(hit.ruleId, { title: hit.title, preview: hit.preview, where });
    }
  }

  const out: Finding[] = [];
  if (exposed.length) {
    const code = exposed.some((e) => e.code);
    const list = exposed.map((e) => `${e.url} (${e.files} source file${e.files === 1 ? '' : 's'}${e.code ? ', with their code' : ', names only'})`);
    out.push({
      id: 'headers/exposed-sourcemap', category: 'headers', severity: code ? 'warning' : 'info',
      title: code ? 'Original source code can be downloaded (source maps)' : 'Source file names can be downloaded (source maps)',
      detail: `${list.join('; ')}. Anyone can read these files. Some sites publish them on purpose; Bydor cannot tell whether that was your intention.`,
      remediation: 'Unless publishing the source is intended, stop deploying .map files (or restrict them to your error-tracking service).',
      location: exposed.map((e) => e.url).join(' '),
    });
  }
  for (const [ruleId, hit] of hidden) {
    out.push({
      id: `secrets/${ruleId}`, category: 'secrets', severity: 'critical', title: hit.title,
      detail: `\`${hit.preview}\` in the original source published by ${hit.where}.`,
      remediation: 'Treat the secret as compromised: rotate it now, remove it from the source, and stop publishing source maps.',
      location: hit.where,
    });
  }
  return out;
};

// ---- Libraries with published vulnerabilities

interface Library {
  filename: string[]; uri: string[]; filecontent: string[];
  vulnerabilities: { atOrAbove?: string; below?: string; severity?: string; id?: string }[];
}
export interface LibraryData { fetched: string; libraries: Record<string, Library> }

let libraryData: LibraryData | undefined;
const loadLibraries = (): LibraryData =>
  (libraryData ??= JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'data', 'vulnerable-libraries.json'), 'utf8')) as LibraryData);

const VERSION = '[0-9][0-9.a-z_\\\\-]+';
let compiled: { name: string; lib: Library; byName: RegExp[]; byUrl: RegExp[]; byContent: RegExp[] }[] | undefined;
function compile() {
  const make = (patterns: string[], wrap: (p: string) => string) => patterns.flatMap((p) => {
    try { return [new RegExp(wrap(p.replace(/§§version§§/g, VERSION)))]; } catch { return []; }
  });
  return (compiled ??= Object.entries(loadLibraries().libraries).map(([name, lib]) => ({
    name, lib,
    byName: make(lib.filename, (p) => `^(?:${p})$`),
    byUrl: make(lib.uri, (p) => p),
    byContent: make(lib.filecontent, (p) => p),
  })));
}

/** -1, 0 or 1. A pre-release such as 3.0.0-beta1 comes before 3.0.0. */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.split(/[.\-_]/);
  const x = parts(a), y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i] ?? '0', q = y[i] ?? '0';
    const n = /^\d+$/.test(p), m = /^\d+$/.test(q);
    if (n && m) { if (+p !== +q) return +p < +q ? -1 : 1; }
    else if (n !== m) return n ? 1 : -1;
    else if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

/** Libraries a script identifies itself as, by file name, path or the version text inside it. */
export function detectLibraries(url: string, body: string): { name: string; version: string }[] {
  let pathname = '';
  try { pathname = new URL(url).pathname; } catch { /* no path to read */ }
  const file = pathname.split('/').pop() ?? '';
  const found = new Map<string, { name: string; version: string }>();
  for (const { name, byName, byUrl, byContent } of compile()) {
    for (const [patterns, text] of [[byName, file], [byUrl, pathname], [byContent, body]] as const) {
      for (const re of patterns) {
        const version = re.exec(text)?.[1]?.replace(/(?:\.min|\.js)+$/, '').replace(/[.\-_]+$/, '');
        if (version) found.set(`${name}@${version}`, { name, version });
      }
    }
  }
  return [...found.values()];
}

export function vulnerabilitiesFor(name: string, version: string): Library['vulnerabilities'] {
  return (loadLibraries().libraries[name]?.vulnerabilities ?? []).filter((v) =>
    (!!v.below || !!v.atOrAbove) && (!v.atOrAbove || compareVersions(version, v.atOrAbove) >= 0) && (!v.below || compareVersions(version, v.below) < 0));
}

/** Files Salesforce or SAP ship with their platform. The site owner cannot upgrade these. Uploaded static resources are not included. */
export const isPlatformScript = (url: string): boolean =>
  /\/(?:auraFW|jslibrary)\/|\/resources\/sap(?:\/|-ui-)|\/sap\/public\/bc\/ui5_ui5\/|^https:\/\/(?:[^/]+\.)?(?:static\.lightning\.force\.com|ui5\.sap\.com|sapui5\.hana\.ondemand\.com|openui5\.hana\.ondemand\.com)\//i.test(url);

/** Salesforce's own module namespaces. `c`, and any namespace not listed, may be the site owner's code. */
const SALESFORCE_MODULES = new Set(['lightning', 'o11y', 'o11y_schema', 'force', 'ui', 'aura', 'siteforce', 'forceCommunity', 'instrumentation']);

/**
 * Salesforce also serves its own libraries inside component bundles, next to the owner's components. A copy is
 * Salesforce's only when every mention of its version sits in one of Salesforce's modules.
 */
export function isPlatformModule(url: string, body: string, version: string): boolean {
  if (!/\/sfsites\/(?:l\/|auraCmpDef)/i.test(url)) return false;
  let found = false;
  for (let i = body.indexOf(version); i >= 0; i = body.indexOf(version, i + 1)) {
    const module = body.lastIndexOf('markup://', i);
    if (module < 0 || !SALESFORCE_MODULES.has(/^markup:\/\/(\w+):/.exec(body.slice(module, module + 80))?.[1] ?? '')) return false;
    found = true;
  }
  return found;
}

/** Lightning Web Runtime: the framework files, and components from Salesforce's own namespaces. */
const LWR_PLATFORM = /\/webruntime\/(?:framework\/|component\/(?:[^?#]*\/)?prod\/[\w-]+\/(?:lightning|o11y|o11y_schema|force|community_\w+|siteforce|instrumentation)\/)/i;

export const checkLibraries: Check = async (ctx) => {
  const hits = new Map<string, { name: string; version: string; urls: Set<string>; platform: boolean }>();
  for (const r of ctx.resources()) {
    if (r.resourceType !== 'script' || !r.body) continue;
    for (const { name, version } of detectLibraries(r.url, r.body)) {
      const key = `${name}@${version}`;
      const hit = hits.get(key) ?? { name, version, urls: new Set<string>(), platform: true };
      hit.urls.add(redactUrl(r.url));
      hit.platform &&= isPlatformScript(r.url) || LWR_PLATFORM.test(r.url) || isPlatformModule(r.url, r.body, version);
      hits.set(key, hit);
    }
  }
  const out: Finding[] = [];
  for (const { name, version, urls, platform } of hits.values()) {
    const vulns = vulnerabilitiesFor(name, version);
    if (!vulns.length) continue;
    const ids = [...new Set(vulns.map((v) => v.id).filter(Boolean))];
    const fixed = vulns.map((v) => v.below).filter((v): v is string => !!v).sort(compareVersions).pop();
    out.push({
      id: 'dom/vulnerable-library', category: 'dom', severity: platform || vulns.every((v) => v.severity === 'low') ? 'info' : 'warning',
      title: platform ? `${name} ${version} (supplied by the platform) has published security holes` : `${name} ${version} has published security holes`,
      detail: `Loaded from ${[...urls].join(', ')}. Listed: ${ids.join(', ')}. Bydor reads the version number only: it does not test the hole, your code may not use the affected part, and some vendors patch without changing the number.${platform ? ' This copy ships with Salesforce or SAP, so only the vendor can update it.' : ''}`,
      remediation: platform ? 'Keep the platform on a current release, and ask the vendor whether the listed issues are patched.' : fixed ? `Upgrade ${name} to ${fixed} or later, or confirm with whoever supplies it that the listed issues are patched.` : `Replace ${name}, or confirm with whoever supplies it that the listed issues are patched.`,
      location: [...urls].join(' '),
    });
  }
  return out;
};

// ---- Personal details embedded in the page

const ROLE_ADDRESS = /^(?:info|support|sales|contact|hello|admin|help|press|privacy|legal|billing|careers|jobs|security|team|office|marketing|no-?reply)@|@(?:example\.(?:com|org|net)|sentry)/i;
const FIELDS: { label: string; key: RegExp; valid: (v: string) => boolean; min: number }[] = [
  // A signed-in visitor's own details, or one company contact, are expected. Two or more different people are worth a look.
  { label: 'email', key: /(?:email|emailaddress)$/, valid: (v) => /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(v) && !ROLE_ADDRESS.test(v), min: 2 },
  { label: 'phone', key: /(?:phone|phonenumber|mobilenumber)$/, valid: (v) => /^\+?[\d\s().-]{7,20}$/.test(v) && v.replace(/\D/g, '').length >= 7, min: 2 },
  { label: 'date of birth', key: /(?:dob|dateofbirth|birthdate)$/, valid: (v) => /\d{4}|\d{1,2}[/.-]\d{1,2}/.test(v), min: 2 },
  // These should not be in a page even once.
  { label: 'password or password hash', key: /(?:passwordhash|hashedpassword|password)$/, valid: (v) => /^\$(?:2[aby]|argon2\w*|1|5|6|scrypt)\$|^(?:pbkdf2|sha\d+)[$:]|^[a-f0-9]{32,128}$/i.test(v), min: 1 },
  { label: 'social security number', key: /ssn$/, valid: (v) => /^\d{3}-?\d{2}-?\d{4}$/.test(v), min: 1 },
];

/** The data a framework embeds in a page: Next.js, Nuxt-style state and plain JSON script tags. Public JSON-LD is left out. */
export function embeddedData(html: string): string {
  const out: string[] = [];
  let flight = '';
  for (const [, attrs, code] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    if (/type\s*=\s*["']application\/json["']/i.test(attrs)) out.push(code);
    else if (/^\s*(?:window\.|self\.)?__[A-Z][A-Z_]*__\s*=/.test(code)) out.push(code);
    else {
      const chunk = /^\s*self\.__next_f\.push\(\[1,("[\s\S]*")\]\)\s*;?\s*$/.exec(code)?.[1];
      if (chunk) try { flight += JSON.parse(chunk) as string; } catch { /* not the shape Next.js writes */ }
    }
  }
  return [...out, flight].join('\n');
}

/** Field kinds and how many different values each holds. Values are never returned. */
export function personalData(text: string): { label: string; count: number }[] {
  const seen = FIELDS.map(() => new Set<string>());
  for (const [, rawKey, value] of text.matchAll(/"([A-Za-z_-]{2,40})"\s*:\s*"((?:[^"\\]|\\.){1,200})"/g)) {
    const key = rawKey.toLowerCase().replace(/[_-]/g, '');
    const i = FIELDS.findIndex((f) => f.key.test(key) && f.valid(value));
    if (i >= 0 && seen[i].size < 1000) seen[i].add(value.toLowerCase());
  }
  return FIELDS.flatMap((f, i) => (seen[i].size >= f.min ? [{ label: f.label, count: seen[i].size }] : []));
}

export const checkPageData: Check = async (ctx) => {
  const pages: { url: string; fields: string }[] = [];
  for (const r of ctx.resources()) {
    if (r.resourceType !== 'document' || !r.body || !isFirstParty(r.url, ctx.origin)) continue;
    const found = personalData(embeddedData(r.body));
    if (found.length) pages.push({ url: redactUrl(r.url), fields: found.map((f) => `${f.label} (${f.count} different)`).join(', ') });
  }
  if (!pages.length) return [];
  return [{
    id: 'headers/private-data-in-page', category: 'headers', severity: 'info',
    title: 'Personal details are embedded in the page code, please check',
    detail: `${pages.map((p) => `${p.fields} in ${p.url}`).join('; ')}. This data reaches the browser even if the page never shows it. Bydor cannot tell what the page is meant to show: a staff directory is expected to hold contacts. Values are not shown.`,
    remediation: 'Send the browser only the fields the page displays (in Next.js, pick fields before returning props).',
    location: pages.map((p) => p.url).join(' '),
  }];
};
