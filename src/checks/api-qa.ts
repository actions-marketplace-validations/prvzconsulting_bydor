/**
 * API QA checks driven by an OpenAPI 3 / Swagger 2 document and observed /api traffic.
 * Read-only: only GET operations are called; the one POST is a fixed GraphQL introspection query.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isUnsafeUrl } from '../crawler';
import type { Check, Finding, ProbeResult, ScanContext } from '../types';
import { redactUrl } from './secrets';
import { mapPool, PROBE_CONCURRENCY } from '../utils/async';
import { isFirstParty, isSameOrigin } from '../utils/origin';
import type { Probe } from '../utils/probe';
import { piiFields, sensitiveFields } from '../utils/sensitive';

export { sensitiveFields };

export interface Operation {
  /** Path on the target origin including any base path, with parameters filled. */
  path: string;
  /** 'unknown' means the document declares no security anywhere. */
  security: 'required' | 'public' | 'unknown';
  /** True when the operation's security scheme is HTTP Basic. */
  usesBasic: boolean;
}

export interface ApiSpec {
  operations: Operation[];
  /** GET operations left out: no example value for a parameter, or the path looks state-changing. */
  skipped: number;
  graphqlPaths: string[];
}

type Obj = Record<string, any>;

const MAX_OPERATIONS = 50;
const MAX_SPEC_BYTES = 10 * 1024 * 1024;
const PUBLIC_SEGMENT = /^(?:health|healthz|livez|readyz|ping|status|version|public|docs|openapi(?:\.json)?|swagger(?:\.json)?|\.well-known|auth|oauth2?|login|signin|signup|register|csrf)$/i;
const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'x-api-key'];
const INTROSPECTION = '{ __schema { queryType { name } } }';

/** False for {}, [], null and containers holding only those. */
export function hasContent(v: unknown, depth = 0): boolean {
  if (v === null || v === undefined || v === '') return false;
  if (typeof v !== 'object' || depth > 6) return true;
  return Object.values(v as Obj).some((x) => hasContent(x, depth + 1));
}

function deref(doc: Obj, node: any): any {
  for (let i = 0; i < 10 && node && typeof node.$ref === 'string' && node.$ref.startsWith('#/'); i++) {
    node = node.$ref.slice(2).split('/').reduce((o: any, k: string) => o?.[k.replace(/~1/g, '/').replace(/~0/g, '~')], doc);
  }
  return node;
}

function exampleFor(doc: Obj, p: Obj): string | undefined {
  const schema = deref(doc, p.schema) ?? {};
  const first = p.examples && (deref(doc, Object.values(p.examples)[0]) as Obj | undefined)?.value;
  const v = [p.example, first, p['x-example'], schema.example, p.default, schema.default, p.enum?.[0], schema.enum?.[0]].find((x) => x !== undefined);
  if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return undefined;
  const s = String(v);
  return s && !/[/\\?#]|\.\./.test(s) ? s : undefined;
}

/** Only the path of a server URL is used, so a spec naming production never sends traffic there. */
function basePath(doc: Obj): string {
  if (typeof doc.swagger === 'string') return typeof doc.basePath === 'string' ? doc.basePath : '';
  const server = doc.servers?.[0];
  if (typeof server?.url !== 'string') return '';
  const url = server.url.replace(/\{(\w+)\}/g, (_: string, name: string) => String(server.variables?.[name]?.default ?? ''));
  try { return new URL(url, 'http://spec.invalid/').pathname; } catch { return ''; }
}

export function parseSpec(doc: unknown): ApiSpec {
  const d = doc as Obj;
  const version = String(d?.openapi ?? d?.swagger ?? '');
  if (!d || typeof d !== 'object' || !/^[23]\./.test(version) || !d.paths || typeof d.paths !== 'object') {
    throw new Error('Not an OpenAPI 3.x or Swagger 2.0 JSON document.');
  }
  const base = basePath(d).replace(/\/+$/, '');
  const schemes: Obj = d.components?.securitySchemes ?? d.securityDefinitions ?? {};
  const isRequired = (s: unknown) => Array.isArray(s) && s.length > 0 && s.every((r) => r && Object.keys(r).length > 0);
  const methods = Object.values(d.paths as Obj).flatMap((item: any) => Object.values(item ?? {}));
  const declaresSecurity = isRequired(d.security) || methods.some((op: any) => isRequired(op?.security));

  const spec: ApiSpec = { operations: [], skipped: 0, graphqlPaths: [] };
  for (const [template, raw] of Object.entries(d.paths as Obj)) {
    if (!template.startsWith('/')) continue;
    const item = deref(d, raw) ?? {};
    const full = `${base}${template}`;
    if (/graphql/i.test(full) && !full.includes('{')) spec.graphqlPaths.push(full);
    const op = item.get;
    if (!op || /graphql/i.test(full)) continue;

    const params = new Map<string, Obj>();
    for (const p of [...(item.parameters ?? []), ...(op.parameters ?? [])].map((x: any) => deref(d, x))) if (p?.name) params.set(`${p.in}:${p.name}`, p);
    let filled = full;
    const query = new URLSearchParams();
    let usable = true;
    for (const name of full.match(/\{[^}]+\}/g) ?? []) {
      const value = exampleFor(d, params.get(`path:${name.slice(1, -1)}`) ?? {});
      if (value === undefined) usable = false;
      else filled = filled.replace(name, encodeURIComponent(value));
    }
    for (const p of params.values()) {
      if (p.in !== 'query' || !p.required) continue;
      const value = exampleFor(d, p);
      if (value === undefined) usable = false;
      else query.set(p.name, value);
    }
    const target = query.size ? `${filled}?${query}` : filled;
    if (!usable || isUnsafeUrl(new URL(target, 'http://spec.invalid'))) { spec.skipped++; continue; }

    const security: any[] | undefined = op.security ?? d.security;
    spec.operations.push({
      path: target.replace(/^\/{2,}/, '/'),
      security: isRequired(security) ? 'required' : security !== undefined || declaresSecurity ? 'public' : 'unknown',
      usesBasic: (security ?? []).some((r) => Object.keys(r ?? {}).some((n) => schemes[n]?.type === 'basic' || String(schemes[n]?.scheme).toLowerCase() === 'basic')),
    });
  }
  return spec;
}

/** Loads --openapi from a file or URL. Failure is fatal: a gate that was asked for must not be skipped. */
export async function loadSpec(source: string, origin: string, sameOriginHeaders: Record<string, string>, probe?: Probe, send: typeof fetch = fetch): Promise<ApiSpec> {
  const shown = redactUrl(source);
  let text: string;
  try {
    if (probe && /^https?:\/\//i.test(source) && isSameOrigin(source, origin)) {
      // Through the probe cache, so the site checks do not request the document again.
      const res = await probe(source);
      if (!res) throw new Error('unreachable');
      if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status}`);
      text = res.body;
    } else if (/^https?:\/\//i.test(source)) {
      // Credentials are only sent when the document is served by the target itself.
      const headers = new URL(source).origin === origin ? sameOriginHeaders : undefined;
      const res = await send(source, { headers, redirect: headers ? 'manual' : 'follow', signal: AbortSignal.timeout(15_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      text = await res.text();
    } else {
      text = fs.readFileSync(path.resolve(source), 'utf8');
    }
  } catch (e) {
    throw new Error(`Could not load the OpenAPI document "${shown}": ${(e as Error).message.startsWith('HTTP') ? (e as Error).message : 'not readable or not reachable'}.`);
  }
  try {
    if (text.length > MAX_SPEC_BYTES) throw new Error();
    return parseSpec(JSON.parse(text.replace(/^﻿/, '')));
  } catch {
    throw new Error(`"${shown}" is not an OpenAPI 3.x / Swagger 2.0 JSON document (YAML is not supported).`);
  }
}

function parseJson(headers: Record<string, string>, body: string | undefined): unknown {
  if (!body || !/json/i.test(headers['content-type'] ?? '')) return undefined;
  try { return JSON.parse(body.replace(/^\)\]\}',?\n/, '')); } catch { return undefined; }
}

const isSpecDocument = (json: unknown) => !!json && typeof json === 'object' && ('openapi' in json || 'swagger' in json);

export const checkApiQa: Check = async (ctx: ScanContext) => {
  const out: Finding[] = [];
  // The provided document wins over one discovered on the site.
  const specs: ApiSpec[] = ctx.openapi ? [ctx.openapi] : [];
  for (const res of await mapPool(['/openapi.json', '/swagger.json'], PROBE_CONCURRENCY, (p) => ctx.probe(p))) {
    if (res?.status !== 200) continue;
    try { specs.push(parseSpec(JSON.parse(res.body))); } catch { /* SPA catch-all or unrelated JSON */ }
  }
  const operations = new Map<string, Operation>();
  for (const s of specs) for (const op of s.operations) if (!operations.has(op.path)) operations.set(op.path, op);

  const hygiene = { nosniff: new Set<string>(), cache: new Set<string>() };
  const leaks = new Map<string, Set<string>>();
  const inspect = (url: string, headers: Record<string, string>, json: unknown, authenticated: boolean) => {
    const endpoint = redactUrl(url.split('?')[0]);
    if (isSpecDocument(json)) return;
    const fields = sensitiveFields(json, { anonymous: !authenticated, path: new URL(url).pathname });
    if (fields.length) leaks.set(endpoint, new Set([...(leaks.get(endpoint) ?? []), ...fields]));
    if ((headers['x-content-type-options'] ?? '').trim().toLowerCase() !== 'nosniff') hygiene.nosniff.add(endpoint);
    if ((authenticated || piiFields(json).length > 0) && !/no-store/i.test(headers['cache-control'] ?? '')) hygiene.cache.add(endpoint);
  };

  // Spec endpoints.
  const list = [...operations.values()].slice(0, MAX_OPERATIONS);
  let answered = 0;
  const ok = (r: ProbeResult | null): r is ProbeResult => !!r && r.status >= 200 && r.status < 300;
  const results = await mapPool(list, PROBE_CONCURRENCY, async (op) => {
    const url = new URL(op.path, ctx.origin);
    if (url.origin !== ctx.origin) return null;
    const anonymous = await ctx.probe(url.toString(), {}, { anonymous: true, dropBasic: op.usesBasic });
    const authed = ctx.hasCredentials ? await ctx.probe(url.toString()) : null;
    return { op, url, anonymous, authed };
  });
  for (const result of results) {
    if (!result) continue;
    const { op, url, anonymous, authed } = result;
    const status = anonymous?.status ?? 0;
    if ((status >= 200 && status < 300) || status === 401 || status === 403) answered++;
    const body = ok(anonymous) ? parseJson(anonymous.headers, anonymous.body) : undefined;
    if (ok(anonymous) && body !== undefined) {
      inspect(anonymous.url, anonymous.headers, body, false);
      const declared = op.security === 'required';
      const exposed = declared || (op.security === 'unknown' && !url.pathname.split('/').some((s) => PUBLIC_SEGMENT.test(s)));
      if (exposed && hasContent(body) && !isSpecDocument(body)) {
        const endpoint = redactUrl(url.toString());
        out.push({
          id: 'api/unauth-endpoint', category: 'api', severity: declared ? 'critical' : 'warning',
          title: 'API endpoint answered without authentication',
          detail: `GET ${endpoint} returned ${anonymous.status} with JSON data and no credentials. ${declared ? 'The API document says this operation requires authentication.' : 'The API document declares no security, so confirm this route is meant to be public.'}`,
          remediation: 'Require authentication and return 401/403. If the route is meant to be public, declare `security: []` on it in the spec.',
          location: endpoint, routes: [endpoint],
        });
      }
    }
    const json = ok(authed) ? parseJson(authed.headers, authed.body) : undefined;
    if (ok(authed) && json !== undefined) inspect(authed.url, authed.headers, json, true);
  }

  // API responses the browser saw.
  const seenApi = ctx.resources().filter((r) => ['xhr', 'fetch'].includes(r.resourceType) && /\/api\/|\/graphql/i.test(new URL(r.url).pathname) && isFirstParty(r.url, ctx.targetUrl));
  let inspected = 0;
  for (const r of seenApi) {
    const json = r.status >= 200 && r.status < 300 ? parseJson(r.headers, r.body) : undefined;
    if (json === undefined) continue;
    inspected++;
    inspect(r.url, r.headers, json, CREDENTIAL_HEADERS.some((h) => !!r.requestHeaders[h]));
  }

  // GraphQL introspection, on the target origin only.
  const graphql = new Set<string>();
  for (const s of specs) for (const p of s.graphqlPaths) graphql.add(new URL(p, ctx.origin).toString());
  for (const v of ctx.visits) for (const r of v.requests) {
    const u = new URL(r.url);
    if (isSameOrigin(r.url, ctx.origin) && /\/graphql\/?$/i.test(u.pathname)) graphql.add(`${u.origin}${u.pathname}`);
  }
  const introspects = (r: ProbeResult | null) => !!(r && r.status === 200 && (parseJson(r.headers, r.body) as Obj | undefined)?.data?.__schema?.queryType);
  const endpoints = [...graphql].filter((g) => isSameOrigin(g, ctx.origin)).slice(0, 5);
  const open = await mapPool(endpoints, PROBE_CONCURRENCY, async (endpoint) => {
    const get = new URL(endpoint);
    get.searchParams.set('query', INTROSPECTION);
    return introspects(await ctx.probe(get.toString(), {}, { anonymous: true })) ||
      introspects(await ctx.probe(endpoint, {}, { anonymous: true, graphqlQuery: INTROSPECTION }));
  });
  for (const endpoint of endpoints.filter((_, i) => open[i])) {
    out.push({
      id: 'api/graphql-introspection', category: 'api', severity: 'warning',
      title: 'GraphQL schema introspection is enabled',
      detail: `${redactUrl(endpoint)} returned its schema to an unauthenticated introspection query.`,
      remediation: 'Disable introspection outside development, or require authentication for it.',
      location: redactUrl(endpoint), routes: [redactUrl(endpoint)],
    });
  }

  for (const [endpoint, fields] of leaks) {
    out.push({
      id: 'api/sensitive-field-leak', category: 'api', severity: 'critical',
      title: 'Sensitive fields serialized in an API response',
      detail: `${endpoint} returned unredacted field(s): ${[...fields].join(', ')}.`,
      remediation: 'Remove these fields from the response serializer (use an explicit allowlist of output fields), and rotate anything already exposed.',
      location: endpoint, routes: [endpoint],
    });
  }
  const group = (set: Set<string>, title: string, problem: string, remediation: string) => {
    if (!set.size) return;
    const all = [...set].sort();
    out.push({
      id: 'api/cache-or-nosniff', category: 'api', severity: 'warning', title,
      detail: `${problem}: ${all.slice(0, 6).join(', ')}${all.length > 6 ? ` (+${all.length - 6} more)` : ''}`,
      remediation, location: all.join(' '), routes: all,
    });
  };
  group(hygiene.nosniff, 'API JSON without X-Content-Type-Options: nosniff', 'Missing on', 'Send `X-Content-Type-Options: nosniff` on every API response.');
  group(hygiene.cache, 'Authenticated or personal API JSON may be cached', 'No `Cache-Control: no-store` on', 'Send `Cache-Control: no-store` on authenticated and personal-data responses.');

  if (list.length && answered === 0) {
    out.push({
      id: 'api/spec-mismatch', category: 'api', severity: 'warning',
      title: 'No endpoint from the API document could be reached',
      detail: `None of ${list.length} GET operation(s) returned 2xx, 401 or 403 on ${ctx.origin}, so authentication was not verified.`,
      remediation: 'Check that the document matches this deployment (servers/basePath) and that the API is on the same origin as the target URL.',
    });
  }
  const skipped = specs.reduce((n, s) => n + s.skipped, 0) + Math.max(0, operations.size - list.length);
  if (skipped) {
    out.push({
      id: 'api/not-tested', category: 'api', severity: 'info',
      title: `${skipped} GET operation(s) were not tested`,
      detail: `Skipped because a required parameter has no example value, the path looks state-changing, or the ${MAX_OPERATIONS}-operation limit was reached.`,
      remediation: 'Add `example` values for path and required query parameters to include them.',
    });
  }
  if ((list.length || inspected || graphql.size) && !out.some((f) => f.severity === 'critical' || f.severity === 'warning')) {
    out.push({
      id: 'api/ok', category: 'api', severity: 'pass', title: 'API QA checks passed',
      detail: `${list.length} spec GET operation(s), ${inspected} observed API response(s), ${graphql.size} GraphQL endpoint(s).`, remediation: '—',
    });
  }
  return out;
};
