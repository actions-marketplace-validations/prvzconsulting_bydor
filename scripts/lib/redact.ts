/**
 * Redaction for the ground-truth capture. Everything the capture writes goes through here, and a final guard
 * (`findLeaks`) refuses to write a file that still contains a session value, token or org ID.
 */

export const R = {
  sid: '[REDACTED-SID]', org: '[REDACTED-ORGID]', id: '[REDACTED-ID]', email: '[REDACTED-EMAIL]', token: '[REDACTED-TOKEN]',
  cookie: '[REDACTED-COOKIE]', value: '[REDACTED-VALUE]', host: '<mydomain>',
} as const;

/** A Salesforce session ID looks like `<15|18-char org id>!<token>`. */
const SESSION_ID = /\b00D[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?![A-Za-z0-9._-]{8,}/g;
const ORG_ID = /\b00D[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?\b/g;
// Other record IDs: a 3-character key prefix (digit-led like 001, 500, 701, or a custom object `a..`), 15 or 18 characters, with a digit and a letter.
const RECORD_ID = /(?<![A-Za-z0-9])(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])(?:\d[A-Za-z0-9]{2}|a[A-Za-z0-9]{2})[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?(?![A-Za-z0-9])/g;
const EMAIL = /[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/gi;
const JWT = /\beyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}\b/g;
const BEARER = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const COOKIE_PAIR = /\b(sid|sid_Client|oid|BrowserId(?:_sec)?|inst|renderCtx|pctrk|CookieConsentPolicy|__Host-[\w.$-]+|__Secure-[\w.$-]+|LSKey-[\w.$-]+|force-stream|force-proxy-stream)=([^;\s"',&]+)/gi;
const TOKEN_FIELD = /(aura\.token|"?token"?|fwuid_token|csrf[\w-]*|x-sfdc-[\w-]*token)(["']?\s*[:=]\s*["']?)(?![<\[])([^&"'\s,}]{6,})/gi;

export interface RedactContext {
  /** Host names of the sites under test, e.g. `acme-dev-ed.develop.my.site.com`. */
  hosts: string[];
}

/** The identifying part of each host: `acme-dev-ed` in `acme-dev-ed.develop.my.site.com`. */
export function mydomainLabels(hosts: string[]): string[] {
  return [...new Set(hosts.map((h) => h.split('.')[0].toLowerCase()).filter((l) => l.length >= 4))];
}
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function redactText(input: string, ctx: RedactContext = { hosts: [] }): string {
  let s = input;
  s = s.replace(SESSION_ID, R.sid);
  s = s.replace(JWT, R.token);
  s = s.replace(BEARER, (_m, scheme: string) => `${scheme} ${R.token}`);
  s = s.replace(COOKIE_PAIR, (_m, name: string) => `${name}=${R.cookie}`);
  s = s.replace(TOKEN_FIELD, (_m, key: string, sep: string) => `${key}${sep}${R.token}`);
  s = s.replace(ORG_ID, R.org);
  s = s.replace(EMAIL, R.email);
  s = s.replace(RECORD_ID, R.id);
  for (const label of mydomainLabels(ctx.hosts)) s = s.replace(new RegExp(escapeRe(label), 'gi'), R.host);
  return s;
}

/** A URL with its origin's identifying label hidden and every query value dropped (keys kept). */
export function redactUrl(url: string, ctx: RedactContext = { hosts: [] }): string {
  let u: URL;
  try { u = new URL(url); } catch { return redactText(url, ctx); }
  const keys = [...new Set([...u.searchParams.keys()])];
  const path = u.pathname.split('/').map((seg) => redactText(safeDecode(seg), ctx)).join('/');
  const query = keys.length ? `?${keys.map((k) => `${redactText(k, ctx)}=~`).join('&')}` : '';
  return redactText(`${u.protocol}//${u.host}`, ctx) + path + query;
}
const safeDecode = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };

/** Keys whose string values are structure, not data. Everything else becomes a typed placeholder. */
const KEEP_VALUE = new Set([
  'state', 'mode', 'isdebugmode', 'apiname', 'type', 'sobjecttype', 'descriptor', 'calleddescriptor', 'callingdescriptor', 'app', 'fwuid',
  'message', 'errortype', 'exceptiontype', 'status', 'statuscode', 'code', 'errorcode', 'event', 'name', 'locale', 'dn',
]);

export interface StructureOptions {
  ctx: RedactContext; keepArrays?: number; maxDepth?: number;
  /** Replaced strings, remembered for the soft residual check. */
  replaced?: Set<string>;
  /** Values under token, session or password-like keys: these must never appear in the output (hard check). */
  secrets?: Set<string>;
}
const SECRET_KEY = /token|password|passwd|secret|sid|session|csrf|cookie|authorization/i;

/**
 * The shape of a JSON value: keys kept, structural strings kept (redacted), every other leaf replaced by a typed
 * placeholder such as `<string:12>`. Replaced strings are remembered in `replaced` so the final guard can check them.
 */
export function typeStructure(value: unknown, opts: StructureOptions, key = '', depth = 0): unknown {
  const keepArrays = opts.keepArrays ?? 2;
  if (value === null) return null;
  if (depth > (opts.maxDepth ?? 9)) return '<deep>';
  if (Array.isArray(value)) {
    const head = value.slice(0, keepArrays).map((v) => typeStructure(v, opts, key, depth + 1));
    return value.length > keepArrays ? [...head, `<${value.length - keepArrays} more>`] : head;
  }
  if (typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [redactText(k, opts.ctx), typeStructure(v, opts, k, depth + 1)]));
  }
  if (typeof value === 'string') {
    if (KEEP_VALUE.has(key.toLowerCase())) return redactText(value, opts.ctx).slice(0, 600);
    if (value.length >= 5) opts.replaced?.add(value);
    if (value.length >= 6 && SECRET_KEY.test(key)) opts.secrets?.add(value);
    return `<string:${value.length}>`;
  }
  if (typeof value === 'boolean') return KEEP_VALUE.has(key.toLowerCase()) ? value : '<boolean>';
  return '<number>';
}

/** Strips Aura's `while(1);` guard and error comment, returning the prefix that was removed. */
export function splitAuraPrefix(body: string): { prefix: string; json: string } {
  const m = /^\s*(?:\/\*ERROR\*\/)?\s*(?:while\s*\(\s*1\s*\)\s*;)?\s*/.exec(body);
  const prefix = m ? m[0] : '';
  return { prefix: prefix.trim(), json: body.slice(prefix.length) };
}

/**
 * Structure of an `application/x-www-form-urlencoded` body: keys kept, values replaced by their length, except
 * `message` and `aura.context`, whose JSON is reduced with `typeStructure` so descriptors stay visible.
 */
export function formStructure(body: string, opts: StructureOptions): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  let params: URLSearchParams;
  try { params = new URLSearchParams(body); } catch { return { raw: `<string:${body.length}>` }; }
  for (const [k, v] of params) {
    if (v.length >= 5) opts.replaced?.add(v);
    if (v.length >= 6 && SECRET_KEY.test(k)) opts.secrets?.add(v);
    if (/^(?:message|aura\.context)$/.test(k)) {
      try { out[k] = typeStructure(JSON.parse(v), opts); continue; } catch { /* fall through */ }
    }
    out[redactText(k, opts.ctx)] = `<string:${v.length}>`;
  }
  return out;
}

export interface CookieFacts {
  name: string; domain?: string; path?: string; httpOnly?: boolean; secure?: boolean; sameSite?: string;
  /** `session`, or the lifetime in days. */
  lifetime?: string; valueLength: number; value: typeof R.cookie;
}

/** A `Set-Cookie` header as facts only. The value never survives. */
export function parseSetCookie(raw: string, ctx: RedactContext): CookieFacts & { secretValue: string } {
  const [pair, ...attrs] = raw.split(';').map((p) => p.trim());
  const eq = pair.indexOf('=');
  const name = eq < 0 ? pair : pair.slice(0, eq);
  const value = eq < 0 ? '' : pair.slice(eq + 1);
  const attr = (n: string) => attrs.find((a) => a.toLowerCase().startsWith(`${n}=`))?.slice(n.length + 1);
  const flag = (n: string) => attrs.some((a) => a.toLowerCase() === n);
  const maxAge = attr('max-age');
  const expires = attr('expires');
  let lifetime = 'session';
  if (maxAge && /^-?\d+$/.test(maxAge)) lifetime = `${Math.round(Number(maxAge) / 86400)}d`;
  else if (expires) { const t = Date.parse(expires); lifetime = Number.isNaN(t) ? 'expires' : `${Math.round((t - Date.now()) / 86400000)}d`; }
  const domain = attr('domain');
  return {
    name: redactText(name, ctx), domain: domain ? redactText(domain, ctx) : undefined, path: attr('path'), httpOnly: flag('httponly'), secure: flag('secure'),
    sameSite: attr('samesite'), lifetime, valueLength: value.length, value: R.cookie, secretValue: value,
  };
}

/**
 * Last line of defence: what must never be in the output. `secrets` are exact values seen on the wire (cookie values,
 * tokens); the patterns catch anything Salesforce-shaped that slipped past. Returns descriptions, never the values.
 */
export function findLeaks(output: string, secrets: Iterable<string>): string[] {
  const leaks: string[] = [];
  let n = 0;
  for (const secret of secrets) {
    if (secret.length >= 6 && output.includes(secret)) leaks.push(`a captured secret value (#${++n}, length ${secret.length})`);
  }
  if (new RegExp(SESSION_ID.source).test(output)) leaks.push('a session ID');
  if (new RegExp(ORG_ID.source).test(output)) leaks.push('an org ID');
  if (new RegExp(EMAIL.source, 'i').test(output)) leaks.push('an email address');
  if (new RegExp(JWT.source).test(output)) leaks.push('a JWT');
  return leaks;
}
