import { COMPLIANCE_MODULES, type ComplianceModule, type ComplianceSelection, type FailOn, type Framework } from './types';

export function parseFailOn(v: string | undefined): FailOn {
  const s = (v ?? '').trim().toLowerCase() || 'critical';
  if (s === 'critical' || s === 'warning' || s === 'none') return s;
  throw new Error(`Invalid fail-on "${v}". Use 'critical', 'warning' or 'none'.`);
}

export function parseHeaders(v: string | undefined): Record<string, string> {
  if (!v || !v.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(v);
  } catch {
    throw new Error('extra-headers must be a valid JSON object, e.g. {"x-token":"abc"}.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('extra-headers must be a JSON object of header name -> string value.');
  }
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof val !== 'string' && typeof val !== 'number') {
      throw new Error(`extra-headers: value for "${k}" must be a string.`);
    }
    out[k] = String(val);
  }
  return out;
}

export function parseBasicAuth(v: string | undefined): { username: string; password: string } | undefined {
  if (!v || !v.trim()) return undefined;
  const i = v.indexOf(':');
  if (i < 1) throw new Error('basic-auth must be in "username:password" form.');
  return { username: v.slice(0, i), password: v.slice(i + 1) };
}

export const MAX_PAGES_LIMIT = 200;

export function parseMaxPages(v: string | undefined): number {
  const s = (v ?? '').trim();
  if (!s) return 1;
  const n = Number(s);
  if (!Number.isInteger(n) || n < 1 || n > MAX_PAGES_LIMIT) throw new Error(`Invalid max-pages "${v}". Use a whole number from 1 to ${MAX_PAGES_LIMIT}.`);
  return n;
}

export function parseTargetUrl(v: string | undefined): string {
  if (!v) throw new Error('target-url is required.');
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    throw new Error(`Invalid target URL "${v}".`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('target-url must be http(s).');
  return u.toString();
}

/** `auto` (default), `none`, or a comma-separated list of pci, hipaa, gdpr, a11y. */
export function parseCompliance(v: string | undefined): ComplianceSelection {
  const tokens = (v ?? '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
  const bad = () => new Error(`Invalid compliance "${v}". Use 'auto', 'none', or a comma-separated list of: ${COMPLIANCE_MODULES.join(', ')}.`);
  if (!tokens.length || (tokens.length === 1 && tokens[0] === 'auto')) return { auto: true, modules: COMPLIANCE_MODULES };
  if (tokens.length === 1 && tokens[0] === 'none') return { auto: false, modules: [] };
  const modules = [...new Set(tokens)].map((t) => {
    if (!(COMPLIANCE_MODULES as readonly string[]).includes(t)) throw bad();
    return t as ComplianceModule;
  });
  return { auto: false, modules };
}

export function parseFramework(v: string | undefined): Framework {
  const s = (v ?? '').trim().toLowerCase() || 'auto';
  if (s === 'auto' || s === 'fiori' || s === 'salesforce' || s === 'ai') return s;
  throw new Error(`Invalid framework "${v}". Use 'auto', 'fiori', 'salesforce' or 'ai'.`);
}
