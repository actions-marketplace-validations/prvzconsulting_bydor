import { CHECK_NAMES, COMPLIANCE_MODULES, FRAMEWORKS, type ComplianceModule, type ComplianceSelection, type FailOn, type Framework } from './types';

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

const list = (v: string | undefined) => [...new Set((v ?? '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean))];

/** The compliance modules named by the framework setting. None runs unless named. */
export function complianceFor(frameworks: readonly Framework[]): ComplianceSelection {
  const modules = COMPLIANCE_MODULES.filter((m) => frameworks.includes(m === 'a11y' ? 'wcag' : m));
  return { auto: false, modules };
}

/** Required: one of FRAMEWORKS, or a comma list for a site that is more than one. */
export function parseFramework(v: string | undefined): Framework[] {
  const tokens = list(v);
  const use = `Use ${FRAMEWORKS.map((f) => `'${f}'`).join(', ')}, or a comma-separated list. 'web' runs the basic checks only; every other name adds its own. 'performance' or 'perf-<check>' alone runs only performance.`;
  if (!tokens.length) throw new Error(`framework is required. ${use}`);
  if (!tokens.every((t) => (FRAMEWORKS as readonly string[]).includes(t))) throw new Error(`Invalid framework "${v}". ${use}`);
  return tokens as Framework[];
}

/** Checks to switch off for this scan. A misspelt name is refused, so nothing stays on by accident. */
export function parseDisabledChecks(v: string | undefined): string[] {
  const tokens = list(v);
  const bad = tokens.find((t) => !(CHECK_NAMES as readonly string[]).includes(t));
  if (bad) throw new Error(`Unknown check "${bad}". Checks: ${CHECK_NAMES.join(', ')}.`);
  return tokens;
}
