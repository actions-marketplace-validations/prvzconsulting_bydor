/**
 * WCAG 2.0/2.1/2.2 (A and AA) checks, run by axe-core through @axe-core/playwright on the desktop page.
 * Critical and serious violations are findings; moderate and minor ones are only counted.
 * Automated testing covers a subset of WCAG, so a pass is not a conformance claim.
 */
import { AxeBuilder } from '@axe-core/playwright';
import type { Page } from 'playwright';
import type { Check, Finding } from '../types';
import { withTimeout } from '../utils/async';

export const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const AXE_TIMEOUT_MS = 45_000;
const MAX_RULE_FINDINGS = 20;
const MAX_SELECTORS = 3;
const MAX_ELEMENTS = 5;

/** The parts of an axe violation this module reads. */
export interface AxeViolation {
  id: string;
  impact?: string | null;
  help: string;
  tags?: string[];
  helpUrl: string;
  /** `text` describes the element and `fix` says what to change on it, when it could be read from the page. */
  nodes: { target: unknown; text?: string; fix?: string }[];
}

/** "wcag253" is success criterion 2.5.3 of the W3C standard. */
const criterion = (tags: string[] = []) => tags.map((t) => /^wcag(\d)(\d)(\d+)$/.exec(t)).find(Boolean)?.slice(1).join('.');

/** One selector per node. Targets inside iframes or shadow roots are arrays, which axe nests. */
export function selectorOf(target: unknown): string {
  const flat = (t: unknown): string[] => (Array.isArray(t) ? t.flatMap(flat) : [String(t)]);
  const s = flat(target).join(' >> ');
  return s.length > 100 ? `${s.slice(0, 99)}…` : s;
}

const LABEL_RULE = 'label-content-name-mismatch';
const words = (s: string) => ` ${s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()} `;

/** True when the visible words, leaving out symbols such as ▲ or ★, appear together and in order in the accessible name. */
export function labelHasVisibleText(visible: string, label: string): boolean {
  return words(visible).trim() !== '' && words(label).includes(words(visible));
}

/**
 * axe also counts symbols used as icons as visible text, so an upvote button showing "▲ 1" and named "Upvote (1 votes)"
 * fails its rule although WCAG 2.5.3 is met. Those elements are dropped; anything that cannot be read is kept.
 */
async function withoutSymbolMismatches(page: Page, violations: AxeViolation[]): Promise<AxeViolation[]> {
  const out: AxeViolation[] = [];
  for (const v of violations) {
    if (v.id !== LABEL_RULE) { out.push(v); continue; }
    const selectors = v.nodes.map((n) => (Array.isArray(n.target) && n.target.length === 1 && typeof n.target[0] === 'string' ? n.target[0] : null));
    const read = await withTimeout(page.evaluate((list) => list.map((sel) => {
      const el = sel ? document.querySelector<HTMLElement>(sel) : null;
      return { visible: el?.innerText ?? '', label: el?.getAttribute('aria-label') ?? '' };
    }), selectors), 5_000).catch(() => []);
    const nodes = v.nodes.filter((_, i) => !read[i] || !labelHasVisibleText(read[i].visible, read[i].label));
    if (nodes.length) out.push({ ...v, nodes });
  }
  return out;
}

/** What to change, for the rules met most often. Anything else points to the rule's guidance. */
const FIXES: Record<string, string> = {
  [LABEL_RULE]: 'Make the aria-label include the words shown on the element.',
  'color-contrast': 'Make the text darker or its background lighter until the contrast ratio passes.',
  'image-alt': 'Add alt text that says what the picture shows (alt="" if it is only decoration).',
  'link-name': 'Give the link text, or an aria-label saying where it goes.',
  'button-name': 'Give the button text, or an aria-label saying what it does.',
  label: 'Add a visible <label> for the field.',
  'select-name': 'Add a visible <label> for the list.',
  'document-title': 'Add a <title> that names the page.',
  'html-has-lang': 'Add the page language, such as <html lang="en">.',
};
const fixFor = (rule: string) => FIXES[rule] ?? 'Follow the guidance link for this rule.';

/**
 * Says what each element is in words a person can find on the page ("Header link shows …"), not by its styling classes.
 * Text is quoted only from links and buttons, and never on a signed-in or HIPAA scan, where it can name a person.
 */
async function describeElements(page: Page, violations: AxeViolation[], quote: boolean): Promise<AxeViolation[]> {
  const targets = violations.flatMap((v) => v.nodes.map((n) => ({
    selector: Array.isArray(n.target) ? n.target.join(' ') : String(n.target), mismatch: v.id === LABEL_RULE,
  })));
  const said = await withTimeout(page.evaluate(({ targets, quote }) => targets.map(({ selector, mismatch }) => {
    let el: HTMLElement | null = null;
    try { el = document.querySelector<HTMLElement>(selector); } catch { /* a selector into a frame or shadow root */ }
    if (!el) return { text: '', fix: '' };
    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role');
    const kind = tag === 'a' || role === 'link' ? 'link' : tag === 'button' || role === 'button' ? 'button'
      : /^(input|select|textarea)$/.test(tag) ? 'form field' : tag === 'img' ? 'image' : /^h[1-6]$/.test(tag) ? 'heading' : `<${tag}> element`;
    const area = el.closest('header,[role="banner"]') ? 'header ' : el.closest('footer,[role="contentinfo"]') ? 'footer ' : el.closest('nav') ? 'menu ' : '';
    const name = `${area}${kind}`.replace(/^./, (c) => c.toUpperCase());
    const short = (t: string) => { const one = t.replace(/\s+/g, ' ').trim(); return one.length > 70 ? `${one.slice(0, 69)}…` : one; };
    const shows = quote && (kind === 'link' || kind === 'button') ? short(el.innerText) : '';
    const label = quote && (kind === 'link' || kind === 'button') ? short(el.getAttribute('aria-label') ?? '') : '';
    if (mismatch && shows && label) return {
      text: `${name} shows “${shows}” but is named “${label}”`,
      fix: `Remove aria-label="${label}" so the words on screen become the name, or rewrite it to include them.`,
    };
    return { text: shows ? `${name} “${shows}”` : label ? `${name} named “${label}”` : `${name} (\`${selector}\`)`, fix: '' };
  }), { targets, quote }), 5_000).catch(() => [] as { text: string; fix: string }[]);
  let i = 0;
  return violations.map((v) => ({ ...v, nodes: v.nodes.map((n) => { const d = said[i++]; return { ...n, text: d?.text || undefined, fix: d?.fix || undefined }; }) }));
}

/** Turns axe violations into findings. Pure, so it can be tested without a browser. */
export function violationsToFindings(violations: AxeViolation[], location?: string): Finding[] {
  const out: Finding[] = [];
  const counts = { moderate: 0, minor: 0 };
  const rules = { moderate: new Set<string>(), minor: new Set<string>() }; // each rule in plain words
  const blocking = violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
  for (const v of violations) {
    if (v.impact === 'critical' || v.impact === 'serious') continue;
    const k = v.impact === 'moderate' ? 'moderate' : 'minor';
    counts[k] += v.nodes.length;
    rules[k].add(v.help.replace(/^Ensures? /, ''));
  }

  for (const v of blocking.slice(0, MAX_RULE_FINDINGS)) {
    const elements = [...new Set(v.nodes.map((n) => `${n.text ?? `\`${selectorOf(n.target)}\``}. Fix: ${n.fix ?? fixFor(v.id)}`))];
    const limit = v.nodes.some((n) => n.text) ? MAX_ELEMENTS : MAX_SELECTORS;
    const listed = elements.slice(0, limit).map((e) => `• ${e}`);
    if (elements.length > limit) listed.push(`(+${elements.length - limit} more)`);
    const wcag = criterion(v.tags);
    const critical = v.impact === 'critical';
    out.push({
      id: 'a11y/wcag-violation',
      category: 'a11y',
      severity: critical ? 'critical' : 'warning',
      title: `WCAG: ${v.help}`,
      detail: `${wcag ? `WCAG ${wcag}, rule` : 'Rule'} \`${v.id}\` (${v.impact}), ${v.nodes.length} element(s). Guidance: ${v.helpUrl}\n${listed.join('\n')}`,
      remediation: `Fix the listed elements. Guidance and examples: ${v.helpUrl}`,
      location,
    });
  }
  if (blocking.length > MAX_RULE_FINDINGS) {
    out.push({
      id: 'a11y/wcag-violation', category: 'a11y', severity: 'warning',
      title: `WCAG: ${blocking.length - MAX_RULE_FINDINGS} more rule(s) violated`,
      detail: 'Only the first rules are listed individually. Run axe directly for the full list.',
      remediation: 'Fix the listed rules first, then re-run the scan.', location,
    });
  }

  const minor = counts.moderate + counts.minor;
  if (minor) {
    const parts = [
      counts.moderate ? `${counts.moderate} moderate element(s): ${[...rules.moderate].sort().join('; ')}` : '',
      counts.minor ? `${counts.minor} minor element(s): ${[...rules.minor].sort().join('; ')}` : '',
    ].filter(Boolean);
    out.push({
      id: 'a11y/wcag-summary', category: 'a11y', severity: 'info',
      title: 'Lower-impact WCAG issues (not blocking)',
      detail: `${parts.join('. ')}.`,
      remediation: 'Review these when convenient; they do not affect the gate.', location,
    });
  }
  if (!out.length) {
    out.push({
      id: 'a11y/ok', category: 'a11y', severity: 'pass', title: 'No WCAG violations found by axe-core',
      detail: 'axe-core found no WCAG 2.0/2.1/2.2 A or AA violations on this page. Automated tests cover only part of WCAG; manual review is still needed.', remediation: '—', location,
    });
  }
  return out;
}

export const checkWcag: Check = async (ctx) => {
  const visit = ctx.visits.find((v) => v.name === 'desktop') ?? ctx.visits[0];
  try {
    const results = await withTimeout(
      new AxeBuilder({ page: visit.page }).withTags(WCAG_TAGS).options({ resultTypes: ['violations'] }).analyze(),
      AXE_TIMEOUT_MS, 'axe-core did not finish in time',
    );
    const violations = await withoutSymbolMismatches(visit.page, results.violations as unknown as AxeViolation[]);
    // Every module is on by default, so only a HIPAA scan that was asked for counts.
    const quote = !ctx.authenticated && !ctx.hasCredentials && !(ctx.compliance && !ctx.compliance.auto && ctx.compliance.modules.includes('hipaa'));
    return violationsToFindings(await describeElements(visit.page, violations, quote), ctx.targetUrl);
  } catch (e) {
    return [{
      id: 'a11y/not-analyzed', category: 'a11y', severity: 'info', title: 'A page could not be checked for accessibility',
      detail: `axe-core could not run: ${(e as Error).message.split('\n')[0].slice(0, 200)}.`, remediation: 'Check this page manually.', location: ctx.targetUrl,
    }];
  }
};
