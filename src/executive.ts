/**
 * The executive view of a scan, for a reader who decides about a release and is not a developer: the decision, then each
 * issue with what it means, the next step, who usually fixes it and where it was seen. Pure data; the page is drawn by
 * executive-reporter.ts, and the same object is the `executive` section of the JSON report.
 */
import { guidanceFor } from './guidance';
import { evaluate } from './reporter';
import { wordingFor, type Area } from './executive-wording';
import type { FailOn, Finding, ScanResult, Severity } from './types';
import { problemTitle } from './utils/titles';

export type Screen = 'desktop' | 'mobile';
/** found: seen there. clear: looked and did not see it. unchecked: this check did not look there. */
export type Cell = 'found' | 'clear' | 'unchecked';

export interface ExecutiveIssue {
  number: string;
  severity: Exclude<Severity, 'pass'>;
  status: 'BLOCKS' | 'TO FIX' | 'TO CHECK' | 'OPTIONAL';
  title: string;
  impact: string;
  nextStep: string;
  owner: string;
  findingIds: string[];
  /** One technical line, for whoever is asked to look into it. */
  evidence: string;
  /** Paths of the scanned pages it was found on. */
  pages: string[];
  /** Addresses it was found on that are not among the scanned pages, such as an API reply. */
  otherAddresses: string[];
  /** Per scanned page, in the order of `ExecutiveSummary.pages`: desktop, then mobile. */
  cells: [Cell, Cell][];
}

export interface ExecutiveSummary {
  target: string;
  scannedAt: string;
  runBy?: string;
  screens: Screen[];
  pages: string[];
  verdict: 'PASSED' | 'BLOCKED';
  blocking: number;
  decision: { headline: string; reason: string };
  sections: { name: Area; issues: ExecutiveIssue[] }[];
}

/** Checks that look only at the first page or the site as a whole, so silence about other pages means nothing. */
const ENTRY_ONLY = /^(headers\/(csp|hsts|xfo|xcto|referrer|cookie|exposed-(env|git|swagger|openapi))|cors\/|api\/(graphql|spec|unauth|sensitive)|layout\/(main-status|broken-link|page-unreachable))/;
/** Checks that apply only to some kinds of page, so other pages are not called clear. */
const SELECTED_PAGES = /^(hipaa|payment|api)\//;
const AREA_ORDER: Area[] = ['Using the site', 'Security', 'Privacy and compliance'];
const RANK: Record<string, number> = { critical: 0, warning: 1, info: 2 };
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export const pathOf = (url: string, target: string): string => {
  try { const u = new URL(url, target); return u.origin === new URL(target).origin ? `${u.pathname}${u.search}` : url; } catch { return url; }
};

/** Which screen sizes a finding was seen on. */
function screensOf(f: Finding): Screen[] {
  if (/-mobile$/.test(f.id)) return ['mobile'];
  if (/-desktop$/.test(f.id)) return / and mobile \d+x\d+/.test(f.title) ? ['desktop', 'mobile'] : ['desktop'];
  // axe runs on the desktop page only; everything else is about the page or the server, whatever the screen.
  return f.category === 'a11y' ? ['desktop'] : ['desktop', 'mobile'];
}

/** Findings that differ only by a count, as separate page scans can leave them, are one issue listing every page. */
function oneEachProblem(findings: Finding[]): Finding[] {
  const by = new Map<string, Finding>();
  for (const f of findings) {
    const key = JSON.stringify([f.id, f.severity, problemTitle(f.title)]);
    const seen = by.get(key);
    if (!seen) by.set(key, f);
    else by.set(key, { ...seen, title: seen.title === f.title ? f.title : problemTitle(f.title), routes: [...new Set([...(seen.routes ?? []), ...(f.routes ?? [])])] });
  }
  return [...by.values()];
}

/** The first element an accessibility finding lists, and what it says to change. */
function firstElement(f: Finding): { element: string; fix: string } | undefined {
  if (f.id !== 'a11y/wcag-violation') return undefined;
  const one = /^• (.+)\. Fix: (.+)$/m.exec(f.detail);
  if (one) return { element: one[1], fix: one[2] };
  // Combined from several pages, the fix is written once above the elements it serves.
  const grouped = /^Fix 1: (.+)\n• (.+)\.$/m.exec(f.detail);
  return grouped ? { element: grouped[2], fix: grouped[1] } : undefined;
}

function evidenceLine(f: Finding): string {
  const line = firstElement(f)?.element ?? f.detail.split('\n').map((l) => l.trim()).find((l) => l && !/^(Found on|Fix \d+:|Guidance:)/.test(l)) ?? f.title;
  const text = line.replace(/^• /, '').replace(/\. Guidance: \S+$/, '');
  return `${f.id}  ${text.length > 130 ? `${text.slice(0, 129)}…` : text}`;
}

/** For an accessibility rule with no wording of its own: the change for the element the evidence line names. */
function elementStep(f: Finding): string | undefined {
  const first = firstElement(f);
  if (!first) return undefined;
  return first.fix.startsWith('Follow the guidance') ? 'Ask a developer to fix the element named above; the technical report links to guidance.' : first.fix;
}

export function buildExecutive(result: ScanResult, options: { failOn?: FailOn; runBy?: string; scannedAt?: Date } = {}): ExecutiveSummary {
  const failOn = options.failOn ?? 'critical';
  const screens: Screen[] = result.screens ?? ['desktop', 'mobile'];
  const pages = result.pages.map((p) => pathOf(p, result.targetUrl));
  const open = oneEachProblem(result.findings.filter((f) => f.severity !== 'pass')).sort((a, b) => RANK[a.severity] - RANK[b.severity]);
  // Like the certificate: nothing with a critical finding is reported as passed, whatever the CI threshold is.
  const blocks = (f: Finding) => f.severity === 'critical' || (failOn === 'warning' && f.severity === 'warning' && evaluate([f], failOn).failed);

  const issues = open.map((f) => {
    const guide = guidanceFor(f);
    const words = wordingFor(f);
    const addresses = [...new Set((f.routes ?? []).map((r) => pathOf(r, result.targetUrl)))];
    const found = new Set(addresses);
    const on = screensOf(f);
    const unsure = /\/(not-|unmeasured)/.test(f.id) || (f.severity === 'info' && /^layout\/broken-images/.test(f.id));
    const cells = pages.map((page, i): [Cell, Cell] => (['desktop', 'mobile'] as const).map((screen): Cell => {
      if (!screens.includes(screen)) return 'unchecked';
      if (found.has(page) && on.includes(screen)) return 'found';
      if (ENTRY_ONLY.test(f.id) && i > 0) return 'unchecked';
      if (SELECTED_PAGES.test(f.id) && !found.has(page)) return 'unchecked';
      return f.category === 'a11y' && screen === 'mobile' ? 'unchecked' : 'clear';
    }) as [Cell, Cell]);
    const issue: ExecutiveIssue = {
      number: '',
      severity: f.severity as ExecutiveIssue['severity'],
      status: blocks(f) ? 'BLOCKS' : unsure ? 'TO CHECK' : f.severity === 'info' ? 'OPTIONAL' : 'TO FIX',
      title: words.title,
      impact: words.impact ?? guide.plainSummary,
      nextStep: words.next ?? elementStep(f) ?? guide.howToFix[0] ?? f.remediation,
      owner: words.owner,
      findingIds: [f.id],
      evidence: evidenceLine(f),
      pages: pages.filter((p) => found.has(p)),
      otherAddresses: addresses.filter((a) => !pages.includes(a)),
      cells,
    };
    return { area: words.area, issue };
  });

  const sections = AREA_ORDER.map((name) => ({ name, issues: issues.filter((i) => i.area === name).map((i) => i.issue) })).filter((s) => s.issues.length);
  sections.forEach((s, i) => s.issues.forEach((issue, j) => { issue.number = `${i + 1}.${j + 1}`; }));

  const all = sections.flatMap((s) => s.issues);
  const blocking = all.filter((i) => i.status === 'BLOCKS').length;
  const toFix = all.filter((i) => i.status === 'TO FIX').length;
  const rest = all.length - blocking - toFix;
  const first = all.find((i) => i.status === 'BLOCKS');
  const decision = blocking
    ? { headline: 'Hold this release', reason: `Fix issue ${first!.number} (${first!.title.toLowerCase()})${blocking > 1 ? ` and ${count(blocking - 1, 'other')} marked BLOCKS` : ''}, then scan again.${toFix ? ` ${count(toFix, 'further issue')} can be scheduled.` : ''}` }
    : toFix
      ? { headline: 'This release can go ahead, with fixes to schedule', reason: `Nothing found is serious enough to stop it. ${count(toFix, 'issue')} should be scheduled${rest ? `; ${count(rest, 'note is', 'notes are')} for information or to check` : ''}.` }
      : { headline: 'This release can go ahead', reason: rest ? `Nothing needs fixing. ${count(rest, 'note is', 'notes are')} for information or to check.` : 'The checks found nothing to fix. Automated checks do not cover everything.' };

  return {
    target: result.targetUrl, scannedAt: (options.scannedAt ?? new Date()).toISOString(), ...(options.runBy ? { runBy: options.runBy } : {}),
    screens, pages, verdict: blocking ? 'BLOCKED' : 'PASSED', blocking, decision, sections,
  };
}
