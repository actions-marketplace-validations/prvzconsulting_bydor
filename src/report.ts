/**
 * The report a person puts together: the issues they ticked, in full or as a summary. HTML, PDF, Markdown and JSON are all
 * written from the same choice. The verdict and counts always come from the whole scan, and the report says what was left out.
 */
import { createHash } from 'node:crypto';
import { redactUrl } from './checks/secrets';
import { baselineLines, STATE_LABEL, statementOf } from './baseline-text';
import { evaluate, INFO_NOTE, routeLabel } from './reporter';
import { NOT_TESTED_NOTE, NOT_TESTED_TITLE, untestedPages, untestedText } from './untested';
import { CATEGORIES, type FailOn, type Finding, type ScanResult, type Severity } from './types';
import { maskResult, maskSensitive } from './utils/phi-mask';
import { problemTitle } from './utils/titles';

export interface ReportChoice {
  /** Keys from `reportIssues`. Left out: every issue. */
  include?: string[];
  /** 'summary' lists the issues only; 'full' (default) adds every page, element and fix. */
  detail?: 'full' | 'summary';
  /** False leaves out how to fix. */
  fixes?: boolean;
}

export type ReportIssue = Finding & { key: string; elements: number };

/** The issues a reader can choose from, in report order. */
export function reportIssues(result: Pick<ScanResult, 'findings'>): ReportIssue[] {
  const rank: Record<Severity, number> = { critical: 0, warning: 1, info: 2, pass: 3 };
  return [...result.findings]
    .sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id))
    .map((f) => ({
      ...f,
      key: createHash('sha1').update(JSON.stringify([f.id, f.severity, problemTitle(f.title), f.remediation])).digest('hex').slice(0, 12),
      elements: f.items?.length ?? 1,
    }));
}

export function chooseIssues(result: Pick<ScanResult, 'findings'>, choice: ReportChoice = {}) {
  const all = reportIssues(result);
  const wanted = choice.include && new Set(choice.include);
  const chosen = wanted ? all.filter((i) => wanted.has(i.key)) : all;
  const problems = (list: ReportIssue[]) => list.filter((i) => i.severity !== 'pass');
  const left = problems(all).filter((i) => !chosen.includes(i));
  const parts = (['critical', 'warning', 'info'] as const).map((s) => [s, left.filter((i) => i.severity === s).length] as const).filter(([, n]) => n);
  const omitted = left.length
    ? `This report includes ${problems(chosen).length} of ${problems(all).length} issues. Left out: ${parts.map(([s, n]) => `${n} ${s}`).join(', ')}.${
      left.some((i) => i.severity === 'critical') ? ` Critical issues not shown: ${left.filter((i) => i.severity === 'critical').map((i) => i.title).join('; ')}.` : ''}`
    : '';
  return { chosen, omitted, total: problems(all).length, included: problems(chosen).length };
}

/**
 * An issue's pages and places for printing. When every place is on the same pages they are named once, for the whole issue;
 * otherwise each place carries its own.
 */
export function placesOf(issue: Finding, target: string) {
  const labels = (urls: string[] = []) => urls.map((u) => routeLabel(u, target));
  const items = issue.items ?? [{ what: issue.detail, pages: issue.routes }];
  const shared = new Set(items.map((i) => JSON.stringify(i.pages))).size <= 1;
  return { pages: shared ? labels(issue.routes) : [], places: items.map((i) => ({ what: i.what, pages: shared ? [] : labels(i.pages) })) };
}

export function renderReportMarkdown(input: ScanResult, failOn: FailOn, choice: ReportChoice = {}): string {
  const result = maskResult(input);
  const v = evaluate(result.findings, failOn);
  const { chosen, omitted } = chooseIssues(result, choice);
  const target = maskSensitive(redactUrl(result.targetUrl));
  // Text from a scanned page stays text: no tags, and nothing that starts a heading or a link.
  const text = (s: string) => s.replace(/[\\`*_[\]<>#|]/g, '\\$&').replace(/\r?\n/g, ' ');
  const out = [
    `# Bydor report: ${v.failedOnMerits || v.critical ? 'FAIL' : 'PASS'}`,
    '',
    `${text(target)} · ${result.pages.length} page(s) · ${v.critical} critical, ${v.warning} warning, ${v.info} info, ${v.pass} passed`,
    ...(result.signedIn ? ['', 'Scanned signed in.'] : []),
    ...(result.performanceChecked ? ['', text(result.performanceChecked)] : []),
    ...(result.pageSelection ? ['', text(result.pageSelection)] : []),
    ...(omitted ? ['', `**${text(omitted)}**`] : []),
    ...(v.info ? ['', INFO_NOTE] : []),
    ...baselineLines(result).flatMap((l) => ['', text(l)]),
    ...(result.baseline?.entries.length ? ['', ...result.baseline.entries.map((e) => `- ${text(e.rule)}: ${STATE_LABEL[e.state]}, ${e.places} place(s). ${text(statementOf(result.baseline!, e.state))}`.trimEnd())] : []),
  ];
  for (const i of chosen.filter((x) => x.severity !== 'pass')) {
    out.push('', `## ${i.severity.toUpperCase()}${i.baseline ? ` (${i.baseline})` : ''}: ${text(i.title)}`, `${CATEGORIES[i.category].group} · ${CATEGORIES[i.category].label} · ${text(i.id)}`);
    if (choice.detail === 'summary') { out.push(`${i.routes?.length ?? 0} page(s)`); continue; }
    const { pages, places } = placesOf(i, result.targetUrl);
    if (result.pages.length > 1 && pages.length) out.push('', `Pages: ${text(pages.join(', '))}`);
    out.push('', 'Problem:', ...places.map((p) => `- ${p.pages.length ? `${text(p.pages.join(', '))}: ` : ''}${text(p.what)}`));
    if (choice.fixes !== false) out.push('', `How to fix: ${text(i.remediation)}`);
  }
  const passed = chosen.filter((x) => x.severity === 'pass');
  if (passed.length) out.push('', '## Passed', ...passed.map((i) => `- ${text(i.title)}`));
  const untested = untestedPages(result, (u) => routeLabel(u, result.targetUrl));
  if (untested.length) out.push('', `## ${NOT_TESTED_TITLE}`, NOT_TESTED_NOTE, '', ...untested.map((u) => `- ${text(u.where)}: ${text(untestedText(u))}`));
  return `${out.join('\n')}\n`;
}

export function buildReportJson(input: ScanResult, failOn: FailOn, choice: ReportChoice = {}) {
  const result = maskResult(input);
  const v = evaluate(result.findings, failOn);
  const { chosen, omitted, total, included } = chooseIssues(result, choice);
  return {
    targetUrl: maskSensitive(redactUrl(result.targetUrl)), verdict: v.failedOnMerits || v.critical ? 'FAIL' : 'PASS',
    baseline: result.baseline,
    counts: { critical: v.critical, warning: v.warning, info: v.info, pass: v.pass }, pages: result.pages,
    selection: { included, total, note: omitted },
    notClicked: result.notClicked,
    pageSelection: result.pageSelection,
    signedIn: result.signedIn,
    performanceChecked: result.performanceChecked,
    performanceOnly: result.performanceOnly,
    issues: chosen.map(({ location: _l, routes, detail, items, remediation, ...i }) => ({
      ...i, pages: routes ?? [],
      ...(choice.detail === 'summary' ? {} : { detail, items, ...(choice.fixes === false ? {} : { remediation }) }),
    })),
  };
}
