import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildExecutive } from '../src/executive';
import { renderExecutiveHtml } from '../src/executive-reporter';
import { generateHtmlReport } from '../src/html-reporter';
import { mergeFindings } from '../src/scanner';
import { maskPan } from '../src/utils/phi-mask';
import type { Finding, ScanResult } from '../src/types';

const site = 'https://news.test';
const paths = Array.from({ length: 25 }, (_, i) => `/markets/stocks/articles/a-very-long-headline-about-the-market-and-what-happens-next-${i}-123456789.html`);
const on = (i: number, over: Partial<Finding>): Finding => ({ id: 'layout/console-errors-desktop', category: 'layout', severity: 'warning', title: `${10 + i} uncaught/console error(s) at desktop 1280x720`, detail: `console.error: failed ${i}`, remediation: 'r', routes: [site + paths[i]], ...over });
const scan = (findings: Finding[]): ScanResult => ({ targetUrl: `${site}/`, pages: paths.map((p) => site + p), findings, ignoredCount: 0, durationMs: 1 });

test('a count in the title does not make each page its own problem', () => {
  const each = paths.map((_, i) => on(i, {}));
  const merged = mergeFindings(each, paths.length);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].title, 'Uncaught/console error(s) at desktop 1280x720');
  // Reports merged elsewhere, page by page, are one issue too.
  const [section] = buildExecutive(scan(each)).sections;
  assert.equal(section.issues.length, 1);
  assert.equal(section.issues[0].pages.length, 25);
});

test('the appendix keeps every issue on the page, in tables of twelve', () => {
  const findings = Array.from({ length: 27 }, (_, i) => on(0, { id: `headers/cookie-flags`, category: 'headers', title: `Cookie \`c${i}\` is missing Secure` }));
  const html = renderExecutiveHtml(buildExecutive(scan(findings)));
  assert.equal(html.match(/<table>/g)?.length, 3);
  assert.match(html, /Cookie “c26” is missing a safety setting/);
});

test('an accessibility entry names the element and its change', () => {
  const [issue] = buildExecutive(scan([on(0, { id: 'a11y/wcag-violation', category: 'a11y', title: 'WCAG: Something odd', detail: 'WCAG 1.1.1, rule `odd` (serious), 1 element(s). Guidance: https://x.test\n• Header link “Home”. Fix: Do the thing.' })])).sections[0].issues;
  assert.equal(issue.evidence, 'a11y/wcag-violation  Header link “Home”');
  assert.equal(issue.nextStep, 'Do the thing.');
});

test('an element is still named once several pages are combined', () => {
  const each = [0, 1].map((i) => on(i, { id: 'a11y/wcag-violation', category: 'a11y', title: 'WCAG: Odd', detail: 'WCAG 1.1.1, rule `odd` (serious), 1 element(s). Guidance: https://x.test\n• Image (`img`). Fix: Do it.' }));
  const [issue] = buildExecutive(scan(mergeFindings(each, 25))).sections[0].issues;
  assert.equal(issue.evidence, 'a11y/wcag-violation  Image (`img`)');
  assert.equal(issue.nextStep, 'Do it.');
});

test('the technical report names a few pages and lists all of them once', () => {
  const html = generateHtmlReport(scan(mergeFindings(paths.map((_, i) => on(i, { detail: 'same' })), paths.length).concat(mergeFindings([0, 1, 2, 3, 4].map((i) => on(i, { id: 'layout/overflow-desktop', title: 'Horizontal overflow', detail: 'wide' })), paths.length))), `${site}/`, 'critical');
  assert.match(html, /5 pages, such as .*page numbers 1-5, listed at the end/);
  assert.match(html, /Pages by number <span>\(25\)/);
});

test('timestamps and account numbers are not card numbers', () => {
  assert.equal(maskPan('4111 1111 1111 1111'), '[REDACTED-PAN]');
  for (const id of ['1703419200006', '6057984920001', '1234567812345670']) assert.equal(maskPan(id), id);
});
