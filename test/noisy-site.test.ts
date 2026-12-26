import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateHtmlReport } from '../src/html-reporter';
import { chooseIssues, renderReportMarkdown, reportIssues } from '../src/report';
import { mergeFindings } from '../src/merge';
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
});

test('a chosen report keeps the scan verdict and says what was left out', () => {
  const result = scan([on(0, { id: 'headers/a', category: 'headers', severity: 'critical', title: 'Env file exposed' }), on(1, { id: 'headers/b', category: 'headers', title: 'Weak header' })]);
  const include = reportIssues(result).filter((i) => i.severity === 'warning').map((i) => i.key);
  assert.equal(chooseIssues(result, { include }).included, 1);
  for (const out of [generateHtmlReport(result, `${site}/`, 'critical', { include, certificate: {} }), renderReportMarkdown(result, 'critical', { include })]) {
    assert.match(out, /FAIL/);
    assert.match(out, /includes 1 of 2 issues\. Left out: 1 critical\. Critical issues not shown: Env file exposed/);
    assert.doesNotMatch(out, /console\.error: failed 0/);
  }
});

const buttons = (i: number, names: string[]) => on(i, { id: 'a11y/wcag-violation', category: 'a11y', title: 'WCAG: Buttons need text', detail: names.join('\n'), items: names.map((what) => ({ what })), remediation: 'Give the button text.' });

test('every element is in the report', () => {
  const names = Array.from({ length: 40 }, (_, i) => `Button \`#b${i}\``);
  const html = generateHtmlReport(scan(mergeFindings([buttons(0, names)])), `${site}/`, 'critical');
  for (const name of names) assert.ok(html.includes(name), name);
});

test('a problem on several pages states its fix once', () => {
  const html = generateHtmlReport(scan(mergeFindings([0, 1].map((i) => buttons(i, ['Button `#menu`'])), 25)), `${site}/`, 'critical');
  assert.equal(html.match(/Give the button text/g)?.length, 1);
  assert.equal(html.match(/Button `#menu`/g)?.length, 1);
});

test('the reports say how the pages were chosen', () => {
  const result = { ...scan([]), pageSelection: 'Page selection: breadth-first traversal' };
  for (const out of [generateHtmlReport(result, `${site}/`, 'critical'), renderReportMarkdown(result, 'critical')]) assert.match(out, /breadth-first traversal/);
});

test('a summary is one row per issue, with no address lists', () => {
  const found = mergeFindings([0, 1, 2, 3, 4].map((i) => on(i, { id: 'layout/overflow-desktop', title: 'Horizontal overflow', detail: 'wide' })), paths.length);
  const result = scan(found);
  for (const out of [generateHtmlReport(result, `${site}/`, 'critical', { detail: 'summary' }), renderReportMarkdown(result, 'critical', { detail: 'summary' })]) {
    assert.match(out, /Horizontal overflow/);
    assert.doesNotMatch(out, /Not checked|Pages by number|wide/);
  }
  assert.match(generateHtmlReport(result, `${site}/`, 'critical', { detail: 'summary' }), /5 of 25/);
});

test('one address with changing IDs and values is one line, in any check', () => {
  for (const [id, a, b] of [
    ['fiori/odata-metadata', 'GET https://x.example/sap/odata/$metadata?sap-client=100&t=1798183338102', 'GET https://x.example/sap/odata/$metadata?sap-client=200&t=1798183552633'],
    ['salesforce/record', 'GET /services/data/records/001Ab00000XyZ12QAB?fields=Name', 'GET /services/data/records/001Cd00000QrS34TUV?fields=Name'],
    ['ai/endpoint', 'POST https://x.example/chat/3f2504e0-4f89-11d3-9a0c-0305e82c3301', 'POST https://x.example/chat/9b2c1a70-1111-2222-3333-0305e82c3302'],
  ]) {
    const [f] = mergeFindings([a, b].map((what, i) => on(i, { id, title: 'Problem', detail: what })), 2);
    assert.equal(f.items?.length, 1, f.detail);
    assert.doesNotMatch(f.detail, /1798183|001Ab|3f2504e0/);
  }
  assert.match(mergeFindings([on(0, { id: 'x/y', title: 'T', detail: 'Button `#order-12345678`' })], 1)[0].detail, /order-12345678/);
});

test('long page lists are given by number against one full list', () => {
  const html = generateHtmlReport(scan(mergeFindings([0, 1, 2, 3, 4].map((i) => on(i, { id: 'layout/overflow-desktop', title: 'Horizontal overflow', detail: 'wide' })), paths.length)), `${site}/`, 'critical');
  assert.match(html, /5 pages \(numbers 1-5, listed at the end\)/);
  assert.match(html, /Pages by number <span>\(25\)/);
});

test('timestamps and account numbers are not card numbers', () => {
  assert.equal(maskPan('4111 1111 1111 1111'), '[REDACTED-PAN]');
  for (const id of ['1703419200006', '6057984920001', '1234567812345670']) assert.equal(maskPan(id), id);
});
