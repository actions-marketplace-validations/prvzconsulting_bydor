import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateHtmlReport } from '../src/html-reporter';
import { generateCertificateHtml } from '../src/pdf-reporter';
import { renderMarkdown, REPO_URL } from '../src/reporter';
import { pageFooter } from '../src/verdict-mark';
import type { FailOn, Finding, ScanResult } from '../src/types';

const O = 'https://app.example.com';
const result = (severity: Finding['severity'], extra: Partial<ScanResult> = {}): ScanResult => ({
  targetUrl: `${O}/`, pages: [`${O}/`], ignoredCount: 0, durationMs: 10,
  findings: [{ id: 'dom/url-to-sink', category: 'dom', severity, title: 't', detail: 'd', remediation: 'r' }], ...extra,
});
/** The pane in the report body; the certificate's own comes first when there is one. */
const panes = (html: string) => [...html.matchAll(/<div class="gate (\w+)">(<svg[\s\S]*?<\/svg>)<div><b>(\w+)<\/b><span>([^<]*)<\/span>/g)].map((m) => ({ cls: m[1], svg: m[2], word: m[3], line: m[4] }));
const report = (r: ScanResult, failOn: FailOn = 'critical') => panes(generateHtmlReport(r, r.targetUrl, failOn));

test('verdict pane: a blocked run shows the gate down', () => {
  const [pane, ...rest] = report(result('critical'));
  assert.equal(rest.length, 0);
  assert.deepEqual([pane.cls, pane.word, pane.line], ['FAIL', 'Blocked', 'The release is held back.']);
  assert.match(pane.svg, /class="mark blocked"/);
});

test('verdict pane: a passing run shows the gate up, with warnings too', () => {
  for (const severity of ['pass', 'warning'] as const) {
    const [pane] = report(result(severity));
    assert.deepEqual([pane.cls, pane.word, pane.line], ['PASS', 'Passed', 'The release flows to production.']);
    assert.match(pane.svg, /class="mark passed"/);
  }
});

test('verdict pane: fail-on decides, and critical problems that do not block are said', () => {
  assert.equal(report(result('warning'), 'warning')[0].word, 'Blocked');
  const [pane] = report(result('critical'), 'none');
  assert.equal(pane.word, 'Passed');
  assert.match(pane.line, /critical problems remain/);
});

test('verdict pane: the certificate never passes over a critical finding', () => {
  const [certificate] = panes(generateCertificateHtml(result('critical'), 'none', {}));
  assert.equal(certificate.word, 'Blocked');
});

test('verdict pane: a performance-only run has no gate', () => {
  const html = generateCertificateHtml(result('info', { performanceOnly: true }), 'critical', {});
  assert.deepEqual(panes(html), []);
  assert.ok(html.includes('Security not checked'));
});

test('verdict pane: the mark needs no ids or outside files', () => {
  const html = generateCertificateHtml(result('critical'), 'critical', {});
  for (const svg of html.match(/<svg[\s\S]*?<\/svg>/g)!) assert.doesNotMatch(svg, /\sid=|href=|url\(/);
});

test('every report links to the repository, and the PDF page footer carries the mark', () => {
  const r = result('critical');
  assert.ok(generateCertificateHtml(r, 'critical', {}).includes(`<a href="${REPO_URL}">`));
  assert.ok(renderMarkdown(r, 'critical').includes(`](${REPO_URL})`));
  const footer = pageFooter(REPO_URL);
  for (const part of ['<svg', 'github.com/prvzconsulting/bydor', 'pageNumber', 'totalPages']) assert.ok(footer.includes(part), part);
});
