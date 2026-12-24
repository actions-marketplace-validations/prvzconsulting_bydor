import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildExecutive } from '../src/executive';
import { groupPages, renderExecutiveHtml } from '../src/executive-reporter';
import { isPortalRoute } from '../src/checks/hipaa-hygiene';
import { mergeFindings } from '../src/scanner';
import type { Finding, ScanResult } from '../src/types';

const site = 'https://shop.test';
const finding = (over: Partial<Finding>): Finding => ({ id: 'headers/csp-missing', category: 'headers', severity: 'warning', title: 't', detail: 'd', remediation: 'r', routes: [`${site}/`], ...over });
const scan = (findings: Finding[], pages = ['/', '/item/a']): ScanResult => ({ targetUrl: `${site}/`, pages: pages.map((p) => site + p), findings, ignoredCount: 0, durationMs: 1 });

test('the decision holds the release for a critical finding, whatever the threshold', () => {
  const out = buildExecutive(scan([finding({ severity: 'critical', id: 'headers/exposed-env' }), finding({}), finding({ severity: 'pass', id: 'headers/ok' })]), { failOn: 'none', runBy: 'Asha' });
  assert.equal(out.verdict, 'BLOCKED');
  assert.equal(out.blocking, 1);
  assert.equal(out.runBy, 'Asha');
  assert.deepEqual(out.sections.map((s) => [s.name, s.issues.map((i) => [i.number, i.status])]), [['Security', [['1.1', 'BLOCKS'], ['1.2', 'TO FIX']]]]);
  assert.equal(buildExecutive(scan([finding({})])).verdict, 'PASSED');
});

test('a page a check did not look at is not reported as clear', () => {
  const [issue] = buildExecutive(scan([finding({})])).sections[0].issues;
  assert.deepEqual(issue.cells, [['found', 'found'], ['unchecked', 'unchecked']]);
  const [a11y] = buildExecutive(scan([finding({ id: 'a11y/wcag-violation', category: 'a11y', detail: 'WCAG 1.4.3, rule `color-contrast` (serious)' })])).sections[0].issues;
  assert.equal(a11y.title, 'Some text is too faint to read comfortably');
  assert.deepEqual(a11y.cells, [['found', 'unchecked'], ['clear', 'unchecked']]);
});

test('many pages are grouped by address, and every one is still written out', () => {
  const pages = ['/', ...Array.from({ length: 30 }, (_, i) => `/catalogue/category/c${i}`), '/catalogue/book-1', '/about'];
  const groups = groupPages(pages);
  assert.deepEqual(groups.map((g) => [g.name, g.pages.length]), [['Home', 1], ['Category pages', 30], ['Other pages', 2]]);
  const html = renderExecutiveHtml(buildExecutive(scan([finding({ id: 'dom/vulnerable-library', category: 'dom', routes: pages.map((p) => site + p) })], pages)));
  assert.match(html, /All 33 pages scanned/);
  for (const p of pages) assert.ok(html.includes(`<td>${p}</td>`), p);
});

test('text taken from a scanned page cannot become markup', () => {
  const html = renderExecutiveHtml(buildExecutive(scan([finding({ title: '<img src=x>', id: 'ai/unsafe-html-render', category: 'ai', detail: '<script>1</script>' })]), { runBy: '<b>x</b>' }));
  assert.doesNotMatch(html, /<img src=x>|<script>|<b>x<\/b>/);
});

test('a message that quotes its own page is still one problem', () => {
  const on = (path: string) => finding({ id: 'layout/console-errors-desktop', category: 'layout', detail: `Mixed Content: the page at '${site}${path}' requested http://cdn.test/a.js`, routes: [site + path] });
  const out = mergeFindings([on('/'), on('/item/a'), on('/item/b')], 3);
  assert.equal(out.length, 1);
  assert.equal(out[0].detail, "Mixed Content: the page at 'this page' requested http://cdn.test/a.js\nFound on all 3 pages scanned.");
});

test('an everyday word deep in an address does not make a patient page', () => {
  assert.equal(isPortalRoute('https://x.test/catalogue/category/books/health_47/index.html'), false);
  assert.equal(isPortalRoute('https://x.test/health/records'), true);
  assert.equal(isPortalRoute('https://x.test/app/patient/home'), true);
});
