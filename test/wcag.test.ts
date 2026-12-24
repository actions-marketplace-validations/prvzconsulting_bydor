import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkWcag, selectorOf, violationsToFindings, WCAG_TAGS, type AxeViolation } from '../src/checks/wcag';
import { pageCheckOrder } from '../src/scanner';
import { fakeContext, html, ids, noCheckErrors, scanRoutes } from './helpers';
import type { Finding } from '../src/types';

const wcag = (findings: Finding[]) => findings.filter((f) => f.category === 'a11y');
const GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';

const BAD = `<!doctype html><html lang="en"><head><title>Sign up</title></head><body><main><h1>Sign up</h1>
  <img src="${GIF}" width="40" height="40">
  <input type="text" name="email" style="min-height:32px">
  <p style="color:#aaa;background:#fff">Low contrast text that is hard to read</p>
  </main></body></html>`;

const CLEAN = `<!doctype html><html lang="en"><head><title>Sign up</title><style>body{color:#111;background:#fff}input,button{min-height:32px;min-width:96px;margin:6px 0;display:block}</style></head>
  <body><main><h1>Sign up</h1><img src="${GIF}" alt="Company logo" width="40" height="40">
  <label for="email">Email address</label><input id="email" type="email" name="email" autocomplete="email">
  <p>Readable body text on a plain background.</p><button type="submit">Create account</button></main></body></html>`;

const v = (id: string, impact: string | null, nodes: unknown[], extra: Partial<AxeViolation> = {}): AxeViolation =>
  ({ id, impact, help: `Help for ${id}`, helpUrl: `https://dequeuniversity.com/rules/axe/4.10/${id}`, nodes: nodes.map((target) => ({ target })), ...extra });

test('wcag: the configured tag set is exactly 2.0/2.1/2.2 A and AA', () => {
  assert.deepEqual(WCAG_TAGS, ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']);
});

test('wcag: severity mapping, evidence and summaries', () => {
  const out = violationsToFindings([
    v('image-alt', 'critical', [['img.logo'], ['#hero > img']]),
    v('color-contrast', 'serious', [['p.low']]),
    v('some-moderate', 'moderate', [['a'], ['b']]),
    v('some-minor', 'minor', [['c']]),
    v('no-impact', null, [['d']]),
  ], 'https://x.test/');
  const rows = out.map((f) => [f.id, f.severity]);
  assert.deepEqual(rows, [['a11y/wcag-violation', 'critical'], ['a11y/wcag-violation', 'warning'], ['a11y/wcag-summary', 'info']]);
  const [crit, serious, summary] = out;
  assert.match(crit.detail, /Rule `image-alt` \(critical\), 2 element\(s\)\..*\n• `img\.logo`\. Fix:.*\n• `#hero > img`/s);
  assert.match(crit.detail, /https:\/\/dequeuniversity\.com\/rules\/axe\/4\.10\/image-alt/);
  assert.equal(crit.title, 'WCAG: Help for image-alt');
  assert.match(serious.detail, /\(serious\)|\(color-contrast\)|`color-contrast`/);
  assert.match(summary.detail, /2 moderate element\(s\): Help for some-moderate\. 2 minor element\(s\): Help for no-impact; Help for some-minor/);
  assert.ok(out.every((f) => f.category === 'a11y' && f.location === 'https://x.test/'));
});

test('wcag: moderate and minor issues alone never fail or warn', () => {
  const out = violationsToFindings([v('m', 'moderate', [['x']]), v('n', 'minor', [['y']])]);
  assert.deepEqual(out.map((f) => f.severity), ['info']);
});

test('wcag: no violations is a pass, and only a pass', () => {
  const out = violationsToFindings([]);
  assert.deepEqual(out.map((f) => [f.id, f.severity]), [['a11y/ok', 'pass']]);
});

test('wcag: selectors from iframes and shadow roots are flattened and long ones truncated', () => {
  assert.equal(selectorOf(['#a']), '#a');
  assert.equal(selectorOf([['iframe#f', '#inner']]), 'iframe#f >> #inner');
  assert.equal(selectorOf(['host', ['shadow', 'x']]), 'host >> shadow >> x');
  assert.ok(selectorOf(['x'.repeat(500)]).length <= 100);
  const many = violationsToFindings([v('label', 'critical', Array.from({ length: 10 }, (_, i) => [`#f${i}`]))]);
  assert.match(many[0].detail, /, 10 element\(s\)\..*\n• `#f0`\. Fix:.*\n• `#f1`\. Fix:.*\n• `#f2`\. Fix:.*\n\(\+7 more\)/s);
  const dup = violationsToFindings([v('label', 'critical', [['#a'], ['#a']])]);
  assert.doesNotMatch(dup[0].detail, /more/);
});

test('wcag: a flood of rules is capped, not dropped silently', () => {
  const out = violationsToFindings(Array.from({ length: 30 }, (_, i) => v(`rule-${i}`, 'serious', [['x']])));
  assert.equal(out.filter((f) => /rule-/.test(f.detail)).length, 20);
  assert.ok(out.some((f) => /10 more rule\(s\) violated/.test(f.title)));
});

test('wcag: axe failing to run is reported as info, never as a pass or a failure', async () => {
  const out = await checkWcag(fakeContext('https://x.test/'));
  assert.deepEqual(out.map((f) => [f.id, f.severity]), [['a11y/not-analyzed', 'info']]);
});

test('wcag: axe runs before layout scrolls the page', () => {
  const order = pageCheckOrder();
  assert.ok(order.indexOf('wcag') >= 0 && order.indexOf('wcag') < order.indexOf('layout'), order.join(','));
  assert.ok(order.indexOf('fiori-hygiene') >= 0 && order.indexOf('fiori-hygiene') < order.indexOf('layout'));
});

test('e2e: missing labels, low contrast and missing alt are found, with rule, impact, selector and help URL', async () => {
  const { result } = await scanRoutes({ '/': (_q, res) => html(res, BAD) }, '/');
  assert.deepEqual(noCheckErrors(result), []);
  const found = wcag(result.findings).filter((f) => f.id === 'a11y/wcag-violation');
  const by = (rule: string) => found.find((f) => f.detail.includes(`\`${rule}\``));
  const alt = by('image-alt')!;
  const label = by('label')!;
  const contrast = by('color-contrast')!;
  assert.equal(alt.severity, 'critical');
  assert.equal(label.severity, 'critical');
  assert.equal(contrast.severity, 'warning');
  assert.match(alt.detail, /\(critical\)/);
  assert.match(contrast.detail, /\(serious\)/);
  assert.match(alt.detail, /`img`|`main > img`|img/);
  assert.match(label.detail, /input/);
  assert.match(contrast.detail, /`p`|main > p|p/);
  for (const f of [alt, label, contrast]) assert.match(f.detail, /https:\/\/dequeuniversity\.com\/rules\/axe\//);
  assert.equal(wcag(result.findings).some((f) => f.severity === 'pass'), false);
  assert.equal(result.findings.some((f) => f.id === 'a11y/basic-wcag-sanity'), false);
});

test('e2e: a clean accessible page has zero violations', async () => {
  const { result } = await scanRoutes({ '/': (_q, res) => html(res, CLEAN) }, '/');
  assert.deepEqual(ids(wcag(result.findings)), []);
  assert.deepEqual(wcag(result.findings).map((f) => f.id), ['a11y/ok']);
});

test('e2e: axe judges the desktop page only, so mobile-only styling is not scanned', async () => {
  const mobileOnly = CLEAN.replace('</style>', '@media (max-width: 500px){p{color:#aaa}}</style>');
  const { result } = await scanRoutes({ '/': (_q, res) => html(res, mobileOnly) }, '/');
  assert.deepEqual(ids(wcag(result.findings)), []);
});

test('e2e: --compliance a11y runs only accessibility; none and other modules skip it', async () => {
  const route = { '/': (_q: unknown, res: import('node:http').ServerResponse) => html(res, BAD) };
  const only = (await scanRoutes(route, '/', { compliance: { auto: false, modules: ['a11y'] } })).result;
  assert.ok(wcag(only.findings).some((f) => f.severity === 'critical'));
  assert.deepEqual(only.findings.filter((f) => ['pci', 'hipaa', 'gdpr'].includes(f.category)), []);
  const none = (await scanRoutes(route, '/', { compliance: { auto: false, modules: [] } })).result;
  assert.deepEqual(wcag(none.findings), []);
  const gdprOnly = (await scanRoutes(route, '/', { compliance: { auto: false, modules: ['gdpr'] } })).result;
  assert.deepEqual(wcag(gdprOnly.findings), []);
});
