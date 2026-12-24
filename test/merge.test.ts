import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mergeFindings } from '../src/scanner';
import type { Finding } from '../src/types';

const finding = (over: Partial<Finding>): Finding => ({ id: 'hipaa/cacheable-portal-page', category: 'hipaa', severity: 'warning', title: 'Cacheable', detail: 'd', remediation: 'r', ...over });

test('the same problem on several pages is one finding that keeps each page and its evidence', () => {
  const out = mergeFindings(['/a', '/b'].map((p) => finding({ detail: `No no-store on ${p}`, routes: [`https://x.test${p}`], location: `https://x.test${p}` })), 2);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0].routes, ['https://x.test/a', 'https://x.test/b']);
  assert.equal(out[0].detail, '• No no-store on /a\n  Found on: /a\n• No no-store on /b\n  Found on: /b');
  assert.equal(out[0].location, 'https://x.test/a https://x.test/b');
});

test('long evidence lists are counted, and different titles or severities stay apart', () => {
  const many = mergeFindings(Array.from({ length: 13 }, (_, i) => finding({ detail: `e${i}`, routes: ['/a'] })));
  assert.match(many[0].detail, /^• e0\n.*• e9\n\(\+3 more\)$/s);
  assert.equal(mergeFindings([finding({}), finding({ title: 'Other' }), finding({ severity: 'info' })]).length, 3);
});

test('identical desktop and mobile layout results are one finding; different ones are not', () => {
  const layout = (name: string, size: string, detail: string) => finding({ id: `layout/broken-images-${name}`, category: 'layout', title: `1 broken image(s) at ${name} ${size}`, detail, routes: ['/a'] });
  const same = mergeFindings([layout('desktop', '1440x900', 'x.png'), layout('mobile', '390x844', 'x.png')]);
  assert.deepEqual(same.map((f) => [f.id, f.title]), [['layout/broken-images-desktop', '1 broken image(s) at desktop 1440x900 and mobile 390x844']]);
  assert.equal(mergeFindings([layout('desktop', '1440x900', 'x.png'), layout('mobile', '390x844', 'y.png')]).length, 2);
});

test('accessibility evidence is arranged by fix, with every page written out', () => {
  const on = (path: string, ...items: string[]) => ({
    id: 'a11y/wcag-violation', category: 'a11y' as const, severity: 'warning' as const, title: 'WCAG: names', remediation: 'fix', routes: [`https://x.test${path}`],
    detail: `WCAG 2.5.3, rule \`label-content-name-mismatch\` (serious), ${items.length} element(s). Guidance: https://help.test/r\n${items.map((i) => `• ${i}`).join('\n')}`,
  });
  const [one] = mergeFindings([on('/', 'Header link. Fix: Rename it.', 'Button “Ad”. Fix: Relabel the ad.'), on('/a', 'Header link. Fix: Rename it.'), on('/b', 'Footer link. Fix: Rename it.')], 3);
  assert.equal(one.detail, [
    'WCAG 2.5.3, rule `label-content-name-mismatch` (serious). Guidance: https://help.test/r',
    'Fix 1: Rename it.\n• Header link.\n  Found on: /, /a\n• Footer link.\n  Found on: /b',
    'Fix 2: Relabel the ad.\n• Button “Ad”.\n  Found on: /',
  ].join('\n\n'));
});

test('every severity shows each page beside its evidence, and keeps different fixes apart', () => {
  const on = (path: string, severity: 'critical' | 'info', detail: string, remediation: string) => ({ id: 'x/y', category: 'headers' as const, severity, title: 't', detail, remediation, routes: [`https://x.test${path}`] });
  for (const severity of ['critical', 'info'] as const) {
    const [same] = mergeFindings([on('/a', severity, 'No header', 'Add it'), on('/b', severity, 'No header', 'Add it')], 3);
    assert.equal(same.detail, 'No header\nFound on: /a, /b');
    assert.equal(same.remediation, 'Add it');
  }
  const [two] = mergeFindings([on('/a', 'info', 'Cookie on A', 'Change A'), on('/b', 'info', 'Cookie on B', 'Change B')], 2);
  assert.equal(two.detail, 'Fix 1: Change A\n• Cookie on A\n  Found on: /a\n\nFix 2: Change B\n• Cookie on B\n  Found on: /b');
  assert.match(two.remediation, /different changes/);
});
