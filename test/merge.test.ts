import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mergeFindings } from '../src/merge';
import type { Finding } from '../src/types';

const finding = (over: Partial<Finding>): Finding => ({ id: 'hipaa/cacheable-portal-page', category: 'hipaa', severity: 'warning', title: 'Cacheable', detail: 'd', remediation: 'r', ...over });

test('the same problem on several pages is one finding that keeps each page and its evidence', () => {
  const out = mergeFindings(['/a', '/b'].map((p) => finding({ detail: `No no-store on ${p}`, routes: [`https://x.test${p}`], location: `https://x.test${p}` })), 2);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0].routes, ['https://x.test/a', 'https://x.test/b']);
  assert.deepEqual(out[0].items?.map((i) => i.what), ['No no-store on /a', 'No no-store on /b']);
  assert.deepEqual(out[0].items?.[0].pages, ['https://x.test/a']);
  assert.equal(out[0].location, 'https://x.test/a https://x.test/b');
});

test('every place is kept, and different titles, severities or fixes stay apart', () => {
  const [many] = mergeFindings(Array.from({ length: 13 }, (_, i) => finding({ detail: `e${i}`, routes: [`/p${i}`] })));
  assert.equal(many.items?.length, 13);
  assert.deepEqual(many.items?.[12], { what: 'e12', pages: ['/p12'] });
  assert.equal(mergeFindings([finding({}), finding({ title: 'Other' }), finding({ severity: 'info' }), finding({ remediation: 'other fix' })]).length, 4);
});

test('the same layout problem on desktop and phones is one finding with both sets of places', () => {
  const layout = (name: string, size: string, what: string) => finding({ id: `layout/broken-images-${name}`, category: 'layout', title: `1 broken image(s) at ${name} ${size}`, detail: what, routes: ['/a'] });
  const [one, ...rest] = mergeFindings([layout('desktop', '1440x900', 'x.png'), layout('mobile', '390x844', 'y.png')]);
  assert.equal(rest.length, 0);
  assert.equal(one.title, 'Broken image(s) on desktop and mobile');
  assert.deepEqual(one.items?.map((i) => i.what), ['x.png', 'y.png']);
});

test('merging merged findings again keeps each place on its own pages', () => {
  const first = mergeFindings([finding({ detail: 'x', items: [{ what: 'x' }, { what: 'y' }], routes: ['/a'] })]);
  const [again] = mergeFindings([...first, finding({ detail: 'y', items: [{ what: 'y' }], routes: ['/b'] })]);
  assert.deepEqual(again.items, [{ what: 'x', pages: ['/a'] }, { what: 'y', pages: ['/a', '/b'] }]);
});
