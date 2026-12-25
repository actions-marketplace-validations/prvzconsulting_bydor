import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkLayout } from '../src/checks/layout';
import { fakeContext } from './helpers';

const run = async (src: string[], extra: object) => {
  const page = { waitForLoadState: async () => {}, evaluate: async () => ({ overflow: { scrollWidth: 0, clientWidth: 0, offenders: [] }, obscured: [], brokenImages: src }) };
  const out = await checkLayout(fakeContext('https://shop.example/', { page, consoleErrors: [], pageErrors: [], ...extra } as never));
  return out.filter((f) => f.id === 'layout/broken-images-desktop');
};

test('another site refusing the scanner is a doubt to check, not a broken image', async () => {
  const url = 'https://images.other.example/a.jpg';
  for (const extra of [{ requests: [{ url, failure: 'net::ERR_BLOCKED_BY_ORB' }] }, { resources: [{ url, status: 403 }] }]) {
    const found = await run([url, url], extra);
    assert.deepEqual(found.map((f) => f.severity), ['info']);
    assert.match(found[0].title, /^1 image\(s\) from another site/);
    assert.match(found[0].detail, /Served by images\.other\.example; the page to fix is yours/);
  }
});

test('a missing image is still a warning, whether it is the site\'s own or elsewhere', async () => {
  const own = 'https://shop.example/a.jpg';
  assert.deepEqual((await run([own], { resources: [{ url: own, status: 403 }] })).map((f) => f.severity), ['warning']);
  const gone = 'https://images.other.example/gone.jpg';
  assert.deepEqual((await run([gone], { resources: [{ url: gone, status: 404 }] })).map((f) => f.severity), ['warning']);
});
