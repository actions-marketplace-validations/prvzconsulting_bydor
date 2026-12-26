import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkPerformance, HASHED_FILE, perfChecksFor, performanceChecked } from '../src/checks/performance';
import { parseFramework } from '../src/options';
import { PERF_CHECKS } from '../src/types';
import { fakeContext } from './helpers';

const res = (url: string, extra: object = {}) => ({ url, method: 'GET', status: 200, resourceType: 'script', contentType: 'application/javascript', headers: {}, setCookies: [], requestHeaders: {}, viewport: 'desktop', ...extra });
const run = async (name: string, visit: object, url = 'https://app.example/') =>
  (await checkPerformance(fakeContext(url, visit, { framework: `perf-${name}` as never, evaluate: () => [] }))).map((f) => `${f.id}:${f.severity}`);

test('performance names every check; perf-<name> names one; other names ask for none', () => {
  assert.deepEqual(perfChecksFor(['performance']), [...PERF_CHECKS]);
  assert.deepEqual(perfChecksFor(['web', 'perf-dev-build']), ['dev-build']);
  assert.deepEqual(perfChecksFor(['web', 'ai']), []);
  assert.deepEqual(parseFramework('perf-images,perf-caching'), ['perf-images', 'perf-caching']);
  assert.throws(() => parseFramework('perf-speed'), /Invalid framework/);
});

test('only a hashed file name counts as versioned', () => {
  for (const yes of ['/assets/index-C3z3r5X9.js', '/static/main.4f3a9b21.chunk.js', '/a/logo-9d8e7f6a.svg']) assert.match(yes, HASHED_FILE);
  for (const no of ['/app.js', '/jquery-3.7.1.min.js', '/fonts/roboto-regular.woff2', '/img/photo-20260101.jpg', '/bootstrap.bundle.min.js']) assert.doesNotMatch(no, HASHED_FILE);
});

test('uncompressed and uncached files of this site are listed; compressed, small and third-party ones are not', async () => {
  const big = { transferBytes: 50_000 };
  assert.deepEqual(await run('compression', { resources: [res('https://app.example/a.js', big)] }), ['perf/compression:info']);
  for (const quiet of [res('https://app.example/a.js', { ...big, headers: { 'content-encoding': 'br' } }), res('https://app.example/a.js', { transferBytes: 900 }), res('https://cdn.example/a.js', big)]) {
    assert.deepEqual(await run('compression', { resources: [quiet] }), ['perf/ok:pass']);
  }
  const hashed = 'https://app.example/assets/index-C3z3r5X9.js';
  assert.deepEqual(await run('caching', { resources: [res(hashed, { headers: { 'cache-control': 's-maxage=31536000, max-age=60' } })] }), ['perf/caching:info']);
  assert.deepEqual(await run('caching', { resources: [res(hashed, { headers: { 'cache-control': 'public, max-age=31536000' } })] }), ['perf/ok:pass']);
});

test('three identical calls to the own API are reported; two, or different bodies, are not', async () => {
  const call = (body: string) => res('https://app.example/api/me', { method: 'POST', resourceType: 'fetch', requestBody: body });
  assert.deepEqual(await run('repeated-calls', { resources: [call('a'), call('a'), call('a')] }), ['perf/repeated-calls:info']);
  assert.deepEqual(await run('repeated-calls', { resources: [call('a'), call('a'), call('b')] }), ['perf/ok:pass']);
});

test('a development build is reported on a real host and not on your own computer', async () => {
  const visit = { consoleMessages: [{ type: 'info', text: '%cDownload the React DevTools for a better development experience' }] };
  assert.deepEqual(await run('dev-build', visit), ['perf/dev-build:info']);
  assert.deepEqual(await run('dev-build', { requests: [{ url: 'https://app.example/@vite/client' }] }), ['perf/dev-build:info']);
  assert.deepEqual(await run('dev-build', visit, 'http://localhost:5173/'), ['perf/ok:pass']);
});

test('the reports say what was checked, naming only the checks that ran', () => {
  assert.match(performanceChecked(['perf-images'])!, /^Performance checks run: image size [^;]+\. Speed and load were not measured\.$/);
  assert.equal(performanceChecked(['performance'])!.split(';').length, PERF_CHECKS.length);
  assert.equal(performanceChecked(['web']), undefined);
});
