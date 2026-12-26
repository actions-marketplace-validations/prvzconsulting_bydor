import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCors } from '../src/checks/cors';
import { fakeContext } from './helpers';

test('every API the page called is checked, whatever its address looks like', async () => {
  const calls = Array.from({ length: 25 }, (_, i) => ({
    url: `https://x.test/v2/users${i}`, method: 'GET', resourceType: 'fetch', status: 200, contentType: 'application/json',
    headers: { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }, requestHeaders: {}, setCookies: [], body: '{}',
  }));
  const ctx = fakeContext('https://x.test/');
  ctx.resources = () => calls;
  const out = await checkCors(ctx);
  assert.equal(out.filter((f) => f.id === 'cors/wildcard-credentials').length, 25);
});
