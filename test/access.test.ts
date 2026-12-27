import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { canonicalJson, personalValues, recordPattern, replayHeaders } from '../src/checks/access';
import { runScan } from '../src/scanner';
import { session, twoUsersServer, type TwoUsersOptions } from '../test-fixture/two-users';

test('an address that names a record becomes a pattern; values are not kept', () => {
  assert.equal(recordPattern('http://a.test/api/orders/101'), '/api/orders/{id}');
  assert.equal(recordPattern('http://a.test/api/u/6f1c2a10-9b3d-4c55-8f0a-1b2c3d4e5f60/files'), '/api/u/{id}/files');
  assert.equal(recordPattern('http://a.test/sobjects/Case/5003000000D8cuIAAR'), '/sobjects/Case/{id}');
  assert.equal(recordPattern('http://a.test/api/order?orderId=88&_=123'), '/api/order?orderId={id}');
  assert.equal(recordPattern('http://a.test/api/users/a%40b.com'), '/api/users/{id}');
  assert.equal(recordPattern('http://a.test/api/orders/101.json'), '/api/orders/{id}.json');
  for (const plain of ['/api/v2/me', '/api/orders', '/api/search?q=shoes&page=2', '/assets/app.js?v=12345', '/blog/how-we-work-today']) {
    assert.equal(recordPattern(`http://a.test${plain}`), undefined, plain);
  }
});

test('personal values are read from JSON fields and from any text', () => {
  assert.deepEqual([...personalValues('{"user":{"phone":"+1 555 0100","email":"A@Example.test"}}')].sort(), ['+1 555 0100', 'a@example.test']);
  assert.deepEqual([...personalValues('<p>bob@example.test</p><img src="logo@2x.png">')], ['bob@example.test']);
});

test('the same JSON in another key order is the same record', () => {
  assert.equal(canonicalJson('{"b":"a longer value here","a":1}'), canonicalJson('{"a":1,"b":"a longer value here"}'));
  assert.equal(canonicalJson('{}'), undefined);
  assert.equal(canonicalJson('<p>'), undefined);
});

test('a replay sends the second user’s sign-in headers, not the browser’s others', () => {
  assert.deepEqual(replayHeaders({ 'X-CSRF-Token': 't', 'user-agent': 'x', referer: 'y', authorization: 'Bearer z' }, 'sid=1'), { 'x-csrf-token': 't', authorization: 'Bearer z', cookie: 'sid=1' });
});

async function scan(options: TwoUsersOptions & { second?: 'bob' | 'alice' | 'expired' } = {}) {
  const server = twoUsersServer(options);
  const hits: string[] = [];
  server.on('request', (req) => hits.push(`${req.method} ${req.url}`));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-access-'));
  const save = (name: string, state: object) => { const file = path.join(dir, name); fs.writeFileSync(file, JSON.stringify(state)); return file; };
  const second = options.second ?? 'bob';
  const expired = { cookies: [{ ...session('bob', origin).cookies[0], value: 'session-gone-9999' }], origins: [] };
  try {
    const result = await runScan({
      targetUrl: origin, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, maxPages: 3, fast: true,
      auth: { storageStatePath: save('a.json', session('alice', origin)) },
      secondAuth: { storageStatePath: save('b.json', second === 'expired' ? expired : session(second, origin)) },
    });
    return { result, hits, access: result.findings.filter((f) => f.category === 'access') };
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const places = (f: { items?: { what: string }[] }) => (f.items ?? []).map((i) => i.what).join('\n');

test('e2e: leaking records are found; checked, shared and public ones are not', async () => {
  const { access, result, hits } = await scan();
  assert.deepEqual(access.map((f) => f.id), ['access/other-user-data']);
  const found = places(access[0]);
  assert.match(found, /GET \/api\/orders\/\{id\}: the second user received personal details/);
  assert.match(found, /GET \/api\/notes\/\{id\}: the second user received the same record/);
  assert.match(found, /GET \/profile\/\{id\}: the second user received personal details/);
  assert.doesNotMatch(found, /invoices|products|articles|shops|\/api\/me/);
  assert.ok(result.checksRun?.includes('access'));
  const printed = JSON.stringify(result);
  for (const secret of ['alice@example.test', 'bob@example.test', 'session-alice', 'session-bob', '2807']) assert.ok(!printed.includes(secret), `${secret} is in the result`);
  assert.deepEqual(hits.filter((h) => !h.startsWith('GET ')), [], 'only GET requests');
});

test('e2e: an app that checks the owner passes', async () => {
  const { access } = await scan({ fixed: true });
  assert.deepEqual(access.map((f) => f.id), ['access/ok']);
});

test('e2e: bearer tokens are swapped for the second user’s', async () => {
  const { access } = await scan({ bearer: true });
  assert.deepEqual(access.map((f) => f.id), ['access/other-user-data']);
  assert.match(places(access[0]), /\/api\/orders\/\{id\}/);
  assert.doesNotMatch(places(access[0]), /invoices/);
});

test('e2e: an expired second session is "not tested", never a pass', async () => {
  const { access } = await scan({ fixed: true, second: 'expired' });
  assert.deepEqual(access.map((f) => f.id), ['access/not-tested']);
});

test('e2e: the same user twice is "not tested", never a pass', async () => {
  const { access } = await scan({ second: 'alice' });
  assert.deepEqual(access.map((f) => f.id), ['access/not-tested']);
});

test('e2e: a record page the first user lists is retried, and the second user does not visit it', async () => {
  const server = twoUsersServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-access-'));
  const save = (who: 'alice' | 'bob') => { const file = path.join(dir, `${who}.json`); fs.writeFileSync(file, JSON.stringify(session(who, origin))); return file; };
  try {
    const result = await runScan({
      targetUrl: origin, pages: ['/profile/11'], extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, fast: true,
      auth: { storageStatePath: save('alice') }, secondAuth: { storageStatePath: save('bob') },
    });
    assert.match(places(result.findings.find((f) => f.id === 'access/other-user-data')!), /\/profile\/\{id\}/);
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
