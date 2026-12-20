import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { hasContent, loadSpec, parseSpec, sensitiveFields } from '../src/checks/api-qa';
import { renderMarkdown } from '../src/reporter';
import { runScan } from '../src/scanner';
import { buildJsonPayload } from '../src/webhook-reporter';

const config = { ignoreRules: [], ignorePatterns: [] };
const bearer = [{ bearer: [] }];

test('OpenAPI 3 and Swagger 2 parsing', () => {
  const spec = parseSpec({
    openapi: '3.0.3',
    servers: [{ url: 'https://prod.example.com/v1/' }],
    security: bearer,
    components: { parameters: { Id: { name: 'id', in: 'path', schema: { example: 7 } } } },
    paths: {
      '/users/{id}': { get: {}, delete: {}, parameters: [{ $ref: '#/components/parameters/Id' }] },
      '/orders/{orderId}': { get: {} },
      '/search': { get: { parameters: [{ name: 'q', in: 'query', required: true, schema: { default: 'a b' } }] } },
      '/health': { get: { security: [] } },
      '/optional': { get: { security: [{}, { bearer: [] }] } },
      '/account/logout': { get: {} },
      '/things': { post: {} },
      '/graphql': { post: {} },
    },
  });
  assert.deepEqual(spec.operations.map((o) => [o.path, o.security]), [
    ['/v1/users/7', 'required'], ['/v1/search?q=a+b', 'required'], ['/v1/health', 'public'], ['/v1/optional', 'public'],
  ]);
  assert.equal(spec.skipped, 2);
  assert.deepEqual(spec.graphqlPaths, ['/v1/graphql']);

  const swagger = parseSpec({ swagger: '2.0', basePath: '/api', securityDefinitions: { b: { type: 'basic' } }, paths: { '/me': { get: { security: [{ b: [] }] } }, '/open': { get: {} } } });
  assert.deepEqual(swagger.operations, [{ path: '/api/me', security: 'required', usesBasic: true }, { path: '/api/open', security: 'public', usesBasic: false }]);
  assert.equal(parseSpec({ openapi: '3.1.0', paths: { '/a': { get: {} } } }).operations[0].security, 'unknown');
  assert.throws(() => parseSpec({ hello: 1 }));
});

test('sensitive JSON fields are found at depth; masked and public values are ignored', () => {
  assert.deepEqual(
    sensitiveFields({ data: [{ user: { password_hash: '$2b$10$abc', reset_token: 'r1', ssn: '123-45-6789', privateKey: 'k', api_key: 'sk_1' } }] }),
    ['api_key', 'password_hash', 'privateKey', 'reset_token', 'ssn'],
  );
  assert.deepEqual(sensitiveFields({ password: '********', secret: false, apiKey: 'AIzaSyPublicFirebaseKey', resetToken: null, ssn: '[REDACTED]', passwordPolicy: 'min 8' }), []);
  assert.equal(hasContent({ data: [], meta: {} }), false);
  assert.equal(hasContent([{ id: 1 }]), true);
});

test('a bad --openapi document fails the run', async () => {
  await assert.rejects(loadSpec('does-not-exist.json', 'http://a.test', {}), /Could not load/);
});

test('scan: unauthenticated 200 is critical, 401 passes, only GETs are sent', async () => {
  const calls: { method: string; url: string; auth?: string }[] = [];
  const server = http.createServer((req, res) => {
    calls.push({ method: req.method!, url: req.url!, auth: req.headers.authorization });
    const url = req.url!.split('?')[0];
    const json = (status: number, body: unknown, extra: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...extra });
      res.end(JSON.stringify(body));
    };
    const safe = { 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' };
    const authed = req.headers.authorization === 'Bearer test-token-123';
    if (url === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<!doctype html><title>t</title>ok'); }
    if (url === '/api/open') return json(200, [{ id: 1, email: 'a@b.test' }]);
    if (url === '/api/guarded') return authed ? json(200, { user: { passwordHash: '$2b$10$leakedhashvalue' } }, safe) : json(401, { error: 'no' }, safe);
    if (url === '/api/public') return json(200, { plans: ['free'] }, safe);
    if (url === '/graphql' && req.method === 'POST') return json(200, { data: { __schema: { queryType: { name: 'Query' } } } });
    json(404, {});
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-api-'));
  const file = path.join(dir, 'openapi.json');
  fs.writeFileSync(file, JSON.stringify({
    openapi: '3.0.0',
    security: bearer,
    paths: {
      '/api/open': { get: {}, post: {}, delete: {} },
      '/api/guarded': { get: {} },
      '/api/public': { get: { security: [] } },
      '/graphql': { post: {} },
    },
  }));
  try {
    const result = await runScan({ targetUrl: `${base}/`, extraHeaders: { Authorization: 'Bearer test-token-123' }, config, openapi: file });
    const of = (id: string) => result.findings.filter((f) => f.id === id);
    assert.deepEqual(of('api/unauth-endpoint').map((f) => f.location), [`${base}/api/open`]);
    assert.equal(of('api/unauth-endpoint')[0].severity, 'critical');
    assert.deepEqual(of('api/sensitive-field-leak').map((f) => f.location), [`${base}/api/guarded`]);
    assert.equal(of('api/graphql-introspection').length, 1);
    const hygiene = of('api/cache-or-nosniff').map((f) => f.location);
    assert.ok(hygiene.every((l) => l === `${base}/api/open`) && hygiene.length === 2, hygiene.join());
    assert.ok(calls.every((c) => c.method === 'GET' || (c.method === 'POST' && c.url === '/graphql')), 'only reads');

    const everything = renderMarkdown(result, 'critical') + JSON.stringify(buildJsonPayload(result, 'critical'));
    assert.match(everything, /api\/unauth-endpoint/);
    assert.match(everything, /Security · API QA/);
    assert.ok(!everything.includes('leakedhashvalue'), 'field values are never reported');
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scan: a discovered spec with every endpoint returning 401 passes', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<!doctype html><title>t</title>ok'); }
    if (req.url === '/openapi.json') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ openapi: '3.0.0', security: bearer, paths: { '/api/me': { get: {} }, '/api/users': { get: {} } } }));
    }
    res.writeHead(req.url!.startsWith('/api/') ? 401 : 404, { 'content-type': 'application/json' });
    res.end('{"error":"unauthorized"}');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  try {
    const result = await runScan({ targetUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, extraHeaders: {}, config });
    const api = result.findings.filter((f) => f.category === 'api');
    assert.deepEqual(api.map((f) => [f.id, f.severity]), [['api/ok', 'pass']]);
  } finally {
    server.close();
  }
});
