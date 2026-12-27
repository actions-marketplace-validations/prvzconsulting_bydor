import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { toBaseline } from '../src/baseline';
import { listedPages } from '../src/crawler';
import { runScan } from '../src/scanner';

test('listed addresses are resolved on the target, in order, without repeats', () => {
  assert.deepEqual(listedPages('https://a.test/app', ['/orders/101', 'https://a.test/b?x=1', ' /orders/101 ', '', '#/invoices', '/app#SalesOrder-display', '/app']),
    ['https://a.test/orders/101', 'https://a.test/b?x=1', 'https://a.test/app#/invoices', 'https://a.test/app#SalesOrder-display']);
});

test('a sign-in token after # is not kept', () => {
  assert.deepEqual(listedPages('https://a.test/', ['/x#access_token=abc123&type=bearer']), ['https://a.test/x']);
});

test('an address that cannot be scanned stops the run, and its query is not quoted', () => {
  assert.throws(() => listedPages('https://a.test/', ['https://other.test/x']), /it is not on https:\/\/a\.test/);
  assert.throws(() => listedPages('https://a.test/', ['/account/logout']), /would sign out or delete/);
  assert.throws(() => listedPages('https://a.test/', ['/report.pdf?key=hidden']), (e: Error) => /file download/.test(e.message) && !e.message.includes('hidden'));
});

async function site() {
  const hits: string[] = [];
  const server = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    const at = (req.url ?? '/').split('?')[0];
    const send = (status: number, body: string, type = 'text/html') => { res.writeHead(status, { 'content-type': type }); res.end(body); };
    if (at === '/moved') { res.writeHead(302, { location: '/one' }); return res.end(); }
    if (at === '/data') return send(200, '{}', 'application/json');
    if (at === '/gone') return send(404, '<!doctype html><title>No</title><p>Not found</p>');
    const name = at === '/' ? 'Home' : at.slice(1);
    // /app shows the screen named after #; only one of them is wider than a phone.
    send(200, `<!doctype html><html lang="en"><title>${name}</title><meta name="viewport" content="width=device-width"><h1>${name}</h1><a href="/linked">linked</a><div id="s"></div>
<script>document.getElementById('s').innerHTML = location.hash === '#/wide' ? '<button style="width:3000px">Pay wide</button>' : '<button>' + (location.hash || 'none') + '</button>';</script></html>`);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { server, hits, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

const scan = (origin: string, pages: string[], maxPages?: number) =>
  runScan({ targetUrl: `${origin}/`, pages, maxPages, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, fast: true });

test('e2e: every listed address is scanned in order, # screens are separate, and links are not followed', async () => {
  const s = await site();
  try {
    const result = await scan(s.origin, ['/one', '/app#/wide', '/app#/narrow', '/two']);
    assert.deepEqual(result.pages.map((p) => p.slice(s.origin.length)), ['/', '/one', '/app#/wide', '/app#/narrow', '/two']);
    const overflow = result.findings.filter((f) => f.id.startsWith('layout/overflow'));
    assert.ok(overflow.length && overflow.every((f) => f.routes!.every((r) => r.endsWith('#/wide'))), JSON.stringify(overflow.map((f) => f.routes)));
    assert.deepEqual(result.notClicked!.find((p) => p.page.endsWith('#/narrow'))!.buttons, ['“#/narrow”']);
    assert.ok(!s.hits.some((h) => h.includes('/linked')));
    assert.match(result.pageSelection!, /the 4 address\(es\) listed.*no links were followed/);
    assert.ok(toBaseline(result).pages.some((p) => p.endsWith('#/wide')), 'the baseline tells screens apart');
  } finally { s.server.close(); }
});

test('e2e: max-pages beyond the list follows links with what is left', async () => {
  const s = await site();
  try {
    const result = await scan(s.origin, ['/one'], 3);
    assert.deepEqual(result.pages.map((p) => p.slice(s.origin.length)), ['/', '/one', '/linked']);
  } finally { s.server.close(); }
});

test('e2e: a listed address that is not scanned is reported', async () => {
  const s = await site();
  try {
    const result = await scan(s.origin, ['/one', '/moved', '/data', '/gone']);
    const text = JSON.stringify(result.findings.filter((f) => f.id.startsWith('layout/')));
    assert.match(text, /\/moved: it redirected to a page already scanned/);
    assert.match(text, /\/data: it is not a web page/);
    assert.match(text, /404/);
  } finally { s.server.close(); }
});

test('e2e: the command line takes --page and --pages-file', async () => {
  const s = await site();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-pages-'));
  const file = path.join(dir, 'pages.txt');
  const json = path.join(dir, 'out.json');
  fs.writeFileSync(file, '\uFEFF# screens\n/app#/wide\n\n#/narrow\n');
  try {
    const code = await new Promise<number>((resolve) => execFile(process.execPath, [path.join(__dirname, '..', 'dist', 'cli.js'), `${s.origin}/`, '--framework', 'web', '--fail-on', 'none', '--page', '/one', '--pages-file', file, '--report-json', json],
      { cwd: dir }, (e) => resolve(e ? Number(e.code) : 0)));
    assert.equal(code, 0);
    const pages = (JSON.parse(fs.readFileSync(json, 'utf8')) as { pages: string[] }).pages.map((p) => p.slice(s.origin.length));
    assert.deepEqual(pages, ['/', '/one', '/app#/wide', '/#/narrow']);
  } finally { s.server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('e2e: signed in, a listed address that shows a sign-in form is reported', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/admin') { res.writeHead(302, { location: '/login' }); return res.end(); }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<!doctype html><title>x</title><h1>x</h1>${req.url === '/login' ? '<form><input type="password"></form>' : ''}`);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-pages-'));
  const state = path.join(dir, 's.json');
  fs.writeFileSync(state, JSON.stringify({ cookies: [], origins: [] }));
  try {
    const result = await runScan({ targetUrl: `${origin}/`, pages: ['/admin'], auth: { storageStatePath: state }, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, fast: true });
    assert.match(result.findings.find((f) => f.title === 'Listed address was not scanned')!.detail, /\/admin: it showed a sign-in form/);
    assert.equal(result.pages.length, 1);
  } finally { server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});
