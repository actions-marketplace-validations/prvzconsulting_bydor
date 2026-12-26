import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { crawlableLink, Frontier, pageTypes, routeKey, sameSite } from '../src/crawler';
import { routeLabel } from '../src/reporter';
import { generateCertificateHtml, gitInfo, writePdfCertificate } from '../src/pdf-reporter';
import { parseMaxPages } from '../src/options';
import { runScan } from '../src/scanner';
import type { ScanResult } from '../src/types';

const O = 'https://app.test';

test('crawler: normalizes and deduplicates routes', () => {
  assert.equal(routeKey(`${O}/docs/#top`), routeKey(`${O}/docs`));
  assert.equal(routeKey(`${O}/s?b=2&a=1`), routeKey(`${O}/s?a=1&b=2`));
  assert.notEqual(routeKey(`${O}/s?p=1`), routeKey(`${O}/s?p=2`));
  const f = new Frontier(`${O}/`);
  f.add([`${O}/#x`, `${O}/a`, `${O}/a/`, `${O}/a#s`, `${O}/b`], O);
  assert.deepEqual([f.next(), f.next(), f.next(), f.next()], [`${O}/`, `${O}/a`, `${O}/b`, undefined]);
  assert.equal(f.claim(`${O}/b`, `${O}/a`), false); // redirected to a page already handled
});

test('crawler: groups addresses into page types', () => {
  const of = (paths: string[]) => pageTypes(paths.map((p) => O + p));
  assert.deepEqual(of(['/', '/news/', '/quote/AAPL/', '/quote/SI%3DF/', '/markets/article/why-rates-rose-this-week.html', '/item/42?ref=1']),
    ['/', '/news', '/quote/*', '/quote/*', '/markets/article/*', '/item/*?ref']);
  assert.deepEqual(new Set(of([...'abcdefghij'].map((c) => `/shop/${c}`))), new Set(['/shop/*']));
});

test('crawler: takes one page of each type before a second of any', () => {
  const f = new Frontier(`${O}/`);
  f.next();
  f.add(['/a/1', '/a/2', '/a/3', '/quote/X', '/about'].map((p) => O + p), O);
  assert.deepEqual([f.next(), f.next(), f.next()], [`${O}/about`, `${O}/a/1`, `${O}/quote/X`]);
  assert.deepEqual(f.coverage(), { covered: 4, found: 4 });
  assert.equal(f.next(), `${O}/a/2`);
});

test('crawler: with more types than the limit, takes top-level pages then the biggest types', () => {
  const f = new Frontier(`${O}/`);
  f.next();
  // Link order is deliberately the worst case: the one-off page first, the big type last.
  f.add(['/sponsored/offer', '/blog/1', '/blog/2', '/quote/A', '/quote/B', '/quote/C', '/markets'].map((p) => O + p), O);
  assert.deepEqual([f.next(), f.next(), f.next(), f.next()], [`${O}/markets`, `${O}/quote/A`, `${O}/blog/1`, `${O}/sponsored/offer`]);
});

test('reports keep the part after # that names a screen', () => {
  assert.equal(routeLabel(`${O}/app#/orders`, `${O}/`), '/app#/orders');
});

test('crawler: filters external, non-page and session-changing links', () => {
  for (const href of [
    'mailto:a@b.test', 'tel:+1555', 'javascript:void(0)', 'data:text/html,x', 'https://other.test/', 'http://app.test/',
    '/file.pdf', '/a.zip', '/logo.PNG', '/logout', '/auth/sign-out', '/log_off.php', '/account?action=logout', '/items/4/delete', '/unsubscribe',
  ]) assert.equal(crawlableLink(href, O), null, href);
  for (const href of ['/pricing', 'about#team', '/blog/how-to-delete-data', '/signup', '/logouts-explained']) {
    assert.ok(crawlableLink(href, O), href);
  }
  assert.equal(crawlableLink('/x#frag', O), `${O}/x`);
  assert.ok(sameSite('https://www.app.test/', 'http://app.test/'));
  assert.ok(!sameSite('https://login.idp.test/', `${O}/`));
});

test('max-pages parsing', () => {
  assert.equal(parseMaxPages(''), 1);
  assert.equal(parseMaxPages('10'), 10);
  for (const bad of ['0', '-1', '2.5', 'all', '9999']) assert.throws(() => parseMaxPages(bad), bad);
});

test('multi-page scan tags findings with their routes and skips logout', async () => {
  const hits: string[] = [];
  const pages: Record<string, string> = {
    '/': '<a href="/leaky">a</a><a href="/leaky/#again">b</a><a href="/sink/">c</a><a href="/logout">out</a><a href="/missing">m</a>',
    '/leaky': '<script>console.log("password reset token: q8w7e6r5t4y3")</script>',
    '/sink/': '<div id="o"></div><script>document.getElementById("o").innerHTML = location.hash</script><a href="/">home</a>',
  };
  const server = http.createServer((req, res) => {
    hits.push(req.url!);
    const body = pages[req.url!];
    res.writeHead(body ? 200 : 404, { 'content-type': 'text/html' });
    res.end(`<!doctype html><title>t</title>${body ?? 'not found'}`);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const result = await runScan({ targetUrl: `${base}/`, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, maxPages: 10 });
    const routes = (id: string) => result.findings.filter((f) => f.id === id).flatMap((f) => f.routes ?? []).map((u) => new URL(u).pathname);
    assert.deepEqual(result.pages.map((u) => new URL(u).pathname), ['/', '/leaky', '/sink/', '/missing']);
    assert.ok(!hits.includes('/logout'));
    assert.deepEqual(routes('secrets/console-leak'), ['/leaky']);
    assert.deepEqual(routes('dom/url-to-sink'), ['/sink/']);
    assert.deepEqual(routes('layout/broken-link'), ['/missing']);
    assert.equal(result.findings.filter((f) => f.id === 'headers/csp-missing').length, 1);
    assert.ok(result.findings.every((f) => f.routes?.length));
  } finally {
    server.close();
  }
});

const sample: ScanResult = {
  targetUrl: `${O}/?token=abc123secretvalue`,
  pages: [`${O}/`, `${O}/pricing`],
  ignoredCount: 0,
  durationMs: 1200,
  findings: [{ id: 'dom/url-to-sink', category: 'dom', severity: 'critical', title: '<b>x</b>', detail: 'd', remediation: 'r', routes: [`${O}/pricing`] }],
};

test('PDF certificate: header block, honest verdict and redaction', () => {
  const html = generateCertificateHtml(sample, 'none', { sha: 'abc1234', branch: 'main' });
  for (const s of ['Sign-Off Certificate', 'Pages scanned', 'Timestamp (UTC)', 'abc1234', 'main', 'class="stamp FAIL"', '/pricing']) assert.ok(html.includes(s), s);
  assert.ok(!html.includes('abc123secretvalue'));
  assert.ok(!html.includes('<b>x</b>'));
  assert.deepEqual(gitInfo({ GITHUB_SHA: 's', GITHUB_HEAD_REF: '', GITHUB_REF_NAME: 'main' }), { sha: 's', branch: 'main' });
  assert.deepEqual(gitInfo({}), { sha: undefined, branch: undefined });
});

test('PDF certificate: writes a PDF file', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-pdf-'));
  try {
    const file = await writePdfCertificate(sample, 'critical', path.join(dir, 'nested', 'c.pdf'), {});
    const bytes = fs.readFileSync(file);
    assert.equal(bytes.subarray(0, 5).toString(), '%PDF-');
    assert.ok(bytes.length > 5000);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
