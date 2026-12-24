import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildReport, scanFailureReport } from '../src/api';
import { guidanceFor, hasSpecificGuidance } from '../src/guidance';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as zlib from 'node:zlib';
import { assertPublicUrl, guardedFetch, isPrivateAddress } from '../src/utils/network-guard';
import { FINDING_IDS } from '../scripts/verify/registry';
import type { Finding, ScanResult } from '../src/types';

const finding = (id: string, severity: Finding['severity'] = 'warning'): Finding => ({ id, category: id.split('/')[0] as Finding['category'], severity, title: `Title of ${id}`, detail: 'd', remediation: 'Do this first. Then do that.' });
const result = (findings: Finding[]): ScanResult => ({ targetUrl: 'https://x.example/', pages: ['https://x.example/'], findings, ignoredCount: 0, durationMs: 4200 });

test('every finding ID Bydor can emit has specific guidance, with steps and a snippet', () => {
  const missing = FINDING_IDS.filter((id) => !hasSpecificGuidance(id));
  assert.deepEqual(missing, []);
  for (const id of FINDING_IDS) {
    const g = guidanceFor(finding(id));
    assert.ok(g.plainSummary.length > 10, id);
    assert.ok(g.howToFix.length >= 1 && g.howToFix.every((s) => s.length > 3), id);
    assert.ok(g.fixSnippet.code.length > 3 && g.fixSnippet.language, id);
  }
});

test('an unknown ID still gets all three parts, derived from its own remediation', () => {
  const g = guidanceFor(finding('headers/brand-new'));
  assert.deepEqual(g.howToFix, ['Do this first.', 'Then do that.']);
  assert.ok(g.fixSnippet.code);
});

test('the report sorts by severity, adds the area, and summarises in plain words', () => {
  const r = buildReport(result([finding('headers/ok', 'pass'), finding('ai/open-proxy', 'critical'), finding('headers/csp-missing', 'warning')]), new Date('2026-01-02T03:04:05Z'));
  assert.equal(r.schemaVersion, 1);
  assert.equal(r.scannedAt, '2026-01-02T03:04:05.000Z');
  assert.deepEqual(r.findings.map((f) => f.id), ['ai/open-proxy', 'headers/csp-missing', 'headers/ok']);
  assert.equal(r.verdict, 'fail');
  assert.deepEqual(r.counts, { critical: 1, warning: 1, info: 0, pass: 1 });
  assert.deepEqual(r.frameworksDetected, ['AI/LLM']);
  assert.match(r.plainSummary, /1 serious problem and 1 item worth fixing/);
  assert.match(r.plainSummary, /Start with: Title of ai\/open-proxy/);
  assert.ok(r.findings.every((f) => f.area && f.plainSummary && f.howToFix.length && f.fixSnippet.code), 'every finding carries all three parts');
  assert.equal(r.findings[0].area, 'Framework · AI/LLM');
});

test('verdicts: pass, attention, fail', () => {
  assert.equal(buildReport(result([finding('headers/ok', 'pass')])).verdict, 'pass');
  assert.equal(buildReport(result([finding('headers/csp-missing', 'warning')])).verdict, 'attention');
  assert.equal(buildReport(result([finding('secrets/openai-key', 'critical')])).verdict, 'fail');
  assert.match(buildReport(result([])).plainSummary, /Nothing serious/);
});

test('a scan that could not run still produces a report-shaped answer', () => {
  const r = scanFailureReport('https://x.example/', 'timed out');
  assert.equal(r.verdict, 'fail');
  assert.equal(r.findings[0].id, 'scan/failed');
  assert.ok(r.findings[0].howToFix.length);
});

test('SSRF guard: private, loopback, link-local, metadata and mapped addresses are refused', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '224.0.0.1', '::7f00:1', 'fec0::1', '2002:7f00:1::', '64:ff9b::a00:1', '2001:db8::1']) {
    assert.equal(isPrivateAddress(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '93.184.216.34', '2606:4700:4700::1111']) assert.equal(isPrivateAddress(ip), false, ip);
});

test('SSRF guard: a name must resolve only to public addresses', async () => {
  await assert.rejects(assertPublicUrl('http://127.0.0.1:3000/'), /private, loopback or link-local/);
  await assert.rejects(assertPublicUrl('http://[::1]/'), /private, loopback/);
  await assert.rejects(assertPublicUrl('https://rebind.example/', async () => ['93.184.216.34', '10.0.0.5']), /private/);
  await assert.rejects(assertPublicUrl('https://gone.example/', async () => { throw new Error('ENOTFOUND'); }), /could not be resolved/);
  await assertPublicUrl('https://ok.example/', async () => ['93.184.216.34']);
});

test('SSRF guard: guarded fetch reads public answers and refuses private ones, redirects included', async () => {
  const hits: string[] = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url ?? '');
    if (req.url === '/away') { res.writeHead(302, { location: 'http://127.0.0.1:' + port + '/inside' }); return void res.end(); }
    res.writeHead(200, { 'content-encoding': 'gzip', 'content-type': 'text/plain' });
    res.end(zlib.gzipSync('hello'));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  const send = guardedFetch({ resolve: async () => ['93.184.216.34'], dial: (a) => (a === '93.184.216.34' ? '127.0.0.1' : a) });
  try {
    const res = await send('http://public.test:' + port + '/');
    assert.equal(res.status, 200);
    assert.equal(await res.text(), 'hello');
    assert.equal((await send('http://public.test:' + port + '/away', { redirect: 'manual' })).status, 302);
    await assert.rejects(send('http://public.test:' + port + '/away'), /private, loopback/);
    await assert.rejects(send('http://127.0.0.1:' + port + '/direct'), /private, loopback/);
    assert.deepEqual(hits, ['/', '/away', '/away']);
  } finally { server.closeAllConnections(); server.close(); }
});
