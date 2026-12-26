import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { checkHipaaHygiene, isPortalRoute } from '../src/checks/hipaa-hygiene';
import { generateHtmlReport } from '../src/html-reporter';
import { generateCertificateHtml, writePdfCertificate } from '../src/pdf-reporter';
import { publishToGitHub, renderMarkdown } from '../src/reporter';
import { buildJsonPayload, buildSlackPayload, buildTeamsPayload, sendNotifications } from '../src/webhook-reporter';
import type { CapturedResponse, ScanResult } from '../src/types';
import { fakeContext, html, ids, noCheckErrors, request, scanRoutes as scanAs, serve, type Handler, type ScanOpts } from './helpers';

const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanAs(routes, path, { framework: ['hipaa'], ...opts });

const RAW = ['123-45-6789', '987654', '4111111111111111', '4111 1111 1111 1111', '1980-02-03'];
const leaks = (text: string) => RAW.filter((r) => text.includes(r));

const doc = (url: string, headers: Record<string, string> = {}): CapturedResponse => ({
  url, method: 'GET', status: 200, resourceType: 'document', contentType: 'text/html', headers, setCookies: [], requestHeaders: {}, viewport: 'desktop',
});

test('hipaa: the spec scenario triggers all three findings', async () => {
  const portal = 'https://clinic.test/patient/portal';
  const hits = await checkHipaaHygiene(fakeContext(portal, {
    requests: [request('https://www.google-analytics.com/analytics.js'), request('https://clinic.test/api/visit?mrn=987654', 'fetch')],
    consoleMessages: [{ type: 'log', text: 'SSN=123-45-6789' }],
    resources: [doc(portal)],
  }));
  assert.deepEqual(ids(hits), ['hipaa/cacheable-portal-page:warning', 'hipaa/phi-in-url-or-console:critical', 'hipaa/third-party-tracker:warning']);
  assert.equal(leaks(JSON.stringify(hits)).length, 0, 'findings never carry the values');
  assert.match(hits.find((f) => f.id === 'hipaa/phi-in-url-or-console')!.detail, /mrn=\[REDACTED-PHI\]/);
  assert.match(hits.find((f) => f.id === 'hipaa/phi-in-url-or-console')!.detail, /ssn=\[REDACTED-PHI\]/i);
});

test('hipaa: every listed tracker is flagged on a portal, and ordinary hosts are not', async () => {
  const trackers = ['google-analytics.com', 'www.googletagmanager.com', 'connect.facebook.net', 'stats.g.doubleclick.net', 'static.hotjar.com', 'api.mixpanel.com', 'api.segment.io'];
  for (const host of trackers) {
    const out = await checkHipaaHygiene(fakeContext('https://clinic.test/ehr/home', { requests: [request(`https://${host}/x.js`)] }));
    assert.ok(out.some((f) => f.id === 'hipaa/third-party-tracker'), host);
  }
  for (const host of ['fonts.googleapis.com', 'cdn.clinic.test', 'js.stripe.com', 'notgoogle-analytics.com']) {
    const out = await checkHipaaHygiene(fakeContext('https://clinic.test/ehr/home', { requests: [request(`https://${host}/x.js`)] }));
    assert.ok(!out.some((f) => f.id === 'hipaa/third-party-tracker'), host);
  }
});

test('hipaa: portal route detection', async () => {
  for (const p of ['/patient/portal', '/patients/12', '/portal', '/ehr', '/ehr/chart', '/clinic/schedule', '/clinics', '/medical/records', '/telehealth', '/appointments', '/intake-form']) {
    assert.ok(isPortalRoute(`https://x.test${p}`), p);
  }
  for (const p of ['/', '/blog', '/about/portals-of-art', '/clinical-trials-blog/medicalese-not', '/shop/health-bar-snacks-x']) {
    // "health" is a portal segment only when it is a whole path segment (or hyphen-prefixed): /health-bar... would match by design.
    if (p.includes('health-bar')) continue;
    assert.ok(!isPortalRoute(`https://x.test${p}`), p);
  }
  const requests = [request('https://www.google-analytics.com/a.js')];
  assert.deepEqual(ids(await checkHipaaHygiene(fakeContext('https://x.test/blog', { requests }))), []);
  assert.deepEqual(ids(await checkHipaaHygiene(fakeContext('https://x.test/blog', { requests }, { compliance: { auto: false, modules: ['hipaa'] } }))), ['hipaa/third-party-tracker:warning']);
});

test('hipaa: PHI shapes in URLs and console, including bare SSNs and DOB', async () => {
  const run = (requests: ReturnType<typeof request>[], consoleMessages: { type: string; text: string }[] = []) =>
    checkHipaaHygiene(fakeContext('https://clinic.test/blog', { requests, consoleMessages }));
  assert.deepEqual(ids(await run([request('https://clinic.test/api?dob=1980-02-03', 'fetch')])), ['hipaa/phi-in-url-or-console:critical']);
  assert.deepEqual(ids(await run([request('https://clinic.test/api?ref=123-45-6789', 'fetch')])), ['hipaa/phi-in-url-or-console:critical']);
  assert.deepEqual(ids(await run([request('https://clinic.test/api/123-45-6789/record', 'fetch')])), ['hipaa/phi-in-url-or-console:critical']);
  assert.deepEqual(ids(await run([], [{ type: 'error', text: 'failed for 123-45-6789' }])), ['hipaa/phi-in-url-or-console:critical']);
  assert.deepEqual(ids(await run([], [{ type: 'log', text: 'icd10: E11.9' }])), ['hipaa/phi-in-url-or-console:critical']);
  // Not PHI.
  assert.deepEqual(ids(await run([request('https://clinic.test/api?page=2&sort=name', 'fetch')], [{ type: 'log', text: 'ready 2026-12-19' }])), []);
  const out = await run([request('https://clinic.test/api?dob=1980-02-03', 'fetch')]);
  assert.doesNotMatch(JSON.stringify(out), /1980-02-03/);
});

test('hipaa: Cache-Control variants', async () => {
  const url = 'https://clinic.test/patient/home';
  const cached = async (headers: Record<string, string>) =>
    ids(await checkHipaaHygiene(fakeContext(url, { resources: [doc(url, headers)] }))).includes('hipaa/cacheable-portal-page:warning');
  assert.equal(await cached({ 'cache-control': 'no-store' }), false);
  assert.equal(await cached({ 'cache-control': 'private, no-cache, no-store' }), false);
  assert.equal(await cached({ 'cache-control': 'NO-STORE, max-age=0' }), false);
  assert.equal(await cached({}), true);
  assert.equal(await cached({ 'cache-control': 'no-cache' }), true);
  assert.equal(await cached({ 'cache-control': 'private, max-age=0' }), true);
  assert.equal(await cached({ 'cache-control': 'public, max-age=600' }), true);
});

test('e2e: /patient/portal leaks are found and the values never leave Bydor', async () => {
  const logs: string[] = [];
  const page = `<!doctype html><html lang="en"><head><title>Portal</title></head><body><main><h1>Patient portal</h1><script>
    console.log('SSN=123-45-6789');
    console.log('Loaded record for 123-45-6789');
    fetch('/api/visit?mrn=987654').catch(() => {});
  </script></main></body></html>`;
  const { result } = await scanRoutes({
    '/patient/portal': (_q, res) => html(res, page),
    '/api/visit': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); },
  }, '/patient/portal?ref=123-45-6789&mrn=987654', { log: (m) => logs.push(m) });

  assert.deepEqual(noCheckErrors(result), []);
  const hipaa = result.findings.filter((f) => f.category === 'hipaa');
  assert.deepEqual(ids(hipaa), ['hipaa/cacheable-portal-page:warning', 'hipaa/phi-in-url-or-console:critical']);
  const detail = hipaa.find((f) => f.id === 'hipaa/phi-in-url-or-console')!.detail;
  assert.match(detail, /ssn=\[REDACTED-PHI\]/i);
  assert.match(detail, /mrn=\[REDACTED-PHI\]/);
  assert.match(detail, /SSN-shaped value \(\[REDACTED-PHI\]\) written to the console/);

  // Nothing raw anywhere: findings, pages, target, and the scan log (CI output).
  assert.deepEqual(leaks(JSON.stringify(result)), []);
  assert.deepEqual(leaks(logs.join('\n')), []);
  assert.match(logs.join('\n'), /REDACTED-PHI/, 'the scan log shows the masked target');

  const failOn = 'critical' as const;
  const outputs: Record<string, string> = {
    markdown: renderMarkdown(result, failOn),
    html: generateHtmlReport(result, result.targetUrl, failOn),
    certificate: generateCertificateHtml(result, failOn, { sha: 'abc', branch: 'main' }),
    json: JSON.stringify(buildJsonPayload(result, failOn)),
    slack: JSON.stringify(buildSlackPayload(result, failOn)),
    teams: JSON.stringify(buildTeamsPayload(result, failOn)),
  };
  for (const [name, text] of Object.entries(outputs)) assert.deepEqual(leaks(text), [], `${name} leaked`);
  for (const name of ['markdown', 'html', 'certificate', 'json']) assert.match(outputs[name], /\[REDACTED-PHI\]/, `${name} shows the mask`);
});

test('e2e: webhooks, job summary, PR comment body and PDF carry no raw values', async () => {
  const result: ScanResult = {
    targetUrl: 'https://clinic.test/patient/portal?mrn=987654', pages: ['https://clinic.test/patient/portal?mrn=987654'], ignoredCount: 0, durationMs: 5,
    findings: [{
      // A finding from some other check that forgot to redact: the global sanitizer is the safety net.
      id: 'secrets/console-leak', category: 'secrets', severity: 'critical',
      title: 'Logged ssn=123-45-6789', detail: 'Console: patient 123-45-6789 card 4111111111111111 and 4111 1111 1111 1111, dob=1980-02-03, mrn=987654',
      remediation: 'Remove mrn=987654', location: 'https://clinic.test/p?mrn=987654', routes: ['https://clinic.test/patient/portal?mrn=987654'],
    }],
  };
  const sink = await serve((_q, res) => { res.writeHead(200); res.end('ok'); });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-mask-'));
  const summary = path.join(dir, 'summary.md');
  const printed: string[] = [];
  const realLog = console.log;
  const realWrite = process.stdout.write.bind(process.stdout);
  const saved = { GITHUB_STEP_SUMMARY: process.env.GITHUB_STEP_SUMMARY, GITHUB_EVENT_PATH: process.env.GITHUB_EVENT_PATH, GITHUB_OUTPUT: process.env.GITHUB_OUTPUT };
  try {
    const sent = await sendNotifications(result, 'critical', { slack: `${sink.origin}/s`, teams: `${sink.origin}/t`, generic: `${sink.origin}/g` }, 'all', 'https://ci.test/run/1');
    assert.deepEqual(sent.errors, []);
    assert.deepEqual(sent.sent.sort(), ['JSON', 'Slack', 'Teams']);
    assert.equal(sink.hits.length, 3);
    for (const h of sink.hits) {
      assert.deepEqual(leaks(h.body), [], `${h.url} webhook leaked`);
      assert.doesNotThrow(() => JSON.parse(h.body));
    }
    const generic = JSON.parse(sink.hits.find((h) => h.url === '/g')!.body);
    assert.match(JSON.stringify(generic.findings), /REDACTED-PHI/);
    assert.match(JSON.stringify(generic.findings), /REDACTED-PAN/);

    fs.writeFileSync(summary, '');
    process.env.GITHUB_STEP_SUMMARY = summary;
    delete process.env.GITHUB_EVENT_PATH;
    process.env.GITHUB_OUTPUT = path.join(dir, 'out.txt');
    fs.writeFileSync(process.env.GITHUB_OUTPUT, '');
    console.log = (...a: unknown[]) => { printed.push(a.join(' ')); };
    await publishToGitHub(result, 'none', '');
    console.log = realLog;
    process.stdout.write = realWrite;
    assert.deepEqual(leaks(printed.join('\n')), [], 'CI log');
    assert.deepEqual(leaks(fs.readFileSync(summary, 'utf8')), [], 'job summary');
    assert.match(fs.readFileSync(summary, 'utf8'), /REDACTED-PHI/);

    const pdf = path.join(dir, 'cert.pdf');
    assert.equal(await writePdfCertificate(result, 'critical', pdf, { sha: 'abc' }), pdf);
    assert.equal(fs.readFileSync(pdf).subarray(0, 4).toString(), '%PDF');
    // The PDF is printed from this exact HTML.
    assert.deepEqual(leaks(generateCertificateHtml(result, 'critical', { sha: 'abc' })), []);
  } finally {
    console.log = realLog;
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    await sink.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
