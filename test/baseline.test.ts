import { baselineLines } from '../src/baseline-text';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { cleanPlace, compareWithBaseline, loadBaseline, parseBaseline, toBaseline } from '../src/baseline';
import { actionBaseline } from '../src/baseline-github';
import { generateHtmlReport } from '../src/html-reporter';
import { buildReportJson, renderReportMarkdown } from '../src/report';
import { evaluate, renderMarkdown } from '../src/reporter';
import { buildJsonPayload } from '../src/webhook-reporter';
import type { Finding, ScanResult, Severity } from '../src/types';

const HOST = 'https://pr-1.preview.example';
const finding = (id: string, severity: Severity, places: string[], pages = [`${HOST}/`], check = 'secrets'): Finding => ({
  id, category: id.split('/')[0] as Finding['category'], severity, title: `Title of ${id}`, detail: places.join('\n'), remediation: 'Fix it.', check,
  routes: pages, items: places.map((what) => ({ what, pages })),
});
const scanOf = (findings: Finding[], host = HOST, pages = [`${host}/`], extra: Partial<ScanResult> = {}): ScanResult =>
  ({ targetUrl: `${host}/`, pages, findings, ignoredCount: 0, durationMs: 1, checksRun: ['secrets', 'headers', 'layout', 'wcag'], screens: ['desktop', 'mobile'], ...extra });
const states = (r: ScanResult) => r.baseline!.entries.map((e) => `${e.rule}:${e.state}:${e.places}`).sort();
const key = finding('secrets/openai-key', 'critical', [`\`openai\` in ${HOST}/app-DiwrgTda.js`]);

test('baseline: the file holds rule, severity, page path and hashes, and nothing from the site', () => {
  const file = toBaseline(scanOf([key, finding('headers/csp-missing', 'warning', ['No CSP'], [`${HOST}/`], 'headers'), finding('dom/ok', 'pass', ['fine']), finding('headers/x', 'info', ['doubt'])]), new Date('2026-12-26T10:00:00Z'));
  assert.equal(file.savedAt, '2026-12-26');
  assert.deepEqual(file.known.map((e) => [e.rule, e.severity, e.page, e.places.length]), [['headers/csp-missing', 'warning', '*', 1], ['secrets/openai-key', 'critical', '/', 1]]);
  const text = JSON.stringify(file);
  for (const absent of ['preview.example', 'app-', 'openai`', 'No CSP']) assert.ok(!text.includes(absent), absent);
  assert.deepEqual(parseBaseline(text), file);
});

test('baseline: a new preview host and a rebuilt file name are not new problems', () => {
  const base = toBaseline(scanOf([key]));
  const host = 'https://pr-2.preview.example';
  const again = compareWithBaseline(scanOf([finding('secrets/openai-key', 'critical', [`\`openai\` in ${host}/app-Qm3xYz9a.js`], [`${host}/`])], host), base);
  assert.equal(again.findings[0].baseline, 'known');
  assert.equal(evaluate(again.findings, 'critical').failed, false);
  assert.equal(evaluate(again.findings, 'critical').failedOnMerits, true);
  assert.deepEqual(states(again), ['secrets/openai-key:still-present:1']);
});

test('baseline: an API finding reads the same whether the run loaded one page or several', () => {
  // With several pages the merge step writes "this page" where a single page quotes the address.
  const api = (what: string, urls: string[]) => finding('api/cache-or-nosniff', 'warning', [what], urls, 'api-qa');
  const one = [`${HOST}/api/chat`], two = [`${HOST}/api/chat`, `${HOST}/api/me`];
  for (const [urls, single, several] of [[one, `Missing on: ${one[0]}`, 'Missing on: this page'], [two, `Missing on: ${two.join(', ')}`, 'Missing on: this page, this page']] as const) {
    for (const [saved, now] of [[single, several], [several, single]]) {
      const again = compareWithBaseline(scanOf([api(now, [...urls])]), toBaseline(scanOf([api(saved, [...urls])])));
      assert.equal(again.findings[0].baseline, 'known', `${saved} -> ${now}`);
    }
  }
  const moved = compareWithBaseline(scanOf([api(`Missing on: ${HOST}/api/other`, one)]), toBaseline(scanOf([api(`Missing on: ${one[0]}`, one)])));
  assert.equal(moved.findings[0].baseline, 'new', 'an address that is not its own still counts');
});

test('baseline: an extra place, a swapped place, a new rule and a worse severity are new', () => {
  const base = toBaseline(scanOf([finding('secrets/openai-key', 'critical', ['a in /one.js'])]));
  const extra = compareWithBaseline(scanOf([finding('secrets/openai-key', 'critical', ['a in /one.js', 'b in /two.js'])]), base);
  assert.equal(extra.findings[0].baseline, 'new');
  assert.deepEqual(extra.findings[0].newPlaces, ['b in /two.js']);
  assert.equal(evaluate(extra.findings, 'critical').failed, true);
  const swapped = compareWithBaseline(scanOf([finding('secrets/openai-key', 'critical', ['b in /two.js'])]), base);
  assert.equal(swapped.findings[0].baseline, 'new');
  assert.deepEqual(states(swapped), ['secrets/openai-key:not-found:1']);
  assert.equal(compareWithBaseline(scanOf([finding('secrets/github-token', 'critical', ['a in /one.js'])]), base).findings[0].baseline, 'new');
  const warned = toBaseline(scanOf([finding('secrets/openai-key', 'warning', ['a in /one.js'])]));
  assert.equal(compareWithBaseline(scanOf([finding('secrets/openai-key', 'critical', ['a in /one.js'])]), warned).findings[0].baseline, 'new');
});

test('baseline: fail-on decides which new findings fail', () => {
  const base = toBaseline(scanOf([key]));
  const r = compareWithBaseline(scanOf([key, finding('headers/csp-missing', 'warning', ['No CSP'], [`${HOST}/`], 'headers')]), base);
  assert.equal(evaluate(r.findings, 'critical').failed, false);
  assert.equal(evaluate(r.findings, 'warning').failed, true);
  assert.equal(evaluate(r.findings, 'none').failed, false);
});

test('baseline: a page it never scanned may share a known problem, a page it did scan may not', () => {
  const on = (page: string) => finding('a11y/wcag-violation', 'warning', ['footer link has low contrast'], [`${HOST}${page}`], 'wcag');
  const base = toBaseline(scanOf([on('/')], HOST, [`${HOST}/`, `${HOST}/clean`]));
  assert.equal(compareWithBaseline(scanOf([on('/unseen')], HOST, [`${HOST}/unseen`]), base).findings[0].baseline, 'known');
  assert.equal(compareWithBaseline(scanOf([on('/clean')], HOST, [`${HOST}/clean`]), base).findings[0].baseline, 'new');
});

test('baseline: site-wide problems are matched whatever pages a crawl picked', () => {
  const csp = (page: string) => finding('headers/csp-missing', 'warning', ['No CSP'], [`${HOST}${page}`], 'headers');
  const r = compareWithBaseline(scanOf([csp('/b')], HOST, [`${HOST}/b`]), toBaseline(scanOf([csp('/a')], HOST, [`${HOST}/a`, `${HOST}/b`])));
  assert.equal(r.findings[0].baseline, 'known');
});

test('baseline: an API problem is not gone while an earlier page was not loaded again', () => {
  const pages = [`${HOST}/`, `${HOST}/two`];
  const base = toBaseline(scanOf([finding('api/cache-or-nosniff', 'warning', ['Missing on: x'], [`${HOST}/api/a`], 'api-qa'),
    finding('cors/wildcard', 'warning', ['any origin'], [`${HOST}/api/a`], 'cors'), finding('headers/csp-missing', 'warning', ['No CSP'], [`${HOST}/`], 'headers')], HOST, pages));
  const ran = { checksRun: ['headers', 'layout', 'cors', 'api-qa'] };
  const fewer = compareWithBaseline(scanOf([], HOST, [`${HOST}/`], ran), base);
  assert.deepEqual(states(fewer), ['api/cache-or-nosniff:not-rechecked:1', 'cors/wildcard:not-rechecked:1', 'headers/csp-missing:not-found:1']);
  const all = ['api/cache-or-nosniff:not-found:1', 'cors/wildcard:not-found:1', 'headers/csp-missing:not-found:1'];
  assert.deepEqual(states(compareWithBaseline(scanOf([], HOST, [...pages, `${HOST}/new`], ran), base)), all);
  const refused = compareWithBaseline(scanOf([finding('layout/access-refused', 'warning', ['403'], [`${HOST}/two`], 'layout')], HOST, pages, ran), base);
  assert.ok(states(refused).includes('api/cache-or-nosniff:not-rechecked:1'));
});

test('baseline: a run with other pages says it does not match', () => {
  const api = finding('api/cache-or-nosniff', 'warning', ['Missing on: x'], [`${HOST}/api/a`], 'api-qa');
  const base = toBaseline(scanOf([], HOST, [`${HOST}/`, `${HOST}/two`]));
  const said = (pages: string[], findings: Finding[] = []) => baselineLines(compareWithBaseline(scanOf(findings, HOST, pages), base)).find((l) => l.includes('does not match'));
  assert.equal(said([`${HOST}/`, `${HOST}/two`]), undefined);
  assert.equal(said([`${HOST}/`]), "This run does not match the baseline's pages: 1 page in it was not loaded now.");
  assert.equal(said([`${HOST}/`, `${HOST}/two`, `${HOST}/a`, `${HOST}/b`], [api]),
    "This run does not match the baseline's pages: 2 pages loaded now are not in it. A problem marked new may have been there before.");
});

test('baseline: gone is only said for what was looked at again', () => {
  const two = `${HOST}/two`;
  const base = toBaseline(scanOf([finding('secrets/openai-key', 'critical', ['a in /one.js'], [two]), finding('a11y/wcag-violation', 'warning', ['low contrast'], [`${HOST}/`], 'wcag'),
    finding('headers/csp-missing', 'warning', ['No CSP'], [`${HOST}/`], 'headers')], HOST, [`${HOST}/`, two]));
  const gone = compareWithBaseline(scanOf([], HOST, [`${HOST}/`], { checksRun: ['secrets', 'headers'] }), base);
  assert.deepEqual(states(gone), ['a11y/wcag-violation:not-rechecked:1', 'headers/csp-missing:not-found:1', 'secrets/openai-key:not-rechecked:1']);
  const hidden = compareWithBaseline(scanOf([], HOST, [`${HOST}/`, two], { suppressed: [finding('headers/csp-missing', 'warning', ['No CSP'], [`${HOST}/`], 'headers')] }), base);
  assert.ok(states(hidden).includes('headers/csp-missing:still-present:1'), 'an allowlisted finding is not gone');
  const refused = compareWithBaseline(scanOf([finding('layout/access-refused', 'warning', ['403'], [two], 'layout')], HOST, [`${HOST}/`, two]), base);
  assert.ok(states(refused).includes('secrets/openai-key:not-rechecked:1'), 'a refused page was not looked at');
});

test('baseline: a person\'s statement is printed only where Bydor did not look', () => {
  const base = toBaseline(scanOf([finding('secrets/openai-key', 'critical', ['a in /one.js'], [`${HOST}/two`]), key], HOST, [`${HOST}/`, `${HOST}/two`]));
  const r = compareWithBaseline(scanOf([key]), base, 'Sam <b>', new Date('2026-12-27T00:00:00Z'));
  assert.deepEqual(r.baseline!.confirmed, { by: 'Sam <b>', date: '2026-12-27' });
  const said = 'states this is fixed (2026-12-27). Not verified by Bydor.';
  const html = generateHtmlReport(r, r.targetUrl, 'critical', { certificate: {} });
  assert.ok(html.includes(`Sam &lt;b&gt; ${said}`) && !html.includes('Sam <b>'), 'escaped in HTML');
  for (const out of [html, renderMarkdown(r, 'critical'), renderReportMarkdown(r, 'critical')]) {
    assert.equal(out.split('Not verified by Bydor').length - 1 >= 1, true);
    assert.ok(out.includes('1 known critical still present'));
    assert.ok(!/Still present[^|\n<]*states this is fixed/.test(out), 'never against a problem still present');
  }
});

test('baseline: the certificate judges the run on its own, the gate judges what is new', () => {
  const r = compareWithBaseline(scanOf([key]), toBaseline(scanOf([key])));
  const html = generateHtmlReport(r, r.targetUrl, 'critical', { certificate: {} });
  assert.ok(html.includes('<b>Blocked</b><span>This run is not signed off: known problems remain.</span>'), 'certificate');
  assert.ok(html.includes('<b>Passed</b><span>Nothing new blocks it, but known problems remain.</span>'), 'gate');
  assert.match(renderMarkdown(r, 'critical'), /PASS \(no new problems; known ones remain\)/);
  assert.equal(buildReportJson(r, 'critical').verdict, 'FAIL');
  assert.equal(buildReportJson(r, 'critical').baseline!.known, 1);
  assert.equal(buildJsonPayload(r, 'critical').verdict, 'pass');
});

test('baseline: a missing or damaged file means every finding counts', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-baseline-'));
  try {
    assert.match(loadBaseline(path.join(dir, 'none.json')).warning!, /not found/);
    const good = JSON.stringify(toBaseline(scanOf([key])));
    for (const bad of ['{', '{}', 'null', good.replace('"version":1', '"version":2'), good.replace('secrets/openai-key', '<script>'), good.replace(/"places":\["[0-9a-f]+"\]/, '"places":"all"')]) {
      const file = path.join(dir, 'b.json');
      fs.writeFileSync(file, bad);
      const loaded = loadBaseline(file);
      assert.equal(loaded.baseline, undefined, bad);
      assert.match(loaded.warning!, /Every finding counts/);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('baseline: on a pull request it is read from the target branch, never from the pull request', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-baseline-'));
  try {
    const own = JSON.stringify(toBaseline(scanOf([key])));
    fs.writeFileSync(path.join(dir, 'b.json'), own);
    const file = path.join(dir, 'b.json');
    const asked: string[] = [];
    const pr = { payload: { pull_request: { base: { ref: 'main' } } } };
    const found = await actionBaseline(file, pr, async (p, ref) => { asked.push(`${p}@${ref}`); return own; }, dir);
    assert.ok(found.baseline);
    assert.deepEqual(asked, ['b.json@main']);
    const missing = await actionBaseline(file, pr, async () => { throw Object.assign(new Error('Not Found'), { status: 404 }); }, dir);
    assert.equal(missing.baseline, undefined);
    assert.match(missing.warning!, /not on the target branch yet/);
    const push = await actionBaseline(file, { payload: {} }, async () => { throw new Error('not asked'); }, dir);
    assert.ok(push.baseline);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('baseline: build hashes, generated class names and measurements do not change a place', () => {
  const same = (a: string, b: string) => assert.equal(cleanPlace(a, [], []), cleanPlace(b, [], []), `${a} / ${b}`);
  same('/assets/index-DiwrgTda.js — 120 KB', '/assets/index-b7Kq0pLm.js — 133 KB');
  same('/_next/static/V1aBcD/_buildManifest.js', '/_next/static/zz9XyQ/_buildManifest.js');
  same('div.css-1a2b3c > a', 'div.css-9z8y7x > a');
  assert.notEqual(cleanPlace('/js/order-controller.js', [], []), cleanPlace('/js/admin-controller.js', [], []));
  assert.notEqual(cleanPlace('500 GET /api/a', [], []), cleanPlace('502 GET /api/a', [], []));
});
