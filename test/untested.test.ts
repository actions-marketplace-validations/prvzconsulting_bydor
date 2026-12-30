import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { buildReport } from '../src/api';
import { generateHtmlReport } from '../src/html-reporter';
import { renderReportMarkdown } from '../src/report';
import { renderMarkdown } from '../src/reporter';
import { runScan } from '../src/scanner';
import type { ScanResult } from '../src/types';
import { NOT_TESTED_NOTE, pageControls, untestedPages, untestedText } from '../src/untested';

const result = (notClicked: ScanResult['notClicked'], pages = ['http://a.test/']): ScanResult =>
  ({ targetUrl: 'http://a.test/', pages, findings: [], ignoredCount: 0, durationMs: 1, notClicked });

test('a control counts as often as the screen that shows it most, and no email is kept', () => {
  const page = pageControls([{ buttons: ['Pay', 'Add', 'Add', ''], forms: ['Finance'] }, { buttons: ['Pay', 'Delete bob@example.test', 'x'.repeat(90)], forms: [] }], (s) => s);
  assert.deepEqual(page.buttons, ['“Pay”', '“Add” ×2', 'unnamed', '“Delete [email]”', `“${'x'.repeat(60)}…”`]);
  assert.equal(untestedText(page), `Buttons (6): ${page.buttons.join(', ')}. Forms (1): “Finance”.`);
});

test('what every page shares is named once', () => {
  const pages = ['http://a.test/', 'http://a.test/pay'];
  const rows = untestedPages(result([{ page: pages[0], buttons: ['“Menu”'], forms: [] }, { page: pages[1], buttons: ['“Menu”', '“Pay”'], forms: [] }], pages), (u) => new URL(u).pathname);
  assert.deepEqual(rows.map((r) => [r.where, r.buttons]), [['Every page', ['“Menu”']], ['/pay', ['“Pay”']]]);
});

test('every report names them and says why; with none there is no section', () => {
  const r = result([{ page: 'http://a.test/', buttons: ['“Pay”', '“<b>@team</b>”'], forms: ['“Finance”'] }]);
  const comment = renderMarkdown(r, 'critical');
  for (const out of [comment, renderReportMarkdown(r, 'critical'), generateHtmlReport(r, r.targetUrl, 'critical')]) {
    assert.match(out, /Not tested: buttons and forms/);
    assert.match(out, /Pay/);
    assert.match(out, /Finance/);
    assert.doesNotMatch(out, /<b>@team/);
  }
  assert.ok(comment.includes(NOT_TESTED_NOTE));
  assert.deepEqual(buildReport(r).notClicked, r.notClicked);
  assert.doesNotMatch(renderMarkdown(result(undefined), 'critical') + generateHtmlReport(result(undefined), 'http://a.test/', 'critical'), /Not tested: buttons/);
});

test('e2e: visible buttons and forms are listed, and nothing is clicked or sent', async () => {
  const methods: string[] = [];
  const server = http.createServer((req, res) => {
    methods.push(`${req.method} ${req.url}`);
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<!doctype html><html lang="en"><title>Pay</title><h1>Checkout</h1>
<form aria-label="Finance" action="/charge" method="post"><input name="card"><button>Pay</button><button type="button" onclick="fetch('/declined')">Decline</button></form>
<button style="display:none">Hidden</button><a href="#" role="button">Help</a><a href="/terms" role="button">Terms</a>
<div id="host"></div><script>document.getElementById('host').attachShadow({ mode: 'open' }).innerHTML = '<button>Inside shadow</button>';</script></html>`);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  try {
    const scanned = await runScan({ targetUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, extraHeaders: {}, config: { ignoreRules: [], ignorePatterns: [] }, fast: true });
    const [page] = scanned.notClicked!;
    assert.deepEqual([...page.buttons].sort(), ['“Decline”', '“Help”', '“Inside shadow”', '“Pay”']);
    assert.deepEqual(page.forms, ['“Finance”']);
    assert.deepEqual(methods.filter((m) => !m.startsWith('GET ') || /charge|declined/.test(m)), []);
  } finally {
    server.close();
  }
});

test('controls are named once with their pages, and look-alikes are one entry with their number', () => {
  const pages = ['/', '/a', '/b', '/c', '/d'].map((p) => `http://a.test${p}`);
  const cookie = ['“[ ACCEPT ]”', '“[ DECLINE ]”'];
  const votes = ['“Upvote one” ×2', '“Upvote two”', '“Upvote three”', '“Upvote four”'];
  const rows = untestedPages(result(pages.map((page, i) => ({ page, buttons: i === 0 ? [...votes, '“Sell one”'] : cookie, forms: [] })), pages), (u) => new URL(u).pathname);
  assert.deepEqual(rows.map((r) => [r.where, r.buttons]), [['4 pages: /a, /b, /c and 1 more', cookie], ['/', ['“Upvote …” ×5', '“Sell one”']]]);
  assert.match(untestedText(rows[1]), /^Buttons \(6\)/);
});
