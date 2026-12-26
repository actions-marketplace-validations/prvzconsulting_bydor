import { generateHtmlReport } from '../src/html-reporter';
import { renderReportMarkdown } from '../src/report';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { loadStorageState, resolveAuth } from '../src/auth';
import { runScan } from '../src/scanner';
import {
  buildJsonPayload, buildSlackPayload, buildTeamsPayload, parseNotifyOn, resolveWebhooks, scanFailureResult, sendNotifications,
} from '../src/webhook-reporter';
import type { ScanResult } from '../src/types';

const PASSWORD = 'Sup3r-Secret-Pw!';
const SESSION = 'sess_9f8e7d6c5b4a';
const config = { ignoreRules: [], ignorePatterns: [] };

async function listen(handler: http.RequestListener): Promise<{ base: string; close: () => void }> {
  const server = http.createServer(handler);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close: () => server.close() };
}

/** Login form at /login; /dashboard and /settings need the session cookie. The dashboard leaks it on purpose. */
function loginSite() {
  return listen((req, res) => {
    const html = (body: string) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(`<!doctype html><title>t</title>${body}`); };
    if (req.url === '/login' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const form = new URLSearchParams(body);
        const ok = form.get('email') === 'qa@example.test' && form.get('password') === PASSWORD;
        res.writeHead(302, ok ? { location: '/dashboard', 'set-cookie': `session=${SESSION}; Path=/` } : { location: '/login' });
        res.end();
      });
      return;
    }
    if (req.url === '/login') return html('<form style="display:none"><input type="email" name="email"><input type="password" name="signup"></form><form method="post" action="/login"><input name="username_hp" style="display:none"><input type="email" name="email"><input type="password" name="password"><button>Sign in</button></form>');
    if (!req.headers.cookie?.includes(`session=${SESSION}`)) { res.writeHead(302, { location: '/login' }); return res.end(); }
    if (req.url === '/admin') { res.writeHead(403); return res.end('no'); }
    if (req.url === '/dashboard') return html(`<a href="/settings">s</a><script>console.log("password: ${PASSWORD}", document.cookie)</script>`);
    if (req.url === '/settings') return html(`<h1>Settings</h1><script>console.error("sync failed for ${SESSION}")</script>`);
    res.writeHead(404); res.end();
  });
}

test('auth options are validated', () => {
  assert.equal(resolveAuth({}, {}), undefined);
  assert.equal(resolveAuth({}, { BYDOR_PASSWORD: 'x' }), undefined);
  assert.deepEqual(resolveAuth({ authState: 'a.json' }, {}), { storageStatePath: 'a.json' });
  assert.equal(resolveAuth({}, { BYDOR_LOGIN_URL: 'https://a.test/l', BYDOR_USERNAME: 'u', BYDOR_PASSWORD: 'p' })?.login?.username, 'u');
  assert.throws(() => resolveAuth({ loginUrl: 'https://a.test/l', username: 'u' }, {}), /all of/);
  assert.throws(() => resolveAuth({ authState: 'a.json', loginUrl: 'https://a.test/l' }, {}), /not both/);
});

test('storageState loading rejects bad files without quoting them', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-auth-'));
  const file = path.join(dir, 's.json');
  try {
    fs.writeFileSync(file, `{"cookies": ${SESSION}`);
    assert.throws(() => loadStorageState(file), (e: Error) => /not valid JSON/.test(e.message) && !e.message.includes('sess_'));
    fs.writeFileSync(file, '{"token":"x"}');
    assert.throws(() => loadStorageState(file), /storageState/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('form login reaches protected pages and never leaks credentials', async () => {
  const site = await loginSite();
  const logs: string[] = [];
  try {
    const auth = { login: { url: `${site.base}/login`, username: 'qa@example.test', password: PASSWORD } };
    const result = await runScan({ targetUrl: `${site.base}/dashboard`, extraHeaders: {}, config, auth, maxPages: 3, log: (m) => logs.push(m) });
    assert.deepEqual(result.pages.map((p) => new URL(p).pathname), ['/dashboard', '/settings']);
    assert.ok(result.findings.some((f) => f.id === 'secrets/console-leak'));
    const everything = JSON.stringify(result) + logs.join('\n');
    assert.ok(!everything.includes(PASSWORD), 'password leaked');
    assert.ok(!everything.includes(SESSION), 'session cookie leaked');

    await assert.rejects(
      runScan({ targetUrl: `${site.base}/dashboard`, extraHeaders: {}, config, auth: { login: { ...auth.login, password: 'Wrong-Pw-123' } } }),
      (e: Error) => /Login failed/.test(e.message) && !e.message.includes('Wrong-Pw-123'),
    );
  } finally {
    site.close();
  }
});

test('storageState grants access; an expired one fails instead of passing', async () => {
  const site = await loginSite();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-auth-'));
  const write = (value: string) => {
    const file = path.join(dir, 's.json');
    const cookie = { name: 'session', value, domain: '127.0.0.1', path: '/', expires: -1, httpOnly: false, secure: false, sameSite: 'Lax' };
    fs.writeFileSync(file, JSON.stringify({ cookies: [cookie], origins: [] }));
    return { storageStatePath: file };
  };
  try {
    const scanWith = (value: string) => runScan({ targetUrl: `${site.base}/settings`, extraHeaders: {}, config, auth: write(value) });
    const result = await scanWith(SESSION);
    assert.ok(!JSON.stringify(result).includes(SESSION));
    assert.ok(!result.findings.some((f) => f.id === 'layout/main-status'));
    assert.equal(result.signedIn, true);

    const refused = await runScan({ targetUrl: `${site.base}/admin`, extraHeaders: {}, config, auth: write(SESSION) });
    assert.equal(refused.findings.find((f) => f.id === 'layout/access-refused')?.severity, 'warning');
    assert.ok(!refused.findings.some((f) => f.severity === 'critical' && f.id === 'layout/main-status'));
    assert.match(renderReportMarkdown(refused, 'critical'), /Scanned signed in\./);
    assert.ok(generateHtmlReport(refused, refused.targetUrl, 'critical').includes('Scanned signed in'));
    assert.ok(!generateHtmlReport(passing, passing.targetUrl, 'critical').includes('Scanned signed in'));
    await assert.rejects(scanWith('expired-session-value'), /not accepted/);
  } finally {
    site.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const failing: ScanResult = {
  targetUrl: 'https://app.test/?token=abc123secretvalue',
  pages: ['https://app.test/', 'https://app.test/a'],
  ignoredCount: 0,
  durationMs: 1,
  findings: [
    { id: 'dom/url-to-sink', category: 'dom', severity: 'critical', title: 'XSS <!channel>', detail: 'd', remediation: 'r', routes: ['https://app.test/a'] },
    { id: 'headers/ok', category: 'headers', severity: 'pass', title: 'ok', detail: 'd', remediation: '—' },
  ],
};
const passing: ScanResult = { ...failing, findings: [failing.findings[1]] };

test('Slack Block Kit payload', () => {
  const p = buildSlackPayload(failing, 'critical', 'https://ci.test/run/1');
  const json = JSON.stringify(p);
  assert.equal((p.blocks[0] as { type: string }).type, 'header');
  assert.match(json, /FAIL/);
  assert.match(json, /XSS &lt;!channel&gt;/);
  assert.match(json, /<https:\/\/ci\.test\/run\/1\|View run>/);
  assert.ok(!json.includes('abc123secretvalue'));
});

test('Teams Adaptive Card payload', () => {
  const p = buildTeamsPayload(failing, 'critical', 'https://ci.test/run/1');
  assert.equal(p.type, 'message');
  assert.equal(p.attachments[0].contentType, 'application/vnd.microsoft.card.adaptive');
  const card = p.attachments[0].content;
  assert.deepEqual([card.type, card.version], ['AdaptiveCard', '1.4']);
  assert.ok(card.body.every((b) => b.type === 'TextBlock'));
  assert.equal(card.actions?.[0].url, 'https://ci.test/run/1');
  assert.ok(!JSON.stringify(p).includes('abc123secretvalue'));
});

test('generic JSON payload', () => {
  const p = buildJsonPayload(failing, 'critical');
  assert.deepEqual([p.verdict, p.pagesScanned, p.counts.critical, p.counts.pass, p.findings.length, p.runUrl], ['fail', 2, 1, 1, 1, null]);
});

test('notify-on gating, scan failures and webhook errors that hide the URL', async () => {
  const received: string[] = [];
  const hook = await listen((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => { received.push(body); res.writeHead(req.url!.includes('broken') ? 500 : 200); res.end(); });
  });
  try {
    const targets = { slack: `${hook.base}/s`, teams: `${hook.base}/t`, generic: `${hook.base}/j` };
    assert.equal(parseNotifyOn(''), 'fail');
    assert.throws(() => parseNotifyOn('never'));
    assert.deepEqual((await sendNotifications(passing, 'critical', targets, 'fail')).sent, []);
    assert.equal(received.length, 0);
    assert.equal((await sendNotifications(passing, 'critical', targets, 'all')).sent.length, 3);
    assert.equal((await sendNotifications(scanFailureResult('https://app.test/', 'ECONNREFUSED'), 'critical', targets, 'fail')).sent.length, 3);

    const bad = await sendNotifications(failing, 'critical', { slack: `${hook.base}/broken/T0P-SECRET`, teams: 'http://127.0.0.1:1/T0P-SECRET', generic: 'T0P-SECRET' }, 'fail');
    assert.equal(bad.errors.length, 3);
    assert.ok(!bad.errors.join().includes('T0P-SECRET'));
    assert.equal(resolveWebhooks({}, { BYDOR_SLACK_WEBHOOK: 'https://x.test' }).slack, 'https://x.test');
  } finally {
    hook.close();
  }
});
