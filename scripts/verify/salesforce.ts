/**
 * npm run verify:salesforce [-- --scenario a,b] [-- --json file]
 *
 * Boots local Aura and Lightning Web Runtime harnesses that reproduce the wire formats captured from a real Developer Edition
 * org (plain Apex rows with __c fields, ApexAction.execute envelopes with no `while(1);`, `/webruntime/api/apex/execute`,
 * the platform's default CSP and cookies, a metrics beacon that never completes), runs the real scanner and asserts every
 * Salesforce finding. No Salesforce org, account or internet access is needed. All values are fake.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { ServerResponse } from 'node:http';
import { checkHipaaHygiene } from '../../src/checks/hipaa-hygiene';
import { checkSalesforceHygiene, idChecksum } from '../../src/checks/salesforce-hygiene';
import { generateHtmlReport } from '../../src/html-reporter';
import { renderMarkdown } from '../../src/reporter';
import { buildJsonPayload } from '../../src/webhook-reporter';
import type { ScanResult } from '../../src/types';
import { fakeContext, html, request } from '../../test/helpers';
import { main, runSuite, scan, scanRoutes, serve, tempDir, type Handler, type Recorder, type Scenario, suiteFrameworks } from './lib';

suiteFrameworks('salesforce', 'wcag');

const id18 = (id15: string) => id15 + idChecksum(id15);
const ROW_IDS = ['a015000000AbCdE', 'a015000000AbCdF', 'a015000000AbCdG'].map(id18);
const ROWS = ROW_IDS.map((Id, i) => ({ Id, Name: `Fake ${i + 1}`, Email__c: `fake${i + 1}@example.invalid` }));
const GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';
const STACK = 'Class.BydorProbe.boom: line 11, column 1';
const DEFAULT_CSP = "frame-ancestors 'self'; report-uri /_/commcsp?disposition=enforce";
const COOKIES = ['CookieConsentPolicy=0:1; Path=/; Secure; SameSite=None; Max-Age=31536000', 'LSKey-c$CookieConsentPolicy=0; Path=/; Secure; SameSite=None; Max-Age=31536000'];

const json = (res: ServerResponse, body: unknown, status = 200, headers: Record<string, string> = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-cache,must-revalidate,max-age=0,no-store,private', ...headers });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const js = (res: ServerResponse, body: string) => { res.writeHead(200, { 'content-type': 'application/javascript' }); res.end(body); };
const sf = (r: ScanResult) => r.findings.filter((f) => f.category === 'salesforce');
const everything = (r: ScanResult) => JSON.stringify(r.findings) + renderMarkdown(r, 'critical') + generateHtmlReport(r, r.targetUrl, 'critical') + JSON.stringify(buildJsonPayload(r, 'critical'));
const secretsAbsent = (rec: Recorder, r: ScanResult, label: string) => {
  const out = everything(r);
  for (const v of [ROWS[0].Email__c, ROWS[1].Email__c, ROW_IDS[0], ROW_IDS[1], 'Fake 1', 'hunter2']) rec.excludes(`${label}: "${v.slice(0, 12)}…" is never in a finding or report`, out, v, ['feature:redaction']);
};

// ── Real-shape LWR site ──────────────────────────────────────────────────────────────────────────────────────

function lwr(over: { csp?: string; rows?: object[] } = {}): Record<string, Handler> {
  const rows = over.rows ?? ROWS;
  return {
    '/BydorLWR/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Home</title><script>window.LWR = { define: function () {} };</script>
      <script src="/BydorLWR/webruntime/view/h1/prod/en-US/home_view"></script></head><body><main><h1>Home</h1><div id="host"></div></main>
      <script>
        fetch('/BydorLWR/webruntime/log/metrics?o11y=1', { method: 'POST', body: 'x', headers: { 'x-fixture-page': '1' } });
        const post = (m) => fetch('/BydorLWR/webruntime/api/apex/execute?language=en-US&asGuest=true&htmlEncode=false', { method: 'POST', headers: { 'x-fixture-page': '1' }, body: JSON.stringify({ namespace: '', classname: '@udd/01p5000000AbCdE', method: m, isContinuation: false, cacheable: false }) });
        post('getRows').then((r) => r.json()).then(() => {
          const el = document.createElement('c-bydor-probe'); el.attachShadow({ mode: 'open' }).innerHTML = '<p>rows</p><img src="${GIF}">';
          document.getElementById('host').appendChild(el);
        });
        post('boom').then((r) => r.text());
      </script></body></html>`, { 'content-security-policy': over.csp ?? DEFAULT_CSP, 'set-cookie': COOKIES, 'cache-control': 'max-age=0,must-revalidate,private' }),
    '/BydorLWR/webruntime/view/h1/prod/en-US/home_view': (_q, res) => js(res, '(function () { LWR.define("@salesforce/apex/BydorProbe.getRows",["exports","lwc"],function(e){}); LWR.define("@salesforce/apex/BydorProbe.boom",["exports","lwc"],function(e){}); })();'),
    '/BydorLWR/webruntime/log/metrics': (_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{'); }, // never ends
    '/BydorLWR/webruntime/api/apex/execute': (_q, res, body) => {
      if (/boom/.test(body)) return json(res, { error: [{ exceptionType: 'System.QueryException', isUserDefinedException: false, message: 'List has no rows for assignment to SObject', stackTrace: STACK }] }, 400);
      setTimeout(() => json(res, { returnValue: rows, cacheable: false }), 700);
    },
  };
}

// ── Real-shape Aura site, with every surface marker the module reports ───────────────────────────────────────

let auraSeq = 0; // real Aura responses differ per call (action ids), so desktop and mobile bodies are never byte-identical
function aura(over: { prefix?: string; cookies?: string[]; thirdParty?: string; secure?: boolean; link?: boolean; rows?: object[] } = {}): Record<string, Handler> {
  const p = over.prefix ?? '/bydoraura';
  return {
    [`${p}/s/`]: (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>Home</title><script>window.$A = {}; window.Aura = {};</script>
      <script src="${p}/s/sfsites/l/bundle/app.js"></script></head><body class="loading">
      <div class="loadingCon global siteforceLoadingBalls" id="balls" style="display:block;width:10px;height:10px"></div>
      <main id="m" data-aura-rendered-by="1:0"><h1 data-aura-class="forceCommunityRichText">Home</h1>
        ${over.link === false ? '' : `<a href="${p}/s/login/SelfRegister">Sign up</a>`}
        <a href="${p}/sfc/servlet.shepherd/document/download/069xx0000000001AAA">Brochure</a><div id="host"></div></main>
      ${over.thirdParty ? `<img alt="" src="${over.thirdParty}">` : ''}
      <script>
        class LightningDatatable extends HTMLElement { constructor() { super(); this.attachShadow({ mode: 'open' }).innerHTML = '<table><tr><td>row</td></tr></table>'; } }
        customElements.define('lightning-datatable', LightningDatatable);
        document.getElementById('host').appendChild(document.createElement('lightning-datatable'));
        fetch('${p}/s/sfsites/aura?r=3&aura.ApexAction.execute=1', { method: 'POST', headers: { 'x-fixture-page': '1', 'content-type': 'application/x-www-form-urlencoded' }, body: 'message=x&aura.token=tok' }).then((r) => r.json()).then(() => {
          setTimeout(() => { document.getElementById('balls').remove(); }, 300);
          // body.loading outlasts the balls: only a settle that knows body.loading sees the final render
          setTimeout(() => { document.body.classList.remove('loading');
            const el = document.createElement('div'); el.attachShadow({ mode: 'open' }).innerHTML = '<img src="${GIF}">'; document.getElementById('m').appendChild(el); }, 1800);
        });
      </script></body></html>`, {
      'content-security-policy': `upgrade-insecure-requests, ${DEFAULT_CSP}`,
      'set-cookie': over.cookies ?? [...COOKIES, 'renderCtx=%7B%22pageId%22%3A%22x%22%7D; Path=/; Secure; SameSite=None'],
    }),
    [`${p}/s/sfsites/l/bundle/app.js`]: (_q, res) => js(res, 'var a = "@salesforce/apex/BydorProbe.getRows"; var b = "@salesforce/apex/BydorProbe.boom"; var d = "forceCommunity:recordList"; var ctx = {"isDebugMode":true,"fwuid":"fixture"};'),
    [`${p}/s/sfsites/aura`]: (_q, res) => json(res, { actions: [
      { id: `${++auraSeq};a`, state: 'SUCCESS', returnValue: { returnValue: over.rows ?? ROWS, cacheable: false }, error: [] },
      { id: '2;a', state: 'ERROR', returnValue: { cacheable: false }, error: [{ exceptionType: 'System.QueryException', isUserDefinedException: false, message: 'List has no rows for assignment to SObject', stackTrace: STACK }] },
    ], context: { mode: 'PROD', app: 'siteforce:communityApp' } }, 200, { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }),
    [`${p}/s/login/SelfRegister`]: (_q, res) => html(res, '<html><body>siteforce register</body></html>'),
  };
}

const scenarios: Scenario[] = [
  {
    name: 'lwr-guest',
    describe: 'real-shape LWR site: guest rows, verbose error, Apex names, default CSP and cookies, stuck beacon',
    async run(r) {
      const t0 = Date.now();
      const { result, fixture } = await scanRoutes(lwr(), '/BydorLWR/');
      r.check(`the scan finished although /webruntime/log/metrics never completes (${((Date.now() - t0) / 1000).toFixed(0)}s)`, Date.now() - t0 < 100_000, 'too slow', ['feature:stalled-request-guard']);
      r.check('no check crashed', !result.findings.some((f) => /check-error/.test(f.id)), 'check-error present');
      const p = r.has(result, 'salesforce/guest-record-payload', 'warning', '(plain Apex rows, Email__c)');
      r.match('3 records of a custom object with Email populated', p?.detail ?? '', /returned 3 records \(custom object\) with Email populated/);
      const e = r.has(result, 'salesforce/verbose-error', 'warning');
      r.match('stack frame and exception name are described', e?.detail ?? '', /an Apex stack frame.*an Apex or system exception name/);
      r.match('Apex controller names are listed', r.has(result, 'salesforce/apex-controller-exposure', 'info')?.detail ?? '', /BydorProbe\.boom; BydorProbe\.getRows/);
      const csp = r.has(result, 'salesforce/csp-weak', 'info', '(default CSP has no script-src)');
      r.match('explained as the platform default', csp?.detail ?? '', /platform default/);
      r.lacks(result, 'salesforce/not-settled');
      r.lacks(result, 'salesforce/session-cache-hygiene', 'for a guest');
      const cookies = result.findings.filter((f) => f.id === 'headers/cookie-flags');
      r.check('platform cookies are informational, never warnings', cookies.length >= 2 && cookies.every((f) => f.severity === 'info'), JSON.stringify(cookies.map((f) => [f.title, f.severity])), ['headers/cookie-flags']);
      r.check('the late shadow-DOM image was seen by WCAG (LWR settle waited)', result.findings.some((f) => f.category === 'a11y' && /image-alt/.test(`${f.title} ${f.detail} ${f.remediation} ${f.location}`)), 'axe ran before the component rendered', ['feature:salesforce-settle']);
      r.check('Bydor itself sent no POST', fixture.hits.filter((h) => !['GET', 'HEAD'].includes(h.method)).every((h) => h.headers['x-fixture-page'] === '1'), 'a POST came from Bydor', ['feature:read-only']);
      secretsAbsent(r, result, 'LWR');
    },
  },
  {
    name: 'aura-guest',
    describe: 'real-shape Aura site: every passive finding, spinner awaited, CORS discovery on /aura',
    async run(r) {
      const { result, fixture } = await scanRoutes(aura(), '/bydoraura/s/');
      r.check('no check crashed', !result.findings.some((f) => /check-error/.test(f.id)), 'check-error present');
      const p = r.has(result, 'salesforce/guest-record-payload', 'warning');
      r.match('3 records, not 6 (desktop and mobile are the same call)', p?.detail ?? '', /returned 3 records \(custom object\) with Email populated/);
      r.has(result, 'salesforce/verbose-error', 'warning');
      r.has(result, 'salesforce/apex-controller-exposure', 'info');
      r.has(result, 'salesforce/self-registration-link', 'info');
      const surface = r.has(result, 'salesforce/public-record-surface', 'info');
      r.match('record list, datatable and file link are named', surface?.detail ?? '', /forceCommunity:recordList[\s\S]*1 lightning-datatable[\s\S]*1 file download link/);
      r.has(result, 'salesforce/debug-mode', 'warning');
      r.has(result, 'salesforce/csp-weak', 'info', '(Aura default)');
      r.lacks(result, 'salesforce/not-settled', 'after body.loading and the spinner clear');
      r.check('WCAG saw the shadow-DOM image added after the spinner', result.findings.some((f) => f.category === 'a11y' && /image-alt/.test(`${f.title} ${f.detail} ${f.remediation} ${f.location}`)), 'axe ran too early', ['feature:salesforce-settle']);
      r.check('CORS discovery covers the Aura endpoint', result.findings.some((f) => f.id === 'cors/wildcard-credentials'), 'cors/wildcard-credentials missing', ['cors/wildcard-credentials']);
      const posts = fixture.hits.filter((h) => !['GET', 'HEAD', 'OPTIONS'].includes(h.method));
      r.check('every POST came from the page, none from Bydor', posts.length >= 1 && posts.every((h) => h.headers['x-fixture-page'] === '1'), JSON.stringify(posts.map((h) => h.method + h.url)), ['feature:read-only']);
      r.check('the file download link was never fetched', !fixture.hits.some((h) => /shepherd/.test(h.url)), 'a document was fetched');
      r.check('the self-registration probe was a GET', fixture.hits.filter((h) => /SelfRegister/.test(h.url)).every((h) => h.method === 'GET'), 'non-GET probe');
      r.check('no other framework fired', !result.findings.some((f) => f.category === 'fiori'), 'fiori findings on a Salesforce page');
      secretsAbsent(r, result, 'Aura');
    },
  },
  {
    name: 'site-prefix',
    describe: 'a site under a custom path prefix is detected and probed under that prefix',
    async run(r) {
      const { result, fixture } = await scanRoutes(aura({ prefix: '/support' }), '/support/s/');
      r.has(result, 'salesforce/self-registration-link', 'info', 'under /support');
      r.check('nothing was requested outside the site prefix', !fixture.hits.some((h) => /^\/s\/|^\/sfsites|^\/aura/.test(h.url)), JSON.stringify(fixture.hits.map((h) => h.url).filter((u) => /^\/s\//.test(u))));
    },
  },
  {
    name: 'self-registration',
    describe: 'a SelfRegister page is found by one GET when the link is hidden; a catch-all shell and a 404 are not evidence',
    async run(r) {
      const base = aura({ link: false });
      const run = async (selfRegister: 'real' | 'shell' | 'missing') => {
        const fx = await serve((req, res, body) => {
          const key = (req.url ?? '/').split('?')[0];
          if (key.startsWith('/bydoraura/s/login/')) {
            if (selfRegister === 'real' && key.endsWith('/SelfRegister')) return html(res, '<html><body>siteforce selfregister page, with a form</body></html>');
            if (selfRegister === 'shell') return html(res, '<html><body>siteforce shell</body></html>'); // every unknown path answers 200 alike
            res.writeHead(404); return void res.end('<html><body>siteforce aura page not found</body></html>'); // a real Aura 404 still carries Aura markup
          }
          if (base[key]) return base[key](req, res, body);
          res.writeHead(404); res.end();
        });
        try { return { result: await scan(`${fx.origin}/bydoraura/s/`), hits: fx.hits }; } finally { await fx.close(); }
      };
      const real = await run('real');
      r.has(real.result, 'salesforce/self-registration-link', 'info', '(found by probe, no link on the page)');
      r.check('the probe was a single GET', real.hits.filter((h) => /SelfRegister/.test(h.url)).every((h) => h.method === 'GET'), 'non-GET probe', ['feature:read-only']);
      r.lacks((await run('shell')).result, 'salesforce/self-registration-link', 'for a catch-all shell that answers every path');
      r.lacks((await run('missing')).result, 'salesforce/self-registration-link', 'for a 404');
    },
  },
  {
    name: 'csp-variants',
    slow: true,
    describe: 'weak, strict and absent CSP on LWR',
    async run(r) {
      const weak = (await scanRoutes(lwr({ csp: "script-src 'self' 'unsafe-eval'; frame-ancestors 'self'" }), '/BydorLWR/')).result;
      r.has(weak, 'salesforce/csp-weak', 'warning', "(explicit 'unsafe-eval' on LWR)");
      const strict = (await scanRoutes(lwr({ csp: "script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'" }), '/BydorLWR/')).result;
      r.lacks(strict, 'salesforce/csp-weak', 'for a nonce-based strict CSP');
      const none = (await scanRoutes(lwr({ csp: '' }), '/BydorLWR/')).result;
      r.has(none, 'headers/csp-missing', 'warning', '(a missing CSP belongs to the headers check)');
    },
  },
  {
    name: 'secret-fields',
    describe: 'a password-like field in a guest Apex response is critical, and its value never leaves',
    async run(r) {
      const { result } = await scanRoutes(lwr({ rows: [{ Id: ROW_IDS[0], Name: 'Fake', Password__c: 'hunter2-hunter2' }] }), '/BydorLWR/');
      const f = r.has(result, 'salesforce/guest-record-payload', 'critical', '(Password__c)');
      r.match('the field is named without its __c suffix or value', f?.detail ?? '', /Password/);
      r.excludes('the password value is not reported', everything(result), 'hunter2');
    },
  },
  {
    name: 'cookies-sid',
    describe: 'a session cookie `sid` without HttpOnly points at Session Settings; script-readable platform cookies are informational',
    async run(r) {
      const { result } = await scanRoutes(aura({ cookies: ['sid=00Dxx0000001gPL!AQ; Path=/; Secure; SameSite=Lax', 'BrowserId=abc; Path=/; Secure; SameSite=Lax', 'oid=00Dxx0000001gPL; Path=/; Secure; SameSite=Lax'] }), '/bydoraura/s/');
      const flags = result.findings.filter((f) => f.id === 'headers/cookie-flags');
      const sid = flags.find((f) => /`sid`/.test(f.title));
      r.check('sid is a warning that mentions HttpOnly', sid?.severity === 'warning' && /HttpOnly/.test(sid.title), JSON.stringify(flags.map((f) => [f.title, f.severity])), ['headers/cookie-flags']);
      r.match('remediation points to Setup > Session Settings', sid?.remediation ?? '', /Session Settings/);
      r.check('BrowserId and oid are informational', ['BrowserId', 'oid'].every((n) => flags.find((f) => f.title.includes(`\`${n}\``))?.severity === 'info'), JSON.stringify(flags.map((f) => [f.title, f.severity])));
      r.excludes('the cookie value is not reported', everything(result), '00Dxx0000001gPL');
    },
  },
  {
    name: 'signed-in',
    describe: 'a signed-in scan expects PII (no guest-record warning) but flags missing no-store once; HIPAA duplicate is suppressed',
    async run(r) {
      const fx = await serve((req, res, body) => {
        const handlers = aura();
        const key = (req.url ?? '/').split('?')[0];
        const h = handlers[key];
        if (h) h(req, res, body); else { res.writeHead(404); res.end(); }
      });
      const dir = tempDir('sf-auth');
      const token = await serve((req, res, body) => { const h = aura({ rows: [{ ...ROWS[0], accessToken: 'tok-fake-abcdef-123456' }] })[(req.url ?? '/').split('?')[0]]; if (h) h(req, res, body); else { res.writeHead(404); res.end(); } });
      try {
        const state = path.join(dir, 'state.json');
        fs.writeFileSync(state, JSON.stringify({ cookies: [{ name: 'session', value: 'x', domain: '127.0.0.1', path: '/', expires: -1, httpOnly: true, secure: false, sameSite: 'Lax' }], origins: [] }));
        const result = await scan(`${fx.origin}/bydoraura/s/`, { auth: { storageStatePath: state } });
        r.lacks(result, 'salesforce/guest-record-payload', 'for a signed-in scan');
        r.has(result, 'salesforce/session-cache-hygiene', 'warning');
        r.check('the cache warning appears once', result.findings.filter((f) => f.id === 'salesforce/session-cache-hygiene').length === 1, 'duplicated');
        r.lacks(result, 'hipaa/cacheable-portal-page', '(suppressed on Salesforce)');
        r.lacks(result, 'salesforce/self-registration-link', 'for a signed-in scan (guest surfaces are not judged)');
        r.lacks(result, 'salesforce/public-record-surface', 'for a signed-in scan');
        const withToken = await scan(`${token.origin}/bydoraura/s/`, { auth: { storageStatePath: state } });
        r.lacks(withToken, 'salesforce/guest-record-payload', 'for a signed-in scan whose response carries an access token (it is the user\'s own)');
        const asGuest = await scan(`${token.origin}/bydoraura/s/`);
        r.has(asGuest, 'salesforce/guest-record-payload', 'critical', '(the same response seen by a guest)');
        r.excludes('the token value is never reported', everything(asGuest), 'tok-fake-abcdef');
      } finally { fs.rmSync(dir, { recursive: true, force: true }); await fx.close(); await token.close(); }

      // HIPAA's own cacheable-page warning is unchanged outside Salesforce.
      const page = 'https://portal.example/s/';
      const base = { url: page, resources: [{ url: page, method: 'GET', status: 200, resourceType: 'document', contentType: 'text/html', headers: {}, setCookies: [], requestHeaders: {}, body: '', viewport: 'desktop' }] as never };
      const plain = await checkHipaaHygiene(fakeContext(page, base, { authenticated: true }));
      r.check('hipaa/cacheable-portal-page still fires on a non-Salesforce portal', plain.some((f) => f.id === 'hipaa/cacheable-portal-page'), 'HIPAA check lost its warning', ['hipaa/cacheable-portal-page']);
    },
  },
  {
    name: 'id-leak',
    describe: 'record IDs and emails sent to third parties are counted by type, never repeated',
    async run(r) {
      const page = 'https://shop.example/s/';
      const detail = `https://shop.example/s/case/${ROW_IDS[0]}`;
      const ctx = fakeContext(page, {
        salesforce: { detected: true, surface: 'aura', prefix: '', settled: true, waitedMs: 0 },
        requests: [
          request(`https://www.google-analytics.com/collect?dl=${encodeURIComponent(detail)}&uid=${encodeURIComponent(ROWS[0].Email__c)}`, 'image'),
          request(`https://shop.example/s/other?id=${ROW_IDS[0]}`, 'document'),
        ],
      } as never, { evaluate: () => ({ selfRegister: false, datatables: 0, fileLinks: 0 }) });
      const found = (await checkSalesforceHygiene(ctx)).find((f) => f.id === 'salesforce/id-leak-to-third-party');
      r.check('a tracker URL carrying a record ID and an email is a warning', found?.severity === 'warning', 'missing', ['salesforce/id-leak-to-third-party']);
      r.excludes('the ID is not repeated', JSON.stringify(found), ROW_IDS[0]);
      r.excludes('the email is not repeated', JSON.stringify(found), ROWS[0].Email__c);
      const clean = fakeContext(page, { salesforce: { detected: true, surface: 'aura', prefix: '', settled: true, waitedMs: 0 }, requests: [request('https://www.google-analytics.com/collect?dl=https%3A%2F%2Fshop.example%2Fs%2F', 'image')] } as never, { evaluate: () => ({ selfRegister: false, datatables: 0, fileLinks: 0 }) });
      r.check('ordinary tracker traffic is not a leak', !(await checkSalesforceHygiene(clean)).some((f) => f.id === 'salesforce/id-leak-to-third-party'), 'false positive');
    },
  },
  {
    name: 'unsettled',
    slow: true,
    describe: 'a spinner that never clears gives up at the limit, says so, and the scan finishes',
    async run(r) {
      const routes: Record<string, Handler> = { '/s/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>x</title><script>window.$A = {};</script></head><body><div class="slds-spinner_container" style="display:block;width:20px;height:20px">loading</div><main><h1>x</h1></main>
        <script>fetch('/s/sfsites/aura', { method: 'POST', headers: { 'x-fixture-page': '1' }, body: 'message=x' });</script></body></html>`),
        '/s/sfsites/aura': (_q, res) => json(res, { actions: [] }) };
      const { result } = await scanRoutes(routes, '/s/');
      r.has(result, 'salesforce/not-settled', 'info');
    },
  },
  {
    name: 'dormant-and-forced',
    describe: 'a non-Salesforce /s/ route is left alone and probed for nothing; --framework salesforce forces the checks',
    async run(r) {
      const next = { '/s/': (_q: unknown, res: ServerResponse) => html(res, '<!doctype html><html lang="en"><head><title>Docs</title></head><body><main><h1>Docs</h1><a href="/s/login/SelfRegister">Register</a></main></body></html>'),
        '/s/login/SelfRegister': (_q: unknown, res: ServerResponse) => html(res, '<html><body>register</body></html>') };
      const { result, fixture } = await scanRoutes(next as never, '/s/', { framework: 'web' });
      r.equal('no Salesforce findings on a Next.js-style route', sf(result).length, 0);
      r.check('no Salesforce path was requested', !fixture.hits.some((h) => /SelfRegister|aura|webruntime|shepherd/i.test(h.url)), 'a Salesforce probe was sent');
      const oneSignal = (await scanRoutes({ '/s/': (_q: unknown, res: ServerResponse) => html(res, '<!doctype html><html lang="en"><head><title>Widgets</title></head><body><main><h1>Widgets</h1><c-widget></c-widget></main></body></html>') } as never, '/s/', { framework: 'web' })).result;
      r.equal('one weak signal (a c-* custom element) is not enough to call a page Salesforce', sf(oneSignal).length, 0);
      r.lacks(oneSignal, 'scan/framework-not-named', 'on one weak signal');
      const forced = (await scanRoutes({ '/s/': (_q: unknown, res: ServerResponse) => html(res, '<!doctype html><html lang="en"><head><title>Docs</title></head><body><main><h1>Docs</h1></main></body></html>') } as never, '/s/', { framework: 'salesforce' })).result;
      r.check('--framework salesforce runs the module on any page', sf(forced).length > 0, 'no Salesforce finding when forced', ['feature:framework-flag']);
      r.has(forced, 'salesforce/ok', 'pass', 'when forced on a page with nothing to report');
    },
  },
];

main(() => runSuite('salesforce', scenarios));
