/** Local sites for verify:core. One is wrong in every way Bydor checks; the other is correct in every way. All values are fake. */
import type { ServerResponse } from 'node:http';
import { html, type Handler } from '../../../test/helpers';

const b64u = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
export const SERVICE_ROLE_JWT = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ iss: 'supabase', ref: 'verifyref', role: 'service_role', iat: 1700000000, exp: 2000000000 })}.c2lnbmF0dXJlLWZvci12ZXJpZnk`;
export const ANON_JWT = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ iss: 'supabase', ref: 'verifyref', role: 'anon', iat: 1700000000, exp: 2000000000 })}.c2lnbmF0dXJlLWZvci12ZXJpZnk`;

/** Planted secrets, one per rule. The values must never appear in any report. */
export const PLANTED = {
  'secrets/stripe-secret-key': 'sk_live_VerifyFakeKey1234567890',
  'secrets/aws-access-key': 'AKIAVERIFYFAKE123456',
  'secrets/github-token': `ghp_${'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'}`,
  'secrets/anthropic-key': `sk-ant-api03-${'VerifyFakeKeyVerifyFakeKeyVerifyFakeKey12'}`,
  'secrets/openai-key': `sk-proj-${'VerifyFakeKeyVerifyFakeKeyVerifyFakeKey12'}`,
  'secrets/database-uri': 'postgres://verifyuser:Verify-Fake-Pw-9@db.internal.test:5432/app',
  'secrets/private-key': `-----BEGIN RSA PRIVATE KEY-----\\n${'MIIEowIBAAKCAQEAverifyfakekeymaterialverifyfakekeymaterial'.repeat(2)}\\n-----END RSA PRIVATE KEY-----`,
  'secrets/supabase-service-role': SERVICE_ROLE_JWT,
  'secrets/huggingface-token': `hf_${'VerifyFakeTokenVerifyFakeToken123456'.slice(0, 34)}`,
  'secrets/replicate-token': `r8_${'VerifyFakeTokenVerifyFakeToken1234567890'.slice(0, 37)}`,
  'secrets/groq-key': `gsk_${'VerifyFakeKeyVerifyFakeKeyVerifyFakeKeyVerifyFakeKey123'.slice(0, 52)}`,
  'secrets/xai-key': `xai-${'VerifyFakeKey'.repeat(7).slice(0, 80)}`,
  'secrets/slack-token': `xox${'b'}-123456789012-123456789012-VerifyFakeSlackToken1234`,
  'secrets/slack-webhook': `https://hooks.slack.com/${'services'}/T0VERIFY1/B0VERIFY1/VerifyFakeHookValue123456`,
  'secrets/sendgrid-key': `SG${'.'}${'VerifyFakeSendGridKey1'.padEnd(22, 'x')}.${'VerifyFakeSendGridSecretValue'.padEnd(43, 'y')}`,
  'secrets/gitlab-token': `glpat${'-'}VerifyFakeGitLab1234`,
  'secrets/npm-token': `npm${'_'}${'VerifyFakeNpmToken'.repeat(2)}`,
  'secrets/shopify-token': `shpat${'_'}${'0a1b2c3d'.repeat(4)}`,
  'secrets/supabase-secret-key': `sb${'_secret_'}VerifyFakeSupabaseSecret123`,
  'secrets/twilio-api-key': `S${'K'}${'4e5f6a7b'.repeat(4)}`,
  'secrets/google-oauth-secret': `GOCSPX${'-'}${'VerifyFakeGoogle'.padEnd(28, 'z')}`,
  'secrets/mailgun-key': `key${'-'}${'9c8d7e6f'.repeat(4)}`,
} as const;
export const FAKE_EMAIL = 'verify.user@example.invalid';
/** The part of each planted secret that must never be printed. The first few characters, and a database user, are shown by design. */
export const SECRET_TAILS: Record<string, string> = {
  ...Object.fromEntries(Object.entries(PLANTED).map(([id, v]) => [id, v.slice(12, 34)])),
  'secrets/database-uri': 'Verify-Fake-Pw-9',
  'secrets/slack-webhook': 'VerifyFakeHookValue123456',
  'secrets/private-key': 'MIIEowIBAAKCAQEAverify',
};
export const CONSOLE_SECRET = 'k3j9x0qpz1';

const APP_JS = `// bundle
const cfg = {
  stripe: "${PLANTED['secrets/stripe-secret-key']}", aws: "${PLANTED['secrets/aws-access-key']}", gh: "${PLANTED['secrets/github-token']}",
  ant: "${PLANTED['secrets/anthropic-key']}", oai: "${PLANTED['secrets/openai-key']}", db: "${PLANTED['secrets/database-uri']}",
  pem: "${PLANTED['secrets/private-key']}", sb: "${SERVICE_ROLE_JWT}",
  hf: "${PLANTED['secrets/huggingface-token']}", r8: "${PLANTED['secrets/replicate-token']}", groq: "${PLANTED['secrets/groq-key']}", xai: "${PLANTED['secrets/xai-key']}",
  slack: "${PLANTED['secrets/slack-token']}", hook: "${PLANTED['secrets/slack-webhook']}", sg: "${PLANTED['secrets/sendgrid-key']}", gl: "${PLANTED['secrets/gitlab-token']}",
  npm: "${PLANTED['secrets/npm-token']}", shop: "${PLANTED['secrets/shopify-token']}", sbs: "${PLANTED['secrets/supabase-secret-key']}", tw: "${PLANTED['secrets/twilio-api-key']}",
  gocs: "${PLANTED['secrets/google-oauth-secret']}", mailgun: "${PLANTED['secrets/mailgun-key']}",
  clientSecret: "${'Qx7m' + 'Pz2kLw9vBn4tRy6h'}",
  publishable: "pk_live_51VerifySafePublicKey1234567890abcdef", anon: "${ANON_JWT}"
};
window.__CFG__ = cfg;
`;

const PAGE_SCRIPT = `
  var p = new URLSearchParams(location.search);
  var out = document.getElementById('out');
  out.innerHTML = "Hi " + (p.get("u") || "friend");
  window.addEventListener("message", function (e) { out.innerHTML = e.data; });
  if (p.get("cb")) { var s = document.createElement("script"); s.src = p.get("cb"); document.body.appendChild(s); }
  function setLink() { var v = document.getElementById("w").value; document.getElementById("lnk").href = v; }
  console.log("Password reset token: ${CONSOLE_SECRET}");
  console.error("verify: deliberate console error");
  var H = { 'x-fixture-page': '1' };
  var read = function (r) { return r.text(); };
  fetch('/api/track?access_token=abc123def', { headers: H }).then(read);
  fetch('/api/users', { headers: H }).then(read);
  fetch('/api/reflect', { headers: H }).then(read);
  fetch('/api/fail', { headers: H }).then(read);
`;

export function badSite(): Record<string, Handler> {
  const noSecurityHeaders = { 'set-cookie': ['sess=abc123; Path=/', 'prefs=dark; Path=/; HttpOnly'] };
  const page: Handler = (_q, res) => html(res, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
      body{font-family:sans-serif;margin:0;padding:16px} .wide{width:2000px;height:10px;background:#ccc}
      .low{color:#bbb;background:#fff} #cover{position:fixed;top:0;left:0;width:100%;height:100%;opacity:.01;z-index:9}
    </style></head><body>
    <h1>Verify site</h1>
    <p class="low">Low contrast paragraph that axe will not like.</p>
    <img src="/missing.png" alt="missing">
    <img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7">
    <a href="/about">About</a> <a href="/gone">Gone</a> <a href="#"></a>
    <a href="http://offsite.verify.invalid/away">Elsewhere</a> <a href="/more/1">1</a> <a href="/more/2">2</a> <a href="/more/3">3</a> <a href="/more/4">4</a> <a href="/more/5">5</a>
    <button id="buy">Buy now</button>
    <div class="wide"></div>
    <div id="out"></div><input id="w"><a id="lnk">link</a>
    <div id="cover"></div>
    <script src="/app.js"></script>
    <script>${PAGE_SCRIPT}</script></body></html>`, noSecurityHeaders);
  return {
    '/': page,
    '/about': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>About</title></head><body><main><h1>About</h1><a href="/gone">Dead link</a></main></body></html>'),
    ...Object.fromEntries([1, 2, 3, 4, 5].map((n) => [`/more/${n}`, (_q: unknown, res: ServerResponse) => html(res, `<!doctype html><html lang="en"><head><title>More ${n}</title></head><body><main><h1>More ${n}</h1></main></body></html>`)])),
    '/gone': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>Not found</title></head><body><main><h1>Not found</h1></main></body></html>', {}, 404),
    '/app.js': (_q, res) => { res.writeHead(200, { 'content-type': 'application/javascript' }); res.end(APP_JS); },
    '/.env': (_q, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('APP_ENV=staging\nSESSION_SECRET=verify-not-real\n'); },
    '/.git/config': (_q, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://example.invalid/repo.git\n'); },
    '/swagger.json': (_q, res) => json(res, { swagger: '2.0', info: { title: 'x', version: '1' }, paths: {} }),
    '/openapi.json': (_q, res) => json(res, { openapi: '3.0.0', info: { title: 'x', version: '1' }, paths: {} }),
    '/api/track': (_q, res) => json(res, { ok: true }),
    '/api/users': (_q, res) => json(res, [{ id: 1, email: FAKE_EMAIL, phone: '+1-555-0100' }], 200, { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' }),
    '/api/reflect': (q, res) => json(res, { ok: true }, 200, { 'access-control-allow-origin': String(q.headers.origin ?? 'null'), 'access-control-allow-credentials': 'true', vary: 'Origin' }),
    '/api/fail': (_q, res) => json(res, { error: 'boom' }, 500),
    '/missing.png': (_q, res) => { res.writeHead(404); res.end(); },
  };
}

const json = (res: ServerResponse, body: unknown, status = 200, headers: Record<string, string> = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};

/** Everything a careful team ships: all headers, hardened cookies, accessible markup, no secrets, no leaks. */
export function cleanSite(): Record<string, Handler> {
  const secure = {
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
    'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin',
    'set-cookie': 'sid=abc; Path=/; HttpOnly; SameSite=Lax',
  };
  return {
    '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Clean site</title>
      <style>body{font-family:sans-serif;margin:16px;color:#111;background:#fff}</style></head>
      <body><main><h1>Clean site</h1><p>Readable text with good contrast.</p><img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" alt="Decorative pixel">
      <a href="/about">About us</a> <button id="ok">Save</button></main><script src="/app.js"></script></body></html>`, secure),
    '/about': (_q, res) => html(res, '<!doctype html><html lang="en"><head><title>About</title></head><body><main><h1>About</h1></main></body></html>', secure),
    '/app.js': (_q, res) => { res.writeHead(200, { 'content-type': 'application/javascript', 'x-content-type-options': 'nosniff' }); res.end('document.getElementById("ok").addEventListener("click", function () { document.title = "saved"; });'); },
  };
}
