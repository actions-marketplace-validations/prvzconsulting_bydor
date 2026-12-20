// Intentionally vulnerable demo site for Bydor. Zero dependencies. DO NOT deploy.
// Planted issues: (1) sk_live key in /app.js, (2) no CSP/HSTS, (3) /.env exposed, (4) mobile-overflowing button.
// Safe keys that must NOT be flagged: Stripe pk_live_ and a Supabase anon JWT.
// Set FIXTURE_EXTRA=1 to additionally serve a bad /api/users (wildcard+credentials CORS, unauthenticated PII).
import * as http from 'node:http';

const PORT = Number(process.env.PORT ?? 3000);
const b64u = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const SUPABASE_ANON_JWT = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ iss: 'supabase', ref: 'bydorfixtureref', role: 'anon', iat: 1700000000, exp: 2000000000 })}.c2lnbmF0dXJlLWZvci1maXh0dXJlLW9ubHk`;

const APP_JS = `// fixture bundle
const config = {
  stripePublishableKey: "pk_live_51FixtureSafePublicKey1234567890abcdef",
  supabaseUrl: "https://bydorfixtureref.supabase.co",
  supabaseAnonKey: "${SUPABASE_ANON_JWT}",
  stripeSecret: "sk_live_test1234567890abcdef"
};
window.__CONFIG__ = config;
${process.env.FIXTURE_EXTRA ? "fetch('/api/users').then(r => r.json()).then(u => (window.__USERS__ = u));" : ''}
`;

const HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bydor Fixture</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; padding: 24px; }
  .wide-btn { display: inline-block; width: 640px; padding: 14px; background: #2563eb; color: #fff; border: 0; border-radius: 6px; font-size: 16px; }
</style></head>
<body>
  <h1>Acme Checkout (fixture)</h1>
  <p>Intentionally flawed page for Bydor testing.</p>
  <button class="wide-btn" id="buy">Buy now - this button is 640px wide and overflows on mobile</button>
  <script src="/app.js"></script>
</body></html>`;

const server = http.createServer((req, res) => {
  const path = (req.url ?? '/').split('?')[0];
  // Safe headers are present on purpose, so only CSP + HSTS are reported as missing.
  const base = { 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' };
  const send = (status: number, type: string, body: string, extra: Record<string, string> = {}) => {
    res.writeHead(status, { 'Content-Type': type, ...base, ...extra });
    res.end(body);
  };
  if (path === '/') return send(200, 'text/html; charset=utf-8', HTML);
  if (path === '/app.js') return send(200, 'application/javascript', APP_JS);
  if (path === '/.env') return send(200, 'text/plain', 'APP_ENV=staging\nSESSION_SECRET=fixture-not-a-real-secret\nADMIN_EMAIL=admin@example.test\n');
  if (path === '/favicon.ico') return send(204, 'image/x-icon', '');
  if (process.env.FIXTURE_EXTRA && path === '/api/users') {
    return send(200, 'application/json', JSON.stringify([{ id: 1, email: 'alice@example.test', phone: '+1-555-0100' }]), {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Credentials': 'true',
    });
  }
  send(404, 'text/plain', 'Not found');
});

server.listen(PORT, '0.0.0.0', () => console.log(`Bydor fixture listening on http://localhost:${PORT}${process.env.FIXTURE_EXTRA ? ' (extra API enabled)' : ''}`));
