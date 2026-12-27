/**
 * npm run verify:mutations
 *
 * Plants one small bug at a time (a flipped condition, a loosened threshold, a renamed finding ID), runs the verification
 * scenarios that are meant to notice it, and expects them to FAIL. A mutant that still passes ("survived") means an
 * assertion is missing.
 *
 * Each mutant runs in a throwaway copy of the repository (src, scripts, test; node_modules is linked), so the real src/ is
 * never edited, several mutants run at once, and an interrupted run leaves nothing to clean up.
 *
 *   --list              list the mutants and exit
 *   --check             only confirm every mutant's `find` text still matches src/ exactly once (no runs)
 *   --only a,b          run only mutants whose id starts with one of these (e.g. core,fiori.token)
 *   --module m          run only one module's mutants (core | salesforce | fiori | ai)
 *   --changed           run only mutants in files you have changed (git diff against HEAD, plus untracked files)
 *   --sample n          run n mutants spread evenly over the list (a quick spot check)
 *   --fast              run each mutant's scenarios in --fast mode (desktop only); a mutant only the mobile view would catch can survive
 *   --jobs n            mutants at once (default 3; each starts a browser)
 *   --json file         write the results
 */
import { spawn, spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { main } from './lib';

const ROOT = path.join(__dirname, '..', '..');
const TSX = path.join(ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const WORK = path.join(os.tmpdir(), 'bydor-mutants');
const MUTANT_TIMEOUT_MS = 300_000; // a mutant that hangs the scanner counts as caught

type Module = 'core' | 'salesforce' | 'fiori' | 'ai';
interface Mutant { id: string; module: Module; file: string; find: string; replace: string; scenarios: string[]; why: string }

const M = (module: Module, id: string, file: string, find: string, replace: string, scenarios: string[], why: string): Mutant =>
  ({ id: `${module}.${id}`, module, file, find, replace, scenarios, why });

export const MUTANTS: Mutant[] = [
  // ── Core ────────────────────────────────────────────────────────────────────────────────────────
  M('core', 'access-own-records', 'src/checks/access.ts', 'records.filter((r) => !ownUrls.has', 'records.filter((r) => !new Set<string>().has', ['two-accounts'], 'records both users see must not be reported'),
  M('core', 'access-public', 'src/checks/access.ts', 'if (!anonymous || same(anonymous, r.body!)) continue; // public', 'if (!anonymous) continue; // public', ['two-accounts'], 'public records must not be reported'),
  M('core', 'access-leak', 'src/checks/access.ts', 'if (second.status !== 200) continue;', 'if (second.status === 200) continue;', ['two-accounts'], 'a handed-over record must be reported'),
  M('core', 'csp-never-missing', 'src/checks/headers.ts', 'if (!csp) {\n    add(\'csp-missing\'', 'if (false) {\n    add(\'csp-missing\'', ['bad-site'], 'a missing CSP is not reported'),
  M('core', 'hsts-age-ignored', 'src/checks/headers.ts', 'if (age < 15552000)', 'if (age < 1)', ['bad-site', 'context-https'], 'a short HSTS max-age passes'),
  M('core', 'xfo-never-missing', 'src/checks/headers.ts', "if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp ?? ''))", 'if (false)', ['bad-site'], 'clickjacking protection is never reported missing'),
  M('core', 'nosniff-inverted', 'src/checks/headers.ts', "(h['x-content-type-options'] ?? '').toLowerCase() !== 'nosniff'", "(h['x-content-type-options'] ?? '').toLowerCase() === 'nosniff'", ['bad-site', 'clean-site'], 'nosniff is judged backwards'),
  M('core', 'mailgun-without-vendor', 'src/checks/secrets.ts', '(?<=mailgun[\\s\\S]{0,60})', '', ['secret-lookalikes'], 'any key-<32 hex> is called a Mailgun key'),
  M('core', 'userless-redis-missed', 'src/checks/secrets.ts', 'rediss?):\\/\\/[^\\s:/@\'"`<>]*:', 'rediss?):\\/\\/[^\\s:/@\'"`<>]+:', ['secret-lookalikes'], 'a Redis URL with only a password is missed'),
  M('core', 'possible-secret-public-names', 'src/checks/secrets.ts', ' || HARMLESS_NAME.test(key)', '', ['secret-lookalikes'], 'public and CSRF tokens are called possible secrets'),
  M('core', 'possible-secret-critical', 'src/checks/secrets.ts', "id: 'secrets/possible-secret', category: 'secrets', severity: 'info'", "id: 'secrets/possible-secret', category: 'secrets', severity: 'critical'", ['bad-site'], 'a doubt fails the release'),
  M('core', "sourcemap-secrets-skipped", 'src/checks/exposure.ts', "for (const hit of scanText(s.code))", "for (const hit of [] as ReturnType<typeof scanText>)", ['exposure'], "a secret only in the original source is missed"),
  M('core', "library-upper-bound-ignored", 'src/checks/exposure.ts', "(!v.below || compareVersions(version, v.below) < 0)", "true", ['exposure'], "patched versions are reported as vulnerable"),
  M('core', "one-contact-is-a-leak", 'src/checks/exposure.ts', "valid: (v) => /^[^\\s@]+@[^\\s@]+\\.[a-z]{2,}$/i.test(v) && !ROLE_ADDRESS.test(v), min: 2", "valid: (v) => /@/.test(v), min: 1", ['exposure'], "a single company contact address is flagged"),
  M('core', "gpc-signal-not-sent", 'src/scanner.ts', "extraHTTPHeaders: { 'sec-gpc': '1' },", "", ['exposure'], "the opt-out load sends no signal"),
  M('core', 'secrets-third-party-inverted', 'src/checks/secrets.ts', 'const thirdParty = !isFirstParty(r.url, ctx.origin)', 'const thirdParty = isFirstParty(r.url, ctx.origin)', ['bad-site'], 'first- and third-party URL leaks swap severity'),
  M('core', 'secrets-skip-scripts', 'src/checks/secrets.ts', "['document', 'script', 'xhr', 'fetch'].includes(r.resourceType)", "['document', 'xhr', 'fetch'].includes(r.resourceType)", ['bad-site'], 'secrets inside script files are not scanned'),
  M('core', 'cors-session-counts-as-anonymous', 'src/checks/cors.ts', "if (hasAuth(r) || r.status < 200", 'if (r.status < 200', ['unauth-api', 'bad-site'], 'a signed-in API call is reported as an anonymous leak'),
  M('core', 'ssn-mask-broken', 'src/utils/phi-mask.ts', '\\d{3}-\\d{2}-\\d{4}(?![\\d-])/g', '\\d{3}-\\d{2}-\\d{5}(?![\\d-])/g', ['reports', 'hipaa-phi'], 'SSNs are no longer masked'),
  M('core', 'report-mask-skipped', 'src/reporter.ts', 'const result = maskResult(input);', 'const result = input;', ['reports', 'cli'], 'reports are written without masking'),
  M('core', 'axe-reports-nothing', 'src/checks/wcag.ts', 'return violationsToFindings(await describeElements(visit.page, violations, quote), ctx.targetUrl);', 'return violationsToFindings([], ctx.targetUrl);', ['bad-site'], 'accessibility violations are dropped'),
  M('core', 'crawl-leaves-site', 'src/crawler.ts', "u.origin !== origin ||", 'false ||', ['bad-site'], 'the crawler follows links to other sites'),
  M('fiori', 'unnamed-framework-silent', 'src/scanner.ts', 'for (const f of unnamed) {', 'for (const f of [] as Framework[]) {', ['framework-named'], 'no warning when the site uses a framework that was not named'),
  M('fiori', 'switched-off-check-runs', 'src/scanner.ts', '!off.has(c.name) && ', '', ['framework-named'], 'a switched-off check still runs'),
  M('core', 'page-budget-ignored', 'src/scanner.ts', 'used < maxPages && (url = frontier.next())', 'used < maxPages + 50 && (url = frontier.next())', ['bad-site'], 'maxPages is not honoured'),
  M('core', 'spec-endpoint-never-exposed', 'src/checks/api-qa.ts', 'const exposed = declared ||', 'const exposed = false &&', ['api-qa'], 'an unauthenticated documented endpoint is not reported'),
  M('core', 'hipaa-warns-nothing', 'src/checks/hipaa-hygiene.ts', 'if (!sensitiveRoute || salesforce) continue;', 'if (true) continue;', ['hipaa-phi'], 'PHI routes are never inspected'),

  M('core', 'perf-alone-runs-everything', 'src/scanner.ts', "(c.name === 'performance' ? perf : !performanceOnly)", "(c.name === 'performance' ? perf : true)", ['performance'], 'asking for performance alone runs every check'),
  M('core', 'perf-compression-inverted', 'src/checks/performance.ts', "!r.headers['content-encoding']", "r.headers['content-encoding']", ['performance'], 'compression is judged backwards'),
  M('core', 'perf-repeat-limit', 'src/checks/performance.ts', 'repeats: 3,', 'repeats: 30,', ['performance'], 'repeated calls are not noticed'),
  M('core', 'perf-images-never', 'src/checks/performance.ts', 'imageWastedBytes: 100 * 1024,', 'imageWastedBytes: 100 * 1024 * 1024,', ['performance'], 'oversized images are not noticed'),

  // ── Salesforce ──────────────────────────────────────────────────────────────────────────────────
  M('salesforce', 'one-signal-is-enough', 'src/scanner.ts', '(await detectSalesforce(visit)).size >= 2', '(await detectSalesforce(visit)).size >= 1', ['dormant-and-forced'], 'one weak signal is enough to warn that Salesforce was not named'),
  M('salesforce', 'signed-in-treated-as-guest', 'src/checks/salesforce-hygiene.ts', 'if (!ctx.authenticated) {', 'if (true) {', ['signed-in'], 'guest-only checks run on signed-in scans'),
  M('salesforce', 'signed-in-pii-flagged', 'src/checks/salesforce-hygiene.ts', 'anonymous: !ctx.authenticated, path: pathOf(r.url) }', 'anonymous: true, path: pathOf(r.url) }', ['signed-in'], 'secret detection ignores sign-in state'),
  M('salesforce', 'catch-all-shell-is-registration', 'src/checks/salesforce-hygiene.ts', 'if (!alike) registration', 'if (true) registration', ['self-registration'], 'a catch-all shell counts as self-registration'),
  M('salesforce', 'any-status-is-registration', 'src/checks/salesforce-hygiene.ts', 'if (target?.status === 200 &&', 'if (target &&', ['self-registration'], 'a 404 counts as self-registration'),
  M('salesforce', 'apex-stack-frame-missed', 'src/checks/salesforce-hygiene.ts', '/\\b(?:Class|Trigger)\\.[\\w.]+: line', '/\\b(?:Klass|Trigger)\\.[\\w.]+: line', ['lwr-guest'], 'an Apex stack frame in an error is not noticed'),
  M('salesforce', 'unsettled-never-reported', 'src/checks/salesforce-hygiene.ts', 'visits.filter((v) => !v.salesforce!.settled)', 'visits.filter(() => false)', ['unsettled'], 'a page that never settled passes quietly'),
  M('salesforce', 'self-registration-not-probed', 'src/checks/salesforce-hygiene.ts', "if (!registration && surface === 'aura')", "if (!registration && false)", ['self-registration'], 'the hidden SelfRegister page is not looked for'),
  M('salesforce', 'settle-after-one-quiet-poll', 'src/checks/salesforce-hygiene.ts', 'if (quiet >= 2) return true;', 'if (quiet >= 0) return true;', ['aura-guest', 'unsettled'], 'a spinner that never clears is called settled'),

  // ── SAP Fiori ───────────────────────────────────────────────────────────────────────────────────
  M('fiori', 'token-length-ignored', 'src/checks/fiori-hygiene.ts', "if (token.length < 16)", "if (token.length < 1)", ['vulnerable-v2'], 'a short CSRF token is accepted'),
  M('fiori', 'token-variety-ignored', 'src/checks/fiori-hygiene.ts', 'new Set(token).size < 6', 'new Set(token).size < 0', ['edge-cases'], 'a low-variety CSRF token is accepted'),
  M('fiori', 'old-version-ignored', 'src/checks/fiori-hygiene.ts', 'UI5_OUT_OF_MAINTENANCE_BELOW = 96', 'UI5_OUT_OF_MAINTENANCE_BELOW = 1', ['vulnerable-v2', 'consistency'], 'an out-of-maintenance SAPUI5 is not reported'),
  M('fiori', 'review-band-ignored', 'src/checks/fiori-hygiene.ts', 'UI5_REVIEW_BELOW = 108', 'UI5_REVIEW_BELOW = 1', ['edge-cases'], 'an ageing SAPUI5 is not flagged for review'),
  M('fiori', 'blocklayer-any-size', 'src/checks/fiori-hygiene.ts', 'r.width * r.height >= viewport * 0.5', 'r.width * r.height >= 0', ['edge-cases'], 'a tiny overlay counts as a stuck block layer'),
  M('fiori', 'error-status-ignored', 'src/checks/fiori-hygiene.ts', 'if (r.status >= 400 && r.body) innererrorKinds', 'if (r.status >= 900 && r.body) innererrorKinds', ['vulnerable-v2'], 'verbose OData errors are not read'),
  M('fiori', 'batch-parts-ignored', 'src/checks/fiori-hygiene.ts', 'if (p.status === 200) addRows', 'if (p.status === 0) addRows', ['edge-cases'], 'rows inside a $batch response are not counted'),
  M('fiori', 'metadata-never-exposed', 'src/checks/fiori-hygiene.ts', 'if (res?.status === 200 && isEdmx(res.body)) exposed.add(root);', 'if (false) exposed.add(root);', ['vulnerable-v2'], '$metadata probes never report exposure'),
  M('fiori', 'service-doc-never-exposed', 'src/checks/fiori-hygiene.ts', 'if (res?.status === 200 && isServiceDoc(res.body)) docs.add(root);', 'if (false) docs.add(root);', ['vulnerable-v2'], 'service-document probes never report exposure'),
  M('fiori', 'icon-button-id-lost', 'src/checks/fiori-hygiene.ts', "add('icon-button-no-label'", "add('icon-button-no-labelX'", ['vulnerable-v2'], 'icon-only buttons are not reported'),
  M('fiori', 'table-id-lost', 'src/checks/fiori-hygiene.ts', "add('table-no-label'", "add('table-no-labelX'", ['vulnerable-v2'], 'unlabelled tables are not reported'),
  M('fiori', 'blocklayer-id-lost', 'src/checks/fiori-hygiene.ts', "add('stuck-blocklayer'", "add('stuck-blocklayerX'", ['vulnerable-v2'], 'a stuck block layer is not reported'),
  M('fiori', 'ready-after-zero-quiet-polls', 'src/checks/fiori-hygiene.ts', 'if (quiet >= 2) { settled = true; break; }', 'if (quiet >= 0) { settled = true; break; }', ['readiness'], 'the page is scanned while OData is still pending'),
  M('fiori', 'sapuibusy-not-a-spinner', 'src/checks/fiori-hygiene.ts', '.sapUiLocalBusyIndicator, .sapUiBusy,', '.sapUiLocalBusyIndicator,', ['readiness'], 'a .sapUiBusy indicator is not awaited'),
  M('fiori', 'pending-odata-ignored', 'src/checks/fiori-hygiene.ts', 'const stillBusy = pendingODataCount(visit) > 0 ||', 'const stillBusy = false ||', ['readiness'], 'unanswered OData does not hold the scan'),
  // ── AI / LLM ────────────────────────────────────────────────────────────────────────────────────
  M('ai', 'request-keys-ignored', 'src/checks/ai-hygiene.ts', 'return /^bearer\\s+\\S{16,}/i.test(auth) || !!named || query;', 'return false;', ['provider-hosts'], 'a key sent straight to a provider is not reported'),
  M('ai', 'storage-keys-ignored', 'src/checks/ai-hygiene.ts', 'if (kind) storage.push(', 'if (false) storage.push(', ['byok-storage'], 'keys in browser storage are not reported'),
  M('ai', 'wildcard-cors-ignored', 'src/checks/ai-hygiene.ts', "r.headers['access-control-allow-origin'] === '*'", "r.headers['access-control-allow-origin'] === '#'", ['endpoints-and-proxy'], 'a wildcard-CORS AI endpoint is not called an open proxy'),
  M('ai', 'everyone-is-anonymous', 'src/checks/ai-hygiene.ts', 'const anonymous = (r: CapturedResponse) => !ctx.authenticated && !ctx.hasCredentials && !hasCredential(r);', 'const anonymous = (r: CapturedResponse) => true;', ['hardened'], 'a signed-in call is treated as an open proxy'),
  M('ai', 'rate-limit-header-ignored', 'src/checks/ai-hygiene.ts', '!Object.keys(r.headers).some((h) => RATE_LIMIT_HEADER.test(h))', 'true', ['endpoints-and-proxy'], 'a rate-limited endpoint is still flagged'),
  M('ai', 'leaked-prompt-not-critical', 'src/checks/ai-hygiene.ts', "add('prompt-or-tools-exposed', leakedPrompt ? 'critical' : 'warning'", "add('prompt-or-tools-exposed', 'warning'", ['prompt-and-rag'], 'a system prompt in a response is only a warning'),
  M('ai', 'tool-schema-in-request-missed', 'src/checks/ai-hygiene.ts', '/^(?:tools|functions|function_declarations|functionDeclarations)$/.test(k) && Array.isArray(v) && v.length', '/^(?:zzz)$/.test(k) && Array.isArray(v) && v.length', ['prompt-and-rag'], 'tool definitions in a request are not noticed'),
  M('ai', 'quota-error-missed', 'src/checks/ai-hygiene.ts', '/insufficient_quota|exceeded your current quota|billing_hard_limit/i', '/zzzz-never/i', ['provider-errors'], 'a leaked quota error is not noticed'),
  M('ai', 'sanitiser-ignored', 'src/checks/ai-hygiene.ts', 'if (AI_SOURCE.test(window) && !SANITIZER.test(window)) count++;', 'if (AI_SOURCE.test(window)) count++;', ['unsafe-html'], 'a sanitised innerHTML is flagged'),
  M('ai', 'chat-controls-flagged', 'src/checks/ai-hygiene.ts', 'script,[onerror],[onload],', 'script,[onerror],[onclick],[onload],', ['unsafe-html'], 'the chat widget\'s own buttons are called unsafe model output'),
  M('ai', 'generic-path-without-shape', 'src/checks/ai-hygiene.ts', 'GENERIC_PATHS.test(pathOf(r.url)) && (aiShape(r.requestBody) || aiShape(r.body) || (sse && /POST|GET/.test(r.method)))', 'GENERIC_PATHS.test(pathOf(r.url))', ['hardened'], 'any /api/chat path counts as an LLM'),
  M('ai', 'gemini-key-without-gemini', 'src/checks/ai-hygiene.ts', 'if (geminiContext) {', 'if (true) {', ['gemini-bundle'], 'a Firebase key is called a Gemini key'),
  M('ai', 'pending-wait-skipped', 'src/checks/ai-hygiene.ts', 'while (pending() > 0 && Date.now() - started < timeoutMs)', 'while (false)', ['late-answer'], 'a late AI answer is not waited for'),
  M('core', 'session-state-timeout-fatal', 'src/scanner.ts', 'withTimeout(context.storageState(), timeoutMs).catch(() => undefined)', 'withTimeout(context.storageState(), timeoutMs)', ['session-state'], 'a slow session-state read at the end throws away a finished scan'),
  M('ai', 'unsettled-never-reported', 'src/checks/ai-hygiene.ts', 'visits.filter((v) => v.ai && !v.ai.settled)', 'visits.filter(() => false)', ['stalled'], 'an AI request that never answered passes quietly'),
  M('ai', 'always-detected', 'src/scanner.ts', '(await detectAi(visit)).signals.size > 0', 'true', ['dormant-and-forced'], 'every page is treated as using AI'),
  M('ai', 'groq-rule-broken', 'src/checks/secrets.ts', 'gsk_[A-Za-z0-9]{52}', 'gsk_[A-Za-z0-9]{53}', ['provider-key-rules'], 'Groq keys are no longer found'),
  M('ai', 'huggingface-rule-broken', 'src/checks/secrets.ts', 'hf_[A-Za-z0-9]{34}', 'hf_[A-Za-z0-9]{35}', ['provider-key-rules'], 'Hugging Face tokens are no longer found'),

  // ── Web-UI contract, fast mode, SSRF guard ──────────────────────────────────────────────────────
  M('core', 'ssrf-loopback-allowed', 'src/utils/network-guard.ts', 'a === 0 || a === 10 || a === 127 ||', 'a === 0 || a === 10 ||', ['web-ui-contract'], 'a loopback target passes the SSRF guard'),
  M('core', 'ssrf-connections-unchecked', 'src/utils/network-guard.ts', 'if (!addrs.length || addrs.some(isPrivateAddress)) {', 'if (!addrs.length) {', ['web-ui-contract'], 'the browser may reach a private address the page links or redirects to'),
  M('core', 'ssrf-browser-not-proxied', 'src/scanner.ts', 'storageState: state,\n        proxy: guard && { server: guard.server },', 'storageState: state,', ['web-ui-contract'], 'a guarded scan lets the browser connect directly'),
  M('core', 'gpc-load-not-proxied', 'src/scanner.ts', "extraHTTPHeaders: { 'sec-gpc': '1' },\n        proxy: guard && { server: guard.server },", "extraHTTPHeaders: { 'sec-gpc': '1' },", ['exposure'], 'the opt-out load bypasses the private-network guard'),
  M('core', 'fast-mode-scans-mobile', 'src/scanner.ts', 'opts.fast ? VIEWPORTS.slice(0, 1) : VIEWPORTS', 'VIEWPORTS', ['web-ui-contract'], 'fast mode still scans the mobile viewport'),
  M('core', 'guidance-lost', 'src/guidance.ts', '[/^headers\\/csp-missing$/,', '[/^headers\\/csp-missingX$/,', ['web-ui-contract'], 'a finding has no specific guidance'),
  M('core', 'baseline-everything-known', 'src/baseline.ts', 'return (seen ?? 0) < rank(f.severity);', 'return false;', ['baseline'], 'with a baseline, new problems pass'),
  M('core', 'baseline-keeps-host', 'src/baseline.ts', "text = text.replaceAll(origin, '').replaceAll(origin.replace(/^https?:\\/\\//, ''), '');", 'text = text;', ['baseline'], 'every problem is new on the next preview host'),
  M('core', 'baseline-keeps-build-hash', 'src/baseline.ts', "'$1…')\n    // Generated class names.", "'$&')\n    // Generated class names.", ['baseline'], 'every problem is new after a rebuild'),
  M('core', 'baseline-gate-ignored', 'src/reporter.ts', "findings.filter((f) => f.baseline !== 'known')", 'findings', ['baseline'], 'known problems still fail the run'),
  M('core', 'verdict-always-pass', 'src/api.ts', "const verdict = counts.critical ? 'fail' : counts.warning ? 'attention' : 'pass';", "const verdict = 'pass';", ['web-ui-contract'], 'a site with critical findings gets the verdict pass'),
];

const hash = (b: Buffer) => crypto.createHash('sha256').update(b).digest('hex');
const abs = (rel: string) => path.join(ROOT, rel);
const files = () => [...new Set(MUTANTS.map((m) => m.file))];

/** Applies a mutant to a copy of the original text, keeping its line endings. Returns null if `find` is not there exactly once. */
export function mutate(original: Buffer, m: Mutant): Buffer | null {
  const text = original.toString('utf8');
  const crlf = text.includes('\r\n');
  const lf = text.replace(/\r\n/g, '\n');
  const first = lf.indexOf(m.find);
  if (first < 0 || lf.indexOf(m.find, first + 1) >= 0) return null;
  const mutated = lf.slice(0, first) + m.replace + lf.slice(first + m.find.length);
  return Buffer.from(crlf ? mutated.replace(/\n/g, '\r\n') : mutated, 'utf8');
}

function opt(argv: string[], name: string): string | undefined {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
}

/** A copy of the repository one worker can break freely: src, scripts and test are copied, node_modules is linked. */
function makeWorkspace(n: number): string {
  const dir = path.join(WORK, `w${n}`);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  for (const name of ['src', 'scripts', 'test', 'test-fixture']) {
    fs.cpSync(path.join(ROOT, name), path.join(dir, name), { recursive: true, filter: (p) => !p.includes(`${path.sep}.results`) });
  }
  for (const name of ['package.json', 'tsconfig.json']) if (fs.existsSync(path.join(ROOT, name))) fs.copyFileSync(path.join(ROOT, name), path.join(dir, name));
  fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'), 'junction');
  return dir;
}

function changedFiles(): Set<string> {
  const git = (args: string[]) => spawnSync('git', args, { cwd: ROOT, encoding: 'utf8' }).stdout.split('\n').map((l) => l.trim().replace(/\\/g, '/')).filter(Boolean);
  return new Set([...git(['diff', '--name-only', 'HEAD']), ...git(['ls-files', '--others', '--exclude-standard'])]);
}

interface Outcome { id: string; module: string; why: string; killed: boolean; by: string; seconds: number }

function runMutant(m: Mutant, dir: string, fast: boolean): Promise<Outcome> {
  const started = Date.now();
  const target = path.join(dir, m.file);
  const original = fs.readFileSync(abs(m.file));
  fs.writeFileSync(target, mutate(original, m)!);
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [TSX, path.join(dir, 'scripts', 'verify', `${m.module}.ts`), '--quiet', '--scenario', m.scenarios.join(','), ...(fast ? ['--fast'] : [])], { cwd: dir, windowsHide: true });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill(); }, MUTANT_TIMEOUT_MS);
    child.on('close', (code) => {
      clearTimeout(timer);
      fs.writeFileSync(target, original); // leave the worker clean for its next mutant
      const killed = code !== 0;
      resolve({ id: m.id, module: m.module, why: m.why, killed, seconds: Math.round((Date.now() - started) / 1000),
        by: timedOut ? 'timed out (the scan hung)' : (/^✖ ([\w-]+)/m.exec(out)?.[1] ?? (killed ? 'crashed' : '')) });
    });
  });
}

async function run(): Promise<number> {
  const argv = process.argv.slice(2);
  const only = opt(argv, '--only')?.split(',');
  const module = opt(argv, '--module');
  let selected = MUTANTS.filter((m) => (!only || only.some((o) => m.id.startsWith(o))) && (!module || m.module === module));
  if (argv.includes('--changed')) {
    const changed = changedFiles();
    selected = selected.filter((m) => changed.has(m.file) || changed.has(`scripts/verify/${m.module}.ts`));
    console.log(changed.size ? `Changed files matched ${selected.length} mutants.` : 'No changed files found.');
  }
  const sample = Number(opt(argv, '--sample') ?? 0);
  if (sample > 0 && sample < selected.length) selected = Array.from({ length: sample }, (_, i) => selected[Math.floor((i * selected.length) / sample)]);

  if (argv.includes('--list')) {
    for (const m of selected) console.log(`${m.id.padEnd(46)} ${m.scenarios.join(',').padEnd(28)} ${m.why}`);
    console.log(`\n${selected.length} mutants`);
    return 0;
  }

  const originals = new Map(files().map((rel) => [rel, fs.readFileSync(abs(rel))]));
  const before = new Map([...originals].map(([rel, buf]) => [rel, hash(buf)]));
  const stale = MUTANTS.filter((m) => !mutate(originals.get(m.file)!, m));
  if (stale.length) {
    for (const m of stale) console.log(`✖ ${m.id}: its text was not found exactly once in ${m.file}; the source changed, so update the mutant`);
    return 1;
  }
  if (argv.includes('--check')) { console.log(`✔ all ${MUTANTS.length} mutants still match src/ exactly once`); return 0; }
  if (!selected.length) { console.log('No mutants selected.'); return 0; }

  const jobs = Math.max(1, Math.min(Number(opt(argv, '--jobs') ?? 3), selected.length));
  const fast = argv.includes('--fast');
  console.log(`== verify:mutations (${selected.length} mutants, ${jobs} at once${fast ? ', fast mode' : ''}) ==`);
  const started = Date.now();
  const queue = [...selected];
  const results: Outcome[] = [];
  const dirs = Array.from({ length: jobs }, (_, n) => makeWorkspace(n));
  try {
    await Promise.all(dirs.map(async (dir) => {
      for (let m = queue.shift(); m; m = queue.shift()) {
        const r = await runMutant(m, dir, fast);
        results.push(r);
        console.log(`${r.killed ? '✔ caught  ' : '✖ SURVIVED'} ${r.id} — ${r.why}${r.killed ? ` (by ${r.by}, ${r.seconds}s)` : ` (${r.seconds}s)`}`);
      }
    }));
  } finally {
    fs.rmSync(WORK, { recursive: true, force: true });
  }

  results.sort((a, b) => MUTANTS.findIndex((m) => m.id === a.id) - MUTANTS.findIndex((m) => m.id === b.id));
  const drift = [...originals.keys()].filter((rel) => hash(fs.readFileSync(abs(rel))) !== before.get(rel));
  const caught = results.filter((r) => r.killed).length;
  for (const mod of ['core', 'salesforce', 'fiori', 'ai'] as const) {
    const rs = results.filter((r) => r.module === mod);
    if (rs.length) console.log(`  ${mod.padEnd(11)} ${rs.filter((r) => r.killed).length}/${rs.length} caught`);
  }
  console.log(`\nverify:mutations: ${caught}/${results.length} mutants caught in ${Math.round((Date.now() - started) / 1000)}s — src/ ${drift.length ? `CHANGED: ${drift.join(', ')}` : 'untouched (mutants ran in copies)'}`);
  const json = opt(argv, '--json');
  if (json) fs.writeFileSync(json, JSON.stringify({ total: results.length, caught, results, restored: !drift.length }, null, 2));
  return caught === results.length && !drift.length ? 0 : 1;
}

main(run);
