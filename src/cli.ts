import { parseArgs } from 'node:util';
import * as fs from 'node:fs';
import { exec } from 'node:child_process';
import * as path from 'node:path';
import { writeExecutiveReport } from './executive-reporter';
import { generateHtmlReport } from './html-reporter';
import { loadConfig } from './config';
import { resolveAuth } from './auth';
import { parseNotifyOn, resolveWebhooks, scanFailureResult, sendNotifications } from './webhook-reporter';
import { writePdfCertificate } from './pdf-reporter';
import { parseBasicAuth, parseCompliance, parseFailOn, parseFramework, parseHeaders, parseMaxPages, parseTargetUrl } from './options';
import { evaluate, renderMarkdown } from './reporter';
import { runScan } from './scanner';
import { buildReport } from './api';

const USAGE = `Usage: npm run test:local -- <url> [options]

  --headers '<json>'     Extra headers for the target origin, e.g. '{"x-vercel-protection-bypass":"..."}'
  --auth user:pass       HTTP Basic Auth
  --fail-on <level>      critical (default) | warning | none
  --max-pages <n>        Pages to scan by following same-origin links (default 1)
  --auth-state <path>    Playwright storageState JSON to scan behind a login
  --login-url <url>      Form login page (or BYDOR_LOGIN_URL)
  --username <value>     Form login username (or BYDOR_USERNAME)
  --password <value>     Form login password (prefer BYDOR_PASSWORD: flags end up in shell history)
  --slack-webhook <url>  Slack alert (or BYDOR_SLACK_WEBHOOK)
  --teams-webhook <url>  Microsoft Teams alert (or BYDOR_TEAMS_WEBHOOK)
  --webhook-url <url>    Generic JSON alert (or BYDOR_WEBHOOK_URL)
  --notify-on <when>     fail (default) | all. Alias: --slack-on
  --compliance <list>    auto (default) | none | comma list of pci, hipaa, gdpr, a11y. A named list forces
                         those checks on every page and skips the rest. Hygiene checks, not certification.
                           pci    PCI-DSS v4.0 checkout hygiene     hipaa  HIPAA portal hygiene + PHI masking
                           gdpr   pre-consent trackers (passive)    a11y   WCAG 2.0/2.1/2.2 A+AA via axe-core
  --fast                 Quick check: desktop viewport only, 5s ceiling on stalled waits (for development)
  --block-private-networks  Refuse targets, and block every connection, on private/loopback/link-local addresses
  --report-json <file>   Write the web-UI report (plain summary, how-to-fix steps and a snippet on every finding)
  --framework <mode>     auto (default) | fiori | salesforce | ai. SAP Fiori / SAPUI5 and Salesforce Experience Cloud
                         checks run automatically when the framework is detected; a name forces that one.
  --openapi <path|url>   OpenAPI 3 / Swagger 2 JSON: run read-only API QA checks on its GET operations
  --config <path>        Allowlist file (default .bydor.json)
  --output <file>        Also write the Markdown report to this file
  --html [path]          Write a self-contained HTML report (default bydor-report.html)
  --open                 Write bydor-report.html (unless --html path given) and open it in the default browser
  --pdf [path]           Write a PDF sign-off certificate (default bydor-certificate.pdf)
  --executive [path]     Write the report for non-technical readers (default bydor-executive.html; a .pdf name writes a PDF)
  --run-by <name>        Name printed on the executive report
  -h, --help
Exit code: 0 pass, 1 gate failed, 2 error.`;

const DEFAULT_HTML = 'bydor-report.html';
const OPTIONAL_PATHS: Record<string, string> = { '--html': DEFAULT_HTML, '--pdf': 'bydor-certificate.pdf', '--executive': 'bydor-executive.html' };

/** Lets `--html` and `--pdf` be used without a value: insert the default path if the next token is absent, a flag, or the URL. */
function normalizeArgv(argv: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    out.push(argv[i]);
    if (Object.hasOwn(OPTIONAL_PATHS, argv[i])) {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('-') || /^https?:\/\//i.test(next)) out.push(OPTIONAL_PATHS[argv[i]]);
    }
  }
  return out;
}

function openInBrowser(file: string): void {
  const abs = path.resolve(file);
  const cmd = process.platform === 'win32' ? `start "" "${abs}"` : process.platform === 'darwin' ? `open "${abs}"` : `xdg-open "${abs}"`;
  exec(cmd, (err) => { if (err) console.error(`[bydor] could not open browser: ${err.message}`); });
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    args: normalizeArgv(process.argv.slice(2)),
    allowPositionals: true,
    options: {
      headers: { type: 'string' },
      auth: { type: 'string' },
      'fail-on': { type: 'string', default: 'critical' },
      config: { type: 'string', default: '.bydor.json' },
      output: { type: 'string' },
      html: { type: 'string' },
      pdf: { type: 'string' },
      executive: { type: 'string' },
      'run-by': { type: 'string' },
      'max-pages': { type: 'string' },
      openapi: { type: 'string' },
      compliance: { type: 'string' },
      framework: { type: 'string' },
      'auth-state': { type: 'string' },
      fast: { type: 'boolean' },
      'block-private-networks': { type: 'boolean' },
      'report-json': { type: 'string' },
      'login-url': { type: 'string' },
      username: { type: 'string' },
      password: { type: 'string' },
      'slack-webhook': { type: 'string' },
      'teams-webhook': { type: 'string' },
      'webhook-url': { type: 'string' },
      'notify-on': { type: 'string' },
      'slack-on': { type: 'string' },
      open: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help || positionals.length === 0) {
    console.log(USAGE);
    return values.help ? 0 : 2;
  }
  const failOn = parseFailOn(values['fail-on']);
  const webhooks = resolveWebhooks({ slack: values['slack-webhook'], teams: values['teams-webhook'], generic: values['webhook-url'] });
  const notifyOn = parseNotifyOn(values['notify-on'] ?? values['slack-on']);
  const notify = async (r: Parameters<typeof sendNotifications>[0]) => {
    const { sent, errors } = await sendNotifications(r, failOn, webhooks, notifyOn);
    if (sent.length) console.error(`[bydor] alert sent: ${sent.join(', ')}`);
    errors.forEach((e) => console.error(`[bydor] ${e}`));
  };
  const targetUrl = parseTargetUrl(positionals[0]);
  const result = await runScan({
    targetUrl,
    openapi: values.openapi,
    extraHeaders: parseHeaders(values.headers),
    basicAuth: parseBasicAuth(values.auth),
    maxPages: parseMaxPages(values['max-pages']),
    compliance: parseCompliance(values.compliance),
    framework: parseFramework(values.framework),
    fast: values.fast,
    blockPrivateNetworks: values['block-private-networks'],
    config: loadConfig(values.config as string),
    log: (m) => console.error(`[bydor] ${m}`),
    auth: resolveAuth({ authState: values['auth-state'], loginUrl: values['login-url'], username: values.username, password: values.password }),
  }).catch(async (e) => {
    await notify(scanFailureResult(targetUrl, (e as Error).message));
    throw e;
  });
  if (values['report-json']) {
    fs.writeFileSync(values['report-json'], JSON.stringify(buildReport(result, new Date(), { failOn, runBy: values['run-by'] }), null, 2));
    console.error(`[bydor] JSON report: ${path.resolve(values['report-json'])}`);
  }
  const md = renderMarkdown(result, failOn);
  console.log(md);
  if (values.output) fs.writeFileSync(values.output, md);
  const htmlPath = values.html ?? (values.open ? DEFAULT_HTML : undefined);
  if (htmlPath) {
    fs.writeFileSync(htmlPath, generateHtmlReport(result, result.targetUrl, failOn));
    console.error(`[bydor] HTML report: ${path.resolve(htmlPath)}`);
    if (values.open) openInBrowser(htmlPath);
  }
  if (values.pdf) console.error(`[bydor] PDF certificate: ${await writePdfCertificate(result, failOn, values.pdf)}`);
  if (values.executive) console.error(`[bydor] executive report: ${await writeExecutiveReport(result, values.executive, { failOn, runBy: values['run-by'] })}`);
  await notify(result);
  return evaluate(result.findings, failOn).failed ? 1 : 0;
}

main().then((c) => process.exit(c), (e) => {
  console.error(`[bydor] error: ${(e as Error).message}`);
  process.exit(2);
});
