#!/usr/bin/env node
import { parseArgs } from 'node:util';
import * as fs from 'node:fs';
import { exec } from 'node:child_process';
import * as path from 'node:path';
import { generateHtmlReport } from './html-reporter';
import { compareWithBaseline, DEFAULT_BASELINE, loadBaseline, writeBaseline } from './baseline';
import { baselineLines } from './baseline-text';
import { loadConfig } from './config';
import { resolveAuth } from './auth';
import { ensureBrowser } from './browser';
import { parseNotifyOn, resolveWebhooks, scanFailureResult, sendNotifications } from './webhook-reporter';
import { writePdfCertificate } from './pdf-reporter';
import { PERF_CHECKS } from './types';
import { parseBasicAuth, parseDisabledChecks, parseFailOn, parseFramework, parseHeaders, parseMaxPages, parseTargetUrl } from './options';
import { evaluate, renderMarkdown } from './reporter';
import { runScan } from './scanner';
import { buildReport } from './api';

const USAGE = `Usage: bydor <url> --framework web [options]
       bydor perf <check> <url> [options]

  perf <check>           Performance only, no security checks. <check>: all | compression | caching | images |
                         scripts | repeated-calls | dev-build, or a comma list. Information only.

  --headers '<json>'     Extra headers for the target origin, e.g. '{"x-vercel-protection-bypass":"..."}'
  --auth user:pass       HTTP Basic Auth
  --fail-on <level>      critical (default) | warning | none
  --max-pages <n>        Pages to scan by following same-origin links (default 1)
  --page <address>       Also scan this address of the site (repeat for more). All listed ones are scanned
  --pages-file <file>    Addresses to scan, one per line
  --auth-state <path>    Playwright storageState JSON to scan behind a login
  --second-auth-state <path>  A second user's session: checks they cannot read what the first one saw
  --login-url <url>      Form login page (or BYDOR_LOGIN_URL)
  --username <value>     Form login username (or BYDOR_USERNAME)
  --password <value>     Form login password (prefer BYDOR_PASSWORD: flags end up in shell history)
  --slack-webhook <url>  Slack alert (or BYDOR_SLACK_WEBHOOK)
  --teams-webhook <url>  Microsoft Teams alert (or BYDOR_TEAMS_WEBHOOK)
  --webhook-url <url>    Generic JSON alert (or BYDOR_WEBHOOK_URL)
  --notify-on <when>     fail (default) | all. Alias: --slack-on
  --framework <name>     Required: web | salesforce | fiori | ai | hipaa | pci | gdpr | wcag, or a comma list.
                         Basic checks always run; anything else runs only when named. 'web' adds nothing.
                         performance (or perf-<check>) alone runs only performance; web,performance runs both.
                         pci (PCI-DSS), hipaa, gdpr, wcag (WCAG 2.x): technical checks, not certification.
                         fiori is SAP Fiori / SAPUI5; salesforce is Experience Cloud / LWC.
  --disable-checks <a,b> Switch single checks off for this scan. The report lists them.
  --openapi <path|url>   OpenAPI 3 / Swagger 2 JSON: run read-only API QA checks on its GET operations
  --baseline <file>      Fail only on findings that are not in this baseline
  --save-baseline [path] Save this run as the baseline (default bydor-baseline.json). The run itself does not fail
  --confirm-fixed <name> With --baseline: your statement that fixes are done, shown only for what was not rechecked
  --config <path>        Allowlist file (default .bydor.json)
  --output <file>        Also write the Markdown report to this file
  --html [path]          Write a self-contained HTML report (default bydor-report.html)
  --open                 Write bydor-report.html (unless --html path given) and open it in the default browser
  --pdf [path]           Write a PDF sign-off certificate (default bydor-certificate.pdf)
  -h, --help
  -v, --version
Exit code: 0 pass, 1 gate failed, 2 error.`;

/** `perf <check|all> <url>` is short for `<url> --framework perf-<check>`. */
function perfCommand(argv: string[]): string[] {
  if (argv[0] !== 'perf') return argv;
  const [, what, ...rest] = argv;
  const names = (what ?? '').split(',').filter(Boolean);
  if (!names.length || names.some((n) => n !== 'all' && !(PERF_CHECKS as readonly string[]).includes(n))) throw new Error(`Use: perf <all|${PERF_CHECKS.join('|')}> <url>`);
  return [...rest, '--framework', names.map((n) => (n === 'all' ? 'performance' : `perf-${n}`)).join(',')];
}

const DEFAULT_HTML = 'bydor-report.html';
const OPTIONAL_PATHS: Record<string, string> = { '--html': DEFAULT_HTML, '--pdf': 'bydor-certificate.pdf', '--save-baseline': DEFAULT_BASELINE };

/** Lets `--html`, `--pdf` and `--save-baseline` be used without a value: insert the default path if the next token is absent, a flag, or the URL. */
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

/** One address per line. A line starting with "# " is a comment; "#/orders" is a screen. */
function readPages(file: string): string[] {
  let text: string;
  try { text = fs.readFileSync(file, 'utf8'); } catch { throw new Error(`Could not read the pages file "${file}".`); }
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^#(?:\s|$)/.test(l));
  if (!lines.length) throw new Error(`The pages file "${file}" lists no address.`);
  return lines;
}

function openInBrowser(file: string): void {
  const abs = path.resolve(file);
  const cmd = process.platform === 'win32' ? `start "" "${abs}"` : process.platform === 'darwin' ? `open "${abs}"` : `xdg-open "${abs}"`;
  exec(cmd, (err) => { if (err) console.error(`[bydor] could not open browser: ${err.message}`); });
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    args: normalizeArgv(perfCommand(process.argv.slice(2))),
    allowPositionals: true,
    options: {
      headers: { type: 'string' },
      auth: { type: 'string' },
      'fail-on': { type: 'string', default: 'critical' },
      config: { type: 'string', default: '.bydor.json' },
      output: { type: 'string' },
      html: { type: 'string' },
      pdf: { type: 'string' },
      'max-pages': { type: 'string' },
      page: { type: 'string', multiple: true },
      'pages-file': { type: 'string' },
      openapi: { type: 'string' },
      framework: { type: 'string' },
      'disable-checks': { type: 'string' },
      'auth-state': { type: 'string' },
      'second-auth-state': { type: 'string' },
      fast: { type: 'boolean' },
      'block-private-networks': { type: 'boolean' },
      'report-json': { type: 'string' },
      baseline: { type: 'string' },
      'save-baseline': { type: 'string' },
      'confirm-fixed': { type: 'string' },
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
      version: { type: 'boolean', short: 'v' },
    },
  });
  if (values.version) {
    console.log((require('../package.json') as { version: string }).version);
    return 0;
  }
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
  const config: Parameters<typeof runScan>[0] = {
    pages: [...(values.page ?? []), ...(values['pages-file'] ? readPages(values['pages-file']) : [])],
    secondAuth: values['second-auth-state'] ? { storageStatePath: values['second-auth-state'] } : undefined,
    targetUrl,
    openapi: values.openapi,
    extraHeaders: parseHeaders(values.headers),
    basicAuth: parseBasicAuth(values.auth),
    maxPages: parseMaxPages(values['max-pages']),
    frameworks: parseFramework(values.framework),
    disabledChecks: parseDisabledChecks(values['disable-checks']),
    fast: values.fast,
    blockPrivateNetworks: values['block-private-networks'],
    config: loadConfig(values.config as string),
    log: (m) => console.error(`[bydor] ${m}`),
    auth: resolveAuth({ authState: values['auth-state'], loginUrl: values['login-url'], username: values.username, password: values.password }),
  };
  const scanned = await ensureBrowser((m) => console.error(`[bydor] ${m}`)).then(() => runScan(config)).catch(async (e) => {
    await notify(scanFailureResult(targetUrl, (e as Error).message));
    throw e;
  });
  // Saved from the scan itself, so what is already known never drops out of a refreshed file.
  if (values['save-baseline']) console.error(`[bydor] baseline saved: ${writeBaseline(values['save-baseline'], scanned)}`);
  const loaded = values.baseline ? loadBaseline(values.baseline) : {};
  if (loaded.warning) console.error(`[bydor] warning: ${loaded.warning}`);
  if (values['confirm-fixed'] && !loaded.baseline) console.error('[bydor] warning: --confirm-fixed is only used with a baseline.');
  const result = loaded.baseline ? compareWithBaseline(scanned, loaded.baseline, values['confirm-fixed']) : scanned;
  baselineLines(result).forEach((l) => console.error(`[bydor] ${l}`));
  if (values['report-json']) {
    fs.writeFileSync(values['report-json'], JSON.stringify(buildReport(result), null, 2));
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
  await notify(result);
  // Choosing a baseline accepts what this run found.
  if (values['save-baseline']) return 0;
  return evaluate(result.findings, failOn).failed ? 1 : 0;
}

main().then((c) => process.exit(c), (e) => {
  console.error(`[bydor] error: ${(e as Error).message}`);
  process.exit(2);
});
