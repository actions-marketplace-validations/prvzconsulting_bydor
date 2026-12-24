"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
const node_util_1 = require("node:util");
const fs = __importStar(require("node:fs"));
const node_child_process_1 = require("node:child_process");
const path = __importStar(require("node:path"));
const executive_reporter_1 = require("./executive-reporter");
const html_reporter_1 = require("./html-reporter");
const config_1 = require("./config");
const auth_1 = require("./auth");
const webhook_reporter_1 = require("./webhook-reporter");
const pdf_reporter_1 = require("./pdf-reporter");
const options_1 = require("./options");
const reporter_1 = require("./reporter");
const scanner_1 = require("./scanner");
const api_1 = require("./api");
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
const OPTIONAL_PATHS = { '--html': DEFAULT_HTML, '--pdf': 'bydor-certificate.pdf', '--executive': 'bydor-executive.html' };
/** Lets `--html` and `--pdf` be used without a value: insert the default path if the next token is absent, a flag, or the URL. */
function normalizeArgv(argv) {
    const out = [];
    for (let i = 0; i < argv.length; i++) {
        out.push(argv[i]);
        if (Object.hasOwn(OPTIONAL_PATHS, argv[i])) {
            const next = argv[i + 1];
            if (next === undefined || next.startsWith('-') || /^https?:\/\//i.test(next))
                out.push(OPTIONAL_PATHS[argv[i]]);
        }
    }
    return out;
}
function openInBrowser(file) {
    const abs = path.resolve(file);
    const cmd = process.platform === 'win32' ? `start "" "${abs}"` : process.platform === 'darwin' ? `open "${abs}"` : `xdg-open "${abs}"`;
    (0, node_child_process_1.exec)(cmd, (err) => { if (err)
        console.error(`[bydor] could not open browser: ${err.message}`); });
}
async function main() {
    const { values, positionals } = (0, node_util_1.parseArgs)({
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
    const failOn = (0, options_1.parseFailOn)(values['fail-on']);
    const webhooks = (0, webhook_reporter_1.resolveWebhooks)({ slack: values['slack-webhook'], teams: values['teams-webhook'], generic: values['webhook-url'] });
    const notifyOn = (0, webhook_reporter_1.parseNotifyOn)(values['notify-on'] ?? values['slack-on']);
    const notify = async (r) => {
        const { sent, errors } = await (0, webhook_reporter_1.sendNotifications)(r, failOn, webhooks, notifyOn);
        if (sent.length)
            console.error(`[bydor] alert sent: ${sent.join(', ')}`);
        errors.forEach((e) => console.error(`[bydor] ${e}`));
    };
    const targetUrl = (0, options_1.parseTargetUrl)(positionals[0]);
    const result = await (0, scanner_1.runScan)({
        targetUrl,
        openapi: values.openapi,
        extraHeaders: (0, options_1.parseHeaders)(values.headers),
        basicAuth: (0, options_1.parseBasicAuth)(values.auth),
        maxPages: (0, options_1.parseMaxPages)(values['max-pages']),
        compliance: (0, options_1.parseCompliance)(values.compliance),
        framework: (0, options_1.parseFramework)(values.framework),
        fast: values.fast,
        blockPrivateNetworks: values['block-private-networks'],
        config: (0, config_1.loadConfig)(values.config),
        log: (m) => console.error(`[bydor] ${m}`),
        auth: (0, auth_1.resolveAuth)({ authState: values['auth-state'], loginUrl: values['login-url'], username: values.username, password: values.password }),
    }).catch(async (e) => {
        await notify((0, webhook_reporter_1.scanFailureResult)(targetUrl, e.message));
        throw e;
    });
    if (values['report-json']) {
        fs.writeFileSync(values['report-json'], JSON.stringify((0, api_1.buildReport)(result, new Date(), { failOn, runBy: values['run-by'] }), null, 2));
        console.error(`[bydor] JSON report: ${path.resolve(values['report-json'])}`);
    }
    const md = (0, reporter_1.renderMarkdown)(result, failOn);
    console.log(md);
    if (values.output)
        fs.writeFileSync(values.output, md);
    const htmlPath = values.html ?? (values.open ? DEFAULT_HTML : undefined);
    if (htmlPath) {
        fs.writeFileSync(htmlPath, (0, html_reporter_1.generateHtmlReport)(result, result.targetUrl, failOn));
        console.error(`[bydor] HTML report: ${path.resolve(htmlPath)}`);
        if (values.open)
            openInBrowser(htmlPath);
    }
    if (values.pdf)
        console.error(`[bydor] PDF certificate: ${await (0, pdf_reporter_1.writePdfCertificate)(result, failOn, values.pdf)}`);
    if (values.executive)
        console.error(`[bydor] executive report: ${await (0, executive_reporter_1.writeExecutiveReport)(result, values.executive, { failOn, runBy: values['run-by'] })}`);
    await notify(result);
    return (0, reporter_1.evaluate)(result.findings, failOn).failed ? 1 : 0;
}
main().then((c) => process.exit(c), (e) => {
    console.error(`[bydor] error: ${e.message}`);
    process.exit(2);
});
