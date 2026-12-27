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
const core = __importStar(require("@actions/core"));
const github = __importStar(require("@actions/github"));
const fs = __importStar(require("node:fs"));
const path = __importStar(require("node:path"));
const html_reporter_1 = require("./html-reporter");
const baseline_1 = require("./baseline");
const baseline_github_1 = require("./baseline-github");
const config_1 = require("./config");
const auth_1 = require("./auth");
const webhook_reporter_1 = require("./webhook-reporter");
const pdf_reporter_1 = require("./pdf-reporter");
const options_1 = require("./options");
const reporter_1 = require("./reporter");
const scanner_1 = require("./scanner");
async function main() {
    const targetUrl = (0, options_1.parseTargetUrl)(core.getInput('target-url', { required: true }));
    const failOn = (0, options_1.parseFailOn)(core.getInput('fail-on'));
    const extraHeaders = (0, options_1.parseHeaders)(core.getInput('extra-headers'));
    const basicAuth = (0, options_1.parseBasicAuth)(core.getInput('basic-auth'));
    const maxPages = (0, options_1.parseMaxPages)(core.getInput('max-pages'));
    // Keep credentials out of the logs.
    Object.values(extraHeaders).forEach((v) => core.setSecret(v));
    if (basicAuth)
        core.setSecret(basicAuth.password);
    const webhooks = (0, webhook_reporter_1.resolveWebhooks)({
        slack: core.getInput('slack-webhook'),
        teams: core.getInput('teams-webhook'),
        generic: core.getInput('webhook-url'),
    });
    Object.values(webhooks).forEach((v) => v && core.setSecret(v));
    const notifyOn = (0, webhook_reporter_1.parseNotifyOn)(core.getInput('notify-on') || core.getInput('slack-on'));
    const notify = async (r) => {
        const { sent, errors } = await (0, webhook_reporter_1.sendNotifications)(r, failOn, webhooks, notifyOn);
        if (sent.length)
            core.info(`Alert sent: ${sent.join(', ')}`);
        errors.forEach((e) => core.warning(e));
    };
    const loginPassword = core.getInput('login-password') || process.env.BYDOR_PASSWORD;
    if (loginPassword)
        core.setSecret(loginPassword);
    const config = (0, config_1.loadConfig)(core.getInput('config-path') || '.bydor.json');
    const scanned = await (async () => {
        const auth = (0, auth_1.resolveAuth)({
            authState: core.getInput('auth-state'),
            loginUrl: core.getInput('login-url'),
            username: core.getInput('login-username'),
            password: core.getInput('login-password'),
        });
        return (0, scanner_1.runScan)({
            openapi: core.getInput('openapi') || undefined, targetUrl, extraHeaders, basicAuth, config, maxPages, auth,
            pages: core.getMultilineInput('pages'),
            secondAuth: core.getInput('second-auth-state') ? { storageStatePath: core.getInput('second-auth-state') } : undefined,
            frameworks: (0, options_1.parseFramework)(core.getInput('framework')),
            disabledChecks: (0, options_1.parseDisabledChecks)(core.getInput('disable-checks')),
            log: (m) => core.info(m),
        });
    })().catch(async (e) => {
        await notify((0, webhook_reporter_1.scanFailureResult)(targetUrl, e.message));
        throw e;
    });
    const token = core.getInput('github-token') || process.env.GITHUB_TOKEN || '';
    const savePath = core.getInput('save-baseline');
    if (savePath) {
        const written = (0, baseline_1.writeBaseline)(savePath, scanned);
        core.setOutput('baseline-path', written);
        core.info(`Baseline written to ${written}. Upload it, then commit it to use it.`);
    }
    const baselinePath = core.getInput('baseline');
    let result = scanned;
    if (baselinePath) {
        const loaded = await (0, baseline_github_1.actionBaseline)(baselinePath, github.context, async (repoPath, ref) => {
            const { data } = await github.getOctokit(token).rest.repos.getContent({ ...github.context.repo, path: repoPath, ref, mediaType: { format: 'raw' } });
            return String(data);
        });
        if (loaded.warning)
            core.warning(loaded.warning);
        if (loaded.baseline) {
            core.info(`Baseline read from ${loaded.from}.`);
            result = (0, baseline_1.compareWithBaseline)(scanned, loaded.baseline, core.getInput('confirm-fixed'));
        }
    }
    const htmlPath = path.resolve(core.getInput('html-report-path') || 'bydor-report.html');
    try {
        fs.mkdirSync(path.dirname(htmlPath), { recursive: true });
        fs.writeFileSync(htmlPath, (0, html_reporter_1.generateHtmlReport)(result, targetUrl, failOn));
        core.setOutput('html-report-path', htmlPath);
        core.info(`HTML report written to ${htmlPath}`);
    }
    catch (e) {
        core.warning(`Could not write HTML report: ${e.message}`);
    }
    const pdfPath = core.getInput('pdf-report');
    if (pdfPath) {
        try {
            const written = await (0, pdf_reporter_1.writePdfCertificate)(result, failOn, pdfPath);
            core.setOutput('pdf-report', written);
            core.info(`PDF certificate written to ${written}`);
        }
        catch (e) {
            core.warning(`Could not write PDF certificate: ${e.message}`);
        }
    }
    await notify(result);
    await (0, reporter_1.publishToGitHub)(result, failOn, token);
}
main().catch((e) => core.setFailed(`Bydor error: ${e.message}`));
