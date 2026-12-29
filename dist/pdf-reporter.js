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
exports.gitInfo = gitInfo;
exports.generateCertificateHtml = generateCertificateHtml;
exports.writePdfCertificate = writePdfCertificate;
/** Renders the report, with a sign-off certificate as page one, to an A4 PDF. */
const fs = __importStar(require("node:fs"));
const path = __importStar(require("node:path"));
const playwright_1 = require("playwright");
const html_reporter_1 = require("./html-reporter");
const reporter_1 = require("./reporter");
const verdict_mark_1 = require("./verdict-mark");
/**
 * Git reference of the CI run. Deliberately not read from the local working directory: a consultant
 * scanning a client URL would otherwise print an unrelated commit on the certificate.
 */
function gitInfo(env = process.env) {
    let sha = env.BYDOR_GIT_SHA || undefined;
    let branch = env.BYDOR_GIT_BRANCH || undefined;
    if (!sha && env.GITHUB_EVENT_PATH) {
        try {
            // On pull requests GITHUB_SHA is a temporary merge commit; the head commit is in the event.
            sha = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8')).pull_request?.head?.sha;
        }
        catch { /* fall back to GITHUB_SHA */ }
    }
    sha ||= env.GITHUB_SHA || undefined;
    branch ||= env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || undefined;
    return { sha, branch };
}
function generateCertificateHtml(result, failOn, git = gitInfo(), choice = {}) {
    return (0, html_reporter_1.generateHtmlReport)(result, result.targetUrl, failOn, { ...choice, certificate: git });
}
async function writePdfCertificate(result, failOn, file, git, choice) {
    const target = path.resolve(file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const browser = await playwright_1.chromium.launch({ headless: true });
    try {
        // The report is static, so scripts stay off.
        const page = await (await browser.newContext({ javaScriptEnabled: false })).newPage();
        await page.setContent(generateCertificateHtml(result, failOn, git, choice), { waitUntil: 'load' });
        await page.pdf({ path: target, format: 'A4', printBackground: true, displayHeaderFooter: true, headerTemplate: '<span></span>', footerTemplate: (0, verdict_mark_1.pageFooter)(reporter_1.REPO_URL), margin: { top: '14mm', bottom: '14mm', left: '14mm', right: '14mm' } });
    }
    finally {
        await browser.close();
    }
    return target;
}
