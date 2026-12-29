/** Renders the report, with a sign-off certificate as page one, to an A4 PDF. */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { chromium } from 'playwright';
import { generateHtmlReport } from './html-reporter';
import { REPO_URL } from './reporter';
import { pageFooter } from './verdict-mark';
import type { ReportChoice } from './report';
import type { FailOn, ScanResult } from './types';

export interface GitInfo { sha?: string; branch?: string }

/**
 * Git reference of the CI run. Deliberately not read from the local working directory: a consultant
 * scanning a client URL would otherwise print an unrelated commit on the certificate.
 */
export function gitInfo(env: NodeJS.ProcessEnv = process.env): GitInfo {
  let sha = env.BYDOR_GIT_SHA || undefined;
  let branch = env.BYDOR_GIT_BRANCH || undefined;
  if (!sha && env.GITHUB_EVENT_PATH) {
    try {
      // On pull requests GITHUB_SHA is a temporary merge commit; the head commit is in the event.
      sha = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8')).pull_request?.head?.sha;
    } catch { /* fall back to GITHUB_SHA */ }
  }
  sha ||= env.GITHUB_SHA || undefined;
  branch ||= env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || undefined;
  return { sha, branch };
}

export function generateCertificateHtml(result: ScanResult, failOn: FailOn, git: GitInfo = gitInfo(), choice: ReportChoice = {}): string {
  return generateHtmlReport(result, result.targetUrl, failOn, { ...choice, certificate: git });
}

export async function writePdfCertificate(result: ScanResult, failOn: FailOn, file: string, git?: GitInfo, choice?: ReportChoice): Promise<string> {
  const target = path.resolve(file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const browser = await chromium.launch({ headless: true });
  try {
    // The report is static, so scripts stay off.
    const page = await (await browser.newContext({ javaScriptEnabled: false })).newPage();
    await page.setContent(generateCertificateHtml(result, failOn, git, choice), { waitUntil: 'load' });
    await page.pdf({ path: target, format: 'A4', printBackground: true, displayHeaderFooter: true, headerTemplate: '<span></span>', footerTemplate: pageFooter(REPO_URL), margin: { top: '14mm', bottom: '14mm', left: '14mm', right: '14mm' } });
  } finally {
    await browser.close();
  }
  return target;
}
