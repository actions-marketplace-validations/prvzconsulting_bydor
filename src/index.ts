import * as core from '@actions/core';
import * as github from '@actions/github';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { generateHtmlReport } from './html-reporter';
import { compareWithBaseline, writeBaseline } from './baseline';
import { actionBaseline } from './baseline-github';
import { loadConfig } from './config';
import { resolveAuth } from './auth';
import { parseNotifyOn, resolveWebhooks, scanFailureResult, sendNotifications } from './webhook-reporter';
import { writePdfCertificate } from './pdf-reporter';
import { parseBasicAuth, parseDisabledChecks, parseFailOn, parseFramework, parseHeaders, parseMaxPages, parseTargetUrl } from './options';
import { publishToGitHub } from './reporter';
import { runScan } from './scanner';

async function main(): Promise<void> {
  const targetUrl = parseTargetUrl(core.getInput('target-url', { required: true }));
  const failOn = parseFailOn(core.getInput('fail-on'));
  const extraHeaders = parseHeaders(core.getInput('extra-headers'));
  const basicAuth = parseBasicAuth(core.getInput('basic-auth'));
  const maxPages = parseMaxPages(core.getInput('max-pages'));
  // Keep credentials out of the logs.
  Object.values(extraHeaders).forEach((v) => core.setSecret(v));
  if (basicAuth) core.setSecret(basicAuth.password);

  const webhooks = resolveWebhooks({
    slack: core.getInput('slack-webhook'),
    teams: core.getInput('teams-webhook'),
    generic: core.getInput('webhook-url'),
  });
  Object.values(webhooks).forEach((v) => v && core.setSecret(v));
  const notifyOn = parseNotifyOn(core.getInput('notify-on') || core.getInput('slack-on'));
  const notify = async (r: Parameters<typeof sendNotifications>[0]) => {
    const { sent, errors } = await sendNotifications(r, failOn, webhooks, notifyOn);
    if (sent.length) core.info(`Alert sent: ${sent.join(', ')}`);
    errors.forEach((e) => core.warning(e));
  };
  const loginPassword = core.getInput('login-password') || process.env.BYDOR_PASSWORD;
  if (loginPassword) core.setSecret(loginPassword);

  const config = loadConfig(core.getInput('config-path') || '.bydor.json');
  const scanned = await (async () => {
    const auth = resolveAuth({
      authState: core.getInput('auth-state'),
      loginUrl: core.getInput('login-url'),
      username: core.getInput('login-username'),
      password: core.getInput('login-password'),
    });
    return runScan({
      openapi: core.getInput('openapi') || undefined, targetUrl, extraHeaders, basicAuth, config, maxPages, auth,
      pages: core.getMultilineInput('pages'),
      secondAuth: core.getInput('second-auth-state') ? { storageStatePath: core.getInput('second-auth-state') } : undefined,
      frameworks: parseFramework(core.getInput('framework')),
      disabledChecks: parseDisabledChecks(core.getInput('disable-checks')),
      log: (m) => core.info(m),
    });
  })().catch(async (e) => {
    await notify(scanFailureResult(targetUrl, (e as Error).message));
    throw e;
  });
  const token = core.getInput('github-token') || process.env.GITHUB_TOKEN || '';
  const savePath = core.getInput('save-baseline');
  if (savePath) {
    const written = writeBaseline(savePath, scanned);
    core.setOutput('baseline-path', written);
    core.info(`Baseline written to ${written}. Upload it, then commit it to use it.`);
  }
  const baselinePath = core.getInput('baseline');
  let result = scanned;
  if (baselinePath) {
    const loaded = await actionBaseline(baselinePath, github.context, async (repoPath, ref) => {
      const { data } = await github.getOctokit(token).rest.repos.getContent({ ...github.context.repo, path: repoPath, ref, mediaType: { format: 'raw' } });
      return String(data);
    });
    if (loaded.warning) core.warning(loaded.warning);
    if (loaded.baseline) {
      core.info(`Baseline read from ${loaded.from}.`);
      result = compareWithBaseline(scanned, loaded.baseline, core.getInput('confirm-fixed'));
    }
  }
  const htmlPath = path.resolve(core.getInput('html-report-path') || 'bydor-report.html');
  try {
    fs.mkdirSync(path.dirname(htmlPath), { recursive: true });
    fs.writeFileSync(htmlPath, generateHtmlReport(result, targetUrl, failOn));
    core.setOutput('html-report-path', htmlPath);
    core.info(`HTML report written to ${htmlPath}`);
  } catch (e) {
    core.warning(`Could not write HTML report: ${(e as Error).message}`);
  }
  const pdfPath = core.getInput('pdf-report');
  if (pdfPath) {
    try {
      const written = await writePdfCertificate(result, failOn, pdfPath);
      core.setOutput('pdf-report', written);
      core.info(`PDF certificate written to ${written}`);
    } catch (e) {
      core.warning(`Could not write PDF certificate: ${(e as Error).message}`);
    }
  }
  await notify(result);
  await publishToGitHub(result, failOn, token);
}

main().catch((e) => core.setFailed(`Bydor error: ${(e as Error).message}`));
