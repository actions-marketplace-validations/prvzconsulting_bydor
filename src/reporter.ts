import * as core from '@actions/core';
import * as github from '@actions/github';
import { redactUrl } from './checks/secrets';
import { maskResult, maskSensitive } from './utils/phi-mask';
import { CATEGORIES, type FailOn, type Finding, type ScanResult, type Severity } from './types';

export const MARKER = '<!-- bydor-report -->';

const ICON: Record<Severity, string> = { critical: '🔴 Critical', warning: '🟡 Warning', info: '🔵 Info', pass: '🟢 Pass' };
const ORDER: Record<Severity, number> = { critical: 0, warning: 1, info: 2, pass: 3 };

export const EARLY_ADOPTER_NOTE = 'Hosted Bydor (bydor.dev) is coming soon: join the 6-month free early-access list';
export const CONTACT_URL = 'mailto:support@prvzconsulting.com?subject=Bydor%20SMB%20Early%20Adopter%20Beta';

export interface Verdict {
  critical: number;
  warning: number;
  info: number;
  pass: number;
  failed: boolean;
}

export function evaluate(findings: Finding[], failOn: FailOn): Verdict {
  const critical = findings.filter((f) => f.severity === 'critical').length;
  const warning = findings.filter((f) => f.severity === 'warning').length;
  const info = findings.filter((f) => f.severity === 'info').length;
  const pass = findings.filter((f) => f.severity === 'pass').length;
  const failed = failOn === 'none' ? false : failOn === 'warning' ? critical + warning > 0 : critical > 0;
  return { critical, warning, info, pass, failed };
}

/** Text quoted from a scanned page must not become HTML or notify someone in a GitHub comment. Code spans are left as written. */
const inert = (s: string) => s.split(/(`[^`\n]*`)/).map((part, i) => (i % 2 ? part : part.replace(/</g, '&lt;').replace(/@(?=\w)/g, '@\u200b'))).join('');
const cell = (s: string) => inert(s).replace(/\r?\n/g, '<br>').replace(/\|/g, '\\|');

/** Path for same-origin pages, full URL otherwise. */
export function routeLabel(url: string, target: string): string {
  try {
    const u = new URL(url);
    return u.origin === new URL(target).origin ? u.pathname + u.search + u.hash : url;
  } catch {
    return url;
  }
}

export function routeList(f: Finding, target: string, max = 3): string {
  const routes = f.routes ?? [];
  return routes.slice(0, max).map((r) => routeLabel(r, target)).join(', ') + (routes.length > max ? ` (+${routes.length - max} more)` : '');
}

/** Shown wherever a report has Info items, so a doubt is not read as a verdict. */
export const INFO_NOTE = 'Info items are for you to check. Some are only possible problems that Bydor cannot confirm. They never change the result.';

// GitHub rejects comments over 65536 characters.
const MAX_CELL = 600;
const MAX_ROWS_CHARS = 60_000;

export function renderMarkdown(input: ScanResult, failOn: FailOn): string {
  // Whatever a check produced, patient identifiers and card numbers never reach a PR comment or job summary.
  const result = maskResult(input);
  const v = evaluate(result.findings, failOn);
  const head = v.failed ? '❌ FAIL' : v.warning > 0 ? '⚠️ PASS (with warnings)' : '✅ PASS';
  const rows = [...result.findings]
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.id.localeCompare(b.id))
    .map((f) => `| ${ICON[f.severity]} | ${CATEGORIES[f.category].group} · ${CATEGORIES[f.category].summary} | ${cell(f.title)}<br><sub>\`${f.id}\`${result.pages.length > 1 ? ` on ${cell(routeList(f, result.targetUrl))}` : ''}</sub> | ${cell(f.detail.length > MAX_CELL ? `${f.detail.slice(0, MAX_CELL)}… (every item is in the HTML and JSON reports)` : f.detail)} | ${cell(f.remediation)} |`);
  let size = 0;
  const shown = rows.filter((r) => (size += r.length + 1) <= MAX_ROWS_CHARS);
  if (shown.length < rows.length) shown.push(`| … | | ${rows.length - shown.length} more row(s) omitted; see the HTML report | | |`);
  return [
    MARKER,
    `## ${head} — Bydor Release Gate`,
    '',
    `**Target:** \`${maskSensitive(redactUrl(result.targetUrl))}\` · **Pages scanned:** ${result.pages.length}${result.signedIn ? ' · **Scanned signed in**' : ''} · **Fail on:** \`${failOn}\` · 🔴 ${v.critical} critical · 🟡 ${v.warning} warning · 🔵 ${v.info} info · 🟢 ${v.pass} passed` +
      (result.ignoredCount ? ` · ${result.ignoredCount} ignored by allowlist` : ''),
    ...(result.performanceChecked ? ['', result.performanceChecked] : []),
    '',
    ...(v.info ? [`> 🔵 ${INFO_NOTE}`, ''] : []),
    '| Status | Area | Check | Finding | Fix |',
    '|---|---|---|---|---|',
    ...shown,
    '',
    `<sub>Bydor v1 · scanned in ${(result.durationMs / 1000).toFixed(1)}s · black-box, self-contained, no telemetry. Allowlist findings via \`.bydor.json\` (\`ignoreRules\`, \`ignorePatterns\`).</sub>`,
    '',
    `<sub>${EARLY_ADOPTER_NOTE} · [Contact us](${CONTACT_URL})</sub>`,
    '',
  ].join('\n');
}

async function upsertPrComment(markdown: string, token: string): Promise<void> {
  const pr = github.context.payload.pull_request?.number ?? github.context.payload.issue?.number;
  if (!pr) {
    core.info('No pull request in event context; skipping PR comment (report is in the job summary).');
    return;
  }
  const octokit = github.getOctokit(token);
  const { owner, repo } = github.context.repo;
  const comments = await octokit.paginate(octokit.rest.issues.listComments, { owner, repo, issue_number: pr, per_page: 100 });
  const existing = comments.find((c) => c.body?.includes(MARKER));
  if (existing) await octokit.rest.issues.updateComment({ owner, repo, comment_id: existing.id, body: markdown });
  else await octokit.rest.issues.createComment({ owner, repo, issue_number: pr, body: markdown });
}

/** GitHub Actions publishing: job summary + single upserted PR comment + setFailed when threshold is met. */
export async function publishToGitHub(result: ScanResult, failOn: FailOn, token: string): Promise<Verdict> {
  const markdown = renderMarkdown(result, failOn);
  const v = evaluate(result.findings, failOn);
  core.setOutput('verdict', v.failed ? 'fail' : 'pass');
  core.setOutput('critical-count', String(v.critical));
  core.setOutput('warning-count', String(v.warning));

  if (process.env.GITHUB_STEP_SUMMARY) {
    await core.summary.addRaw(markdown, true).write().catch((e) => core.warning(`Could not write job summary: ${e}`));
  }
  console.log(markdown);

  if (process.env.GITHUB_EVENT_PATH && token) {
    try {
      await upsertPrComment(markdown, token);
    } catch (e) {
      core.warning(`Could not post PR comment (fork PRs and read-only tokens cannot): ${(e as Error).message}`);
    }
  }
  if (v.failed) {
    core.setFailed(`Bydor gate failed: ${v.critical} critical, ${v.warning} warning finding(s) (fail-on: ${failOn}).`);
  }
  return v;
}
