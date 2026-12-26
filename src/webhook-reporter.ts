/** Optional alerts to URLs the operator supplies. A webhook URL is a secret and is never printed. */
import { redactUrl } from './checks/secrets';
import { maskResult, maskSensitive } from './utils/phi-mask';
import { evaluate, routeList } from './reporter';
import type { FailOn, Finding, ScanResult } from './types';

export type NotifyOn = 'all' | 'fail';
export interface WebhookTargets { slack?: string; teams?: string; generic?: string }

export function parseNotifyOn(v: string | undefined): NotifyOn {
  const s = (v ?? '').trim().toLowerCase() || 'fail';
  if (s === 'all' || s === 'fail') return s;
  throw new Error(`Invalid notify-on "${v}". Use 'all' or 'fail'.`);
}

export function resolveWebhooks(inputs: WebhookTargets, env: NodeJS.ProcessEnv = process.env): WebhookTargets {
  return {
    slack: inputs.slack || env.BYDOR_SLACK_WEBHOOK || undefined,
    teams: inputs.teams || env.BYDOR_TEAMS_WEBHOOK || undefined,
    generic: inputs.generic || env.BYDOR_WEBHOOK_URL || undefined,
  };
}

export const shouldNotify = (failed: boolean, notifyOn: NotifyOn): boolean => notifyOn === 'all' || failed;

export function runUrl(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const { GITHUB_SERVER_URL: server, GITHUB_REPOSITORY: repo, GITHUB_RUN_ID: id } = env;
  return server && repo && id ? `${server}/${repo}/actions/runs/${id}` : undefined;
}

/** Stands in for a report when the scan itself fails, so a site that is down still raises an alert. */
export function scanFailureResult(targetUrl: string, reason: string): ScanResult {
  return {
    targetUrl, pages: [], ignoredCount: 0, durationMs: 0,
    findings: [{
      id: 'scan/failed', category: 'layout', severity: 'critical', title: 'Bydor could not scan the site',
      detail: reason.split('\n')[0].slice(0, 500), remediation: 'Check that the site is up, reachable and that any login still works.',
    }],
  };
}

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

function summarize(input: ScanResult, failOn: FailOn) {
  const result = maskResult(input);
  const v = evaluate(result.findings, failOn);
  const target = maskSensitive(redactUrl(result.targetUrl));
  const issues = result.findings
    .filter((f) => f.severity === 'critical' || f.severity === 'warning')
    .sort((a, b) => Number(a.baseline === 'known') - Number(b.baseline === 'known') || (a.severity === b.severity ? a.id.localeCompare(b.id) : a.severity === 'critical' ? -1 : 1));
  const title = `${v.failed ? '❌ FAIL' : '✅ PASS'} — Bydor Release Gate`;
  const counts = `${v.critical} critical · ${v.warning} warning · ${v.info} info · ${v.pass} passed · ${result.pages.length} page(s) scanned${result.baseline ? ` · ${result.baseline.new} new, ${result.baseline.known} known` : ''}`;
  const where = (f: Finding) => (result.pages.length > 1 && f.routes?.length ? ` (${routeList(f, result.targetUrl)})` : '');
  const top = issues.slice(0, 5).map((f) => ({ icon: f.severity === 'critical' ? '🔴' : '🟡', text: clip(`${f.title}${where(f)}`, 200), id: f.id }));
  return { v, target, title, counts, top, more: issues.length - top.length };
}

const slackEscape = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export function buildSlackPayload(result: ScanResult, failOn: FailOn, run?: string) {
  const s = summarize(result, failOn);
  const section = (text: string) => ({ type: 'section', text: { type: 'mrkdwn', text: clip(text, 3000) } });
  const blocks: unknown[] = [
    { type: 'header', text: { type: 'plain_text', text: s.title } },
    section(`*Target:* ${slackEscape(s.target)}\n${s.counts}`),
  ];
  if (s.top.length) {
    blocks.push(section(s.top.map((f) => `${f.icon} ${slackEscape(f.text)} \`${f.id}\``).join('\n') + (s.more > 0 ? `\n…and ${s.more} more` : '')));
  }
  if (run) blocks.push(section(`<${run}|View run>`));
  return { text: `${s.title}: ${slackEscape(s.target)}`, blocks };
}

export function buildTeamsPayload(result: ScanResult, failOn: FailOn, run?: string) {
  const s = summarize(result, failOn);
  // TextBlocks render Markdown; keep scanned text from forming links.
  const plain = (t: string) => t.replace(/([\\`*_[\]()])/g, '\\$1');
  const block = (text: string, extra: Record<string, unknown> = {}) => ({ type: 'TextBlock', text, wrap: true, ...extra });
  const body = [
    block(s.title, { size: 'Large', weight: 'Bolder', color: s.v.failed ? 'Attention' : 'Good' }),
    block(`Target: ${plain(s.target)}`),
    block(s.counts, { isSubtle: true }),
    ...s.top.map((f) => block(`${f.icon} ${plain(f.text)} — ${f.id}`)),
    ...(s.more > 0 ? [block(`…and ${s.more} more`, { isSubtle: true })] : []),
  ];
  return {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      contentUrl: null,
      content: {
        $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
        type: 'AdaptiveCard',
        version: '1.4',
        body,
        ...(run ? { actions: [{ type: 'Action.OpenUrl', title: 'View run', url: run }] } : {}),
      },
    }],
  };
}

export function buildJsonPayload(input: ScanResult, failOn: FailOn, run?: string) {
  const result = maskResult(input);
  const v = evaluate(result.findings, failOn);
  return {
    targetUrl: maskSensitive(redactUrl(result.targetUrl)),
    verdict: v.failed ? 'fail' : 'pass',
    pagesScanned: result.pages.length,
    counts: { critical: v.critical, warning: v.warning, info: v.info, pass: v.pass },
    ...(result.baseline ? { baseline: result.baseline } : {}),
    findings: result.findings
      .filter((f) => f.severity !== 'pass')
      .map(({ id, category, severity, title, detail, remediation, routes, baseline }) => ({ id, category, severity, title, detail, remediation, routes: routes ?? [], ...(baseline ? { baseline } : {}) })),
    runUrl: run ?? null,
  };
}

/** Posts to every configured target. Returns human-readable errors, which never contain the URL. */
export async function sendNotifications(
  result: ScanResult,
  failOn: FailOn,
  targets: WebhookTargets,
  notifyOn: NotifyOn,
  run: string | undefined = runUrl(),
): Promise<{ sent: string[]; errors: string[] }> {
  const sent: string[] = [];
  const errors: string[] = [];
  if (!shouldNotify(evaluate(result.findings, failOn).failed, notifyOn)) return { sent, errors };
  const jobs: [string, string | undefined, unknown][] = [
    ['Slack', targets.slack, buildSlackPayload(result, failOn, run)],
    ['Teams', targets.teams, buildTeamsPayload(result, failOn, run)],
    ['JSON', targets.generic, buildJsonPayload(result, failOn, run)],
  ];
  await Promise.all(jobs.map(async ([name, url, payload]) => {
    if (!url) return;
    if (!/^https?:\/\//i.test(url) || !URL.canParse(url)) return void errors.push(`${name} webhook is not a valid http(s) URL.`);
    try {
      const res = await fetch(url, {
        method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10_000),
        headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
      });
      if (res.ok) sent.push(name);
      else errors.push(`${name} webhook returned HTTP ${res.status}.`);
    } catch (e) {
      // Fetch error messages can quote the URL; report only the error type.
      errors.push(`${name} webhook request failed (${(e as Error).name}).`);
    }
  }));
  return { sent, errors };
}
