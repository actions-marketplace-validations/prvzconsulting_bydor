/**
 * Programmatic entry point for a web UI or any other host: `runScan(config)` returns a `ScanReport` with a plain-language
 * summary and, on every finding, a plain explanation, step-by-step fix and a code snippet to start from.
 *
 *   import { runScan } from 'bydor/dist/api';
 *   const report = await runScan({ targetUrl: 'https://example.com', blockPrivateNetworks: true });
 *
 * Read-only, like the CLI. Throws (with credentials scrubbed) if the target cannot be scanned; use `scanFailureReport`
 * to turn that into a report-shaped answer.
 */
import { compareWithBaseline, parseBaseline, toBaseline, type Baseline } from './baseline';
import { guidanceFor, type Guidance } from './guidance';
import { parseBasicAuth, parseDisabledChecks, parseFramework, parseMaxPages, parseTargetUrl } from './options';
import { runScan as scanSite } from './scanner';
import type { AuthOptions } from './auth';
import { CATEGORIES, type BydorConfig, type FailOn, type Finding, type ScanResult, type Severity } from './types';
import type { ScanProgress } from './scanner';

export const SCAN_REPORT_VERSION = 1;

export interface ScanConfig {
  targetUrl: string;
  /** Pages to scan by following same-origin links. Default 1. */
  maxPages?: number;
  /** Addresses of the same site to scan after the target, all of them. */
  pages?: string[];
  /** Headers sent to the target origin only (preview tokens and the like). */
  headers?: Record<string, string>;
  basicAuth?: { username: string; password: string } | string;
  /** Sign in first. Either a Playwright storage-state file or a login form. */
  auth?: AuthOptions;
  /** A second user's storage-state file. With `auth`, checks that they cannot read what the first user saw. */
  secondAuth?: { storageStatePath: string };
  /** Required: `web`, `salesforce`, `fiori`, `ai`, `hipaa`, `pci`, `gdpr`, `wcag`, or a comma list. */
  framework: string;
  /** Comma list of check names to switch off for this scan. */
  disableChecks?: string;
  openapi?: string;
  ignoreRules?: string[];
  ignorePatterns?: string[];
  /** Refuse private, loopback and link-local targets and block the browser from reaching them. Turn on for any scan a stranger can start. */
  blockPrivateNetworks?: boolean;
  /** Desktop only, with a 5 second ceiling on stalled waits. For quick checks. */
  fast?: boolean;
  deadlineMs?: number;
  /** A baseline saved from an earlier report's run, as the file's text or parsed. Findings are then marked new or known. */
  baseline?: string | Baseline;
  /** Name of a person who states the fixes are done. Shown only against places this scan did not recheck. */
  confirmFixedBy?: string;
  log?: (message: string) => void;
  onPage?: (progress: ScanProgress) => void;
}

export interface ReportFinding extends Finding {
  /** The area label, such as "Security · Headers/Exposure". */
  area: string;
  /** One or two sentences a non-engineer can follow. */
  plainSummary: string;
  /** Ordered steps. */
  howToFix: string[];
  /** Something to start from. Not guaranteed to fit your stack as is. */
  fixSnippet: Guidance['fixSnippet'];
}

export interface ScanReport {
  schemaVersion: typeof SCAN_REPORT_VERSION;
  targetUrl: string;
  /** The browser was signed in for this scan. */
  signedIn?: boolean;
  scannedAt: string;
  durationMs: number;
  pages: string[];
  /** fail: a critical finding. attention: warnings only. pass: nothing above info. */
  verdict: 'pass' | 'attention' | 'fail';
  counts: Record<Severity, number>;
  /** Framework modules that found something to look at on the site (SAP Fiori, Salesforce, AI / LLM). */
  frameworksDetected: string[];
  plainSummary: string;
  ignoredCount: number;
  findings: ReportFinding[];
  baseline?: ScanResult['baseline'];
  /** Buttons and forms seen and not used, page by page. */
  notClicked?: ScanResult['notClicked'];
  /** What to save if this run is chosen as the baseline. */
  baselineFile?: Baseline;
  pageSelection?: string;
  performanceChecked?: string;
  performanceOnly?: boolean;
}

const ORDER: Record<Severity, number> = { critical: 0, warning: 1, info: 2, pass: 3 };
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Adds guidance to every finding and builds the summary. Pure: used by `runScan` and by tests. */
export function buildReport(result: ScanResult, scannedAt = new Date()): ScanReport {
  const findings: ReportFinding[] = [...result.findings]
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
    .map((f) => {
      const cat = CATEGORIES[f.category];
      const guide = guidanceFor(f);
      return { ...f, area: `${cat.group} · ${cat.summary}`, plainSummary: guide.plainSummary, howToFix: guide.howToFix, fixSnippet: guide.fixSnippet };
    });
  const counts: Record<Severity, number> = { critical: 0, warning: 0, info: 0, pass: 0 };
  for (const f of findings) counts[f.severity]++;
  const verdict = counts.critical ? 'fail' : counts.warning ? 'attention' : 'pass';
  const frameworksDetected = (['fiori', 'salesforce', 'ai'] as const)
    .filter((c) => findings.some((f) => f.category === c && f.id !== `${c}/not-settled`))
    .map((c) => CATEGORIES[c].summary);
  const top = findings.find((f) => f.severity === 'critical') ?? findings.find((f) => f.severity === 'warning');
  const plainSummary = [
    `Bydor scanned ${plural(result.pages.length, 'page')} of ${result.targetUrl} in ${Math.max(1, Math.round(result.durationMs / 1000))} seconds without changing anything.`,
    verdict === 'pass' ? 'Nothing serious was found.'
      : `It found ${plural(counts.critical, 'serious problem')} and ${plural(counts.warning, 'item')} worth fixing.`,
    top ? `Start with: ${top.title}.` : '',
  ].filter(Boolean).join(' ');
  return {
    schemaVersion: SCAN_REPORT_VERSION, targetUrl: result.targetUrl, scannedAt: scannedAt.toISOString(), durationMs: result.durationMs,
    pages: result.pages, verdict, counts, frameworksDetected, plainSummary, ignoredCount: result.ignoredCount, findings, pageSelection: result.pageSelection, signedIn: result.signedIn, performanceChecked: result.performanceChecked, performanceOnly: result.performanceOnly,
    ...(result.baseline ? { baseline: result.baseline } : {}),
    ...(result.notClicked ? { notClicked: result.notClicked } : {}),
  };
}

/** The report to show when a scan could not run at all. */
export function scanFailureReport(targetUrl: string, message: string): ScanReport {
  const failure: Finding = {
    id: 'scan/failed', category: 'layout', severity: 'critical', title: 'The scan could not be completed', detail: message,
    remediation: 'Check the address is reachable from where Bydor runs, then try again.', location: targetUrl,
  };
  return buildReport({ targetUrl, pages: [], findings: [failure], ignoredCount: 0, durationMs: 0 });
}

export async function runScan(config: ScanConfig): Promise<ScanReport> {
  const bydor: BydorConfig = { ignoreRules: config.ignoreRules ?? [], ignorePatterns: config.ignorePatterns ?? [] };
  // Read before the scan, so a damaged baseline is refused at once.
  const baseline = typeof config.baseline === 'string' ? parseBaseline(config.baseline) : config.baseline;
  const result = await scanSite({
    targetUrl: parseTargetUrl(config.targetUrl),
    extraHeaders: config.headers ?? {},
    basicAuth: typeof config.basicAuth === 'string' ? parseBasicAuth(config.basicAuth) : config.basicAuth,
    config: bydor,
    maxPages: parseMaxPages(config.maxPages === undefined ? undefined : String(config.maxPages)),
    pages: config.pages,
    openapi: config.openapi,
    auth: config.auth,
    secondAuth: config.secondAuth,
    frameworks: parseFramework(config.framework),
    disabledChecks: parseDisabledChecks(config.disableChecks),
    blockPrivateNetworks: config.blockPrivateNetworks,
    fast: config.fast,
    deadlineMs: config.deadlineMs,
    log: config.log,
    onPage: config.onPage,
  });
  const compared = baseline ? compareWithBaseline(result, baseline, config.confirmFixedBy) : result;
  return { ...buildReport(compared), baselineFile: toBaseline(result) };
}

export type { Baseline, Guidance };
export { guidanceFor, parseBaseline, toBaseline };
