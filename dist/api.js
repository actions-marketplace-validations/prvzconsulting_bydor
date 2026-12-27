"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.toBaseline = exports.parseBaseline = exports.guidanceFor = exports.SCAN_REPORT_VERSION = void 0;
exports.buildReport = buildReport;
exports.scanFailureReport = scanFailureReport;
exports.runScan = runScan;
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
const baseline_1 = require("./baseline");
Object.defineProperty(exports, "parseBaseline", { enumerable: true, get: function () { return baseline_1.parseBaseline; } });
Object.defineProperty(exports, "toBaseline", { enumerable: true, get: function () { return baseline_1.toBaseline; } });
const guidance_1 = require("./guidance");
Object.defineProperty(exports, "guidanceFor", { enumerable: true, get: function () { return guidance_1.guidanceFor; } });
const options_1 = require("./options");
const scanner_1 = require("./scanner");
const types_1 = require("./types");
exports.SCAN_REPORT_VERSION = 1;
const ORDER = { critical: 0, warning: 1, info: 2, pass: 3 };
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** Adds guidance to every finding and builds the summary. Pure: used by `runScan` and by tests. */
function buildReport(result, scannedAt = new Date()) {
    const findings = [...result.findings]
        .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
        .map((f) => {
        const cat = types_1.CATEGORIES[f.category];
        const guide = (0, guidance_1.guidanceFor)(f);
        return { ...f, area: `${cat.group} · ${cat.summary}`, plainSummary: guide.plainSummary, howToFix: guide.howToFix, fixSnippet: guide.fixSnippet };
    });
    const counts = { critical: 0, warning: 0, info: 0, pass: 0 };
    for (const f of findings)
        counts[f.severity]++;
    const verdict = counts.critical ? 'fail' : counts.warning ? 'attention' : 'pass';
    const frameworksDetected = ['fiori', 'salesforce', 'ai']
        .filter((c) => findings.some((f) => f.category === c && f.id !== `${c}/not-settled`))
        .map((c) => types_1.CATEGORIES[c].summary);
    const top = findings.find((f) => f.severity === 'critical') ?? findings.find((f) => f.severity === 'warning');
    const plainSummary = [
        `Bydor scanned ${plural(result.pages.length, 'page')} of ${result.targetUrl} in ${Math.max(1, Math.round(result.durationMs / 1000))} seconds without changing anything.`,
        verdict === 'pass' ? 'Nothing serious was found.'
            : `It found ${plural(counts.critical, 'serious problem')} and ${plural(counts.warning, 'item')} worth fixing.`,
        top ? `Start with: ${top.title}.` : '',
    ].filter(Boolean).join(' ');
    return {
        schemaVersion: exports.SCAN_REPORT_VERSION, targetUrl: result.targetUrl, scannedAt: scannedAt.toISOString(), durationMs: result.durationMs,
        pages: result.pages, verdict, counts, frameworksDetected, plainSummary, ignoredCount: result.ignoredCount, findings, pageSelection: result.pageSelection, signedIn: result.signedIn, performanceChecked: result.performanceChecked, performanceOnly: result.performanceOnly,
        ...(result.baseline ? { baseline: result.baseline } : {}),
        ...(result.notClicked ? { notClicked: result.notClicked } : {}),
    };
}
/** The report to show when a scan could not run at all. */
function scanFailureReport(targetUrl, message) {
    const failure = {
        id: 'scan/failed', category: 'layout', severity: 'critical', title: 'The scan could not be completed', detail: message,
        remediation: 'Check the address is reachable from where Bydor runs, then try again.', location: targetUrl,
    };
    return buildReport({ targetUrl, pages: [], findings: [failure], ignoredCount: 0, durationMs: 0 });
}
async function runScan(config) {
    const bydor = { ignoreRules: config.ignoreRules ?? [], ignorePatterns: config.ignorePatterns ?? [] };
    // Read before the scan, so a damaged baseline is refused at once.
    const baseline = typeof config.baseline === 'string' ? (0, baseline_1.parseBaseline)(config.baseline) : config.baseline;
    const result = await (0, scanner_1.runScan)({
        targetUrl: (0, options_1.parseTargetUrl)(config.targetUrl),
        extraHeaders: config.headers ?? {},
        basicAuth: typeof config.basicAuth === 'string' ? (0, options_1.parseBasicAuth)(config.basicAuth) : config.basicAuth,
        config: bydor,
        maxPages: (0, options_1.parseMaxPages)(config.maxPages === undefined ? undefined : String(config.maxPages)),
        pages: config.pages,
        openapi: config.openapi,
        auth: config.auth,
        secondAuth: config.secondAuth,
        frameworks: (0, options_1.parseFramework)(config.framework),
        disabledChecks: (0, options_1.parseDisabledChecks)(config.disableChecks),
        blockPrivateNetworks: config.blockPrivateNetworks,
        fast: config.fast,
        deadlineMs: config.deadlineMs,
        log: config.log,
        onPage: config.onPage,
    });
    const compared = baseline ? (0, baseline_1.compareWithBaseline)(result, baseline, config.confirmFixedBy) : result;
    return { ...buildReport(compared), baselineFile: (0, baseline_1.toBaseline)(result) };
}
