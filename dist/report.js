"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.reportIssues = reportIssues;
exports.chooseIssues = chooseIssues;
exports.placesOf = placesOf;
exports.renderReportMarkdown = renderReportMarkdown;
exports.buildReportJson = buildReportJson;
/**
 * The report a person puts together: the issues they ticked, in full or as a summary. HTML, PDF, Markdown and JSON are all
 * written from the same choice. The verdict and counts always come from the whole scan, and the report says what was left out.
 */
const node_crypto_1 = require("node:crypto");
const secrets_1 = require("./checks/secrets");
const baseline_text_1 = require("./baseline-text");
const reporter_1 = require("./reporter");
const untested_1 = require("./untested");
const types_1 = require("./types");
const phi_mask_1 = require("./utils/phi-mask");
const titles_1 = require("./utils/titles");
/** The issues a reader can choose from, in report order. */
function reportIssues(result) {
    const rank = { critical: 0, warning: 1, info: 2, pass: 3 };
    return [...result.findings]
        .sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id))
        .map((f) => ({
        ...f,
        key: (0, node_crypto_1.createHash)('sha1').update(JSON.stringify([f.id, f.severity, (0, titles_1.problemTitle)(f.title), f.remediation])).digest('hex').slice(0, 12),
        elements: f.items?.length ?? 1,
    }));
}
function chooseIssues(result, choice = {}) {
    const all = reportIssues(result);
    const wanted = choice.include && new Set(choice.include);
    const chosen = wanted ? all.filter((i) => wanted.has(i.key)) : all;
    const problems = (list) => list.filter((i) => i.severity !== 'pass');
    const left = problems(all).filter((i) => !chosen.includes(i));
    const parts = ['critical', 'warning', 'info'].map((s) => [s, left.filter((i) => i.severity === s).length]).filter(([, n]) => n);
    const omitted = left.length
        ? `This report includes ${problems(chosen).length} of ${problems(all).length} issues. Left out: ${parts.map(([s, n]) => `${n} ${s}`).join(', ')}.${left.some((i) => i.severity === 'critical') ? ` Critical issues not shown: ${left.filter((i) => i.severity === 'critical').map((i) => i.title).join('; ')}.` : ''}`
        : '';
    return { chosen, omitted, total: problems(all).length, included: problems(chosen).length };
}
/**
 * An issue's pages and places for printing. When every place is on the same pages they are named once, for the whole issue;
 * otherwise each place carries its own.
 */
function placesOf(issue, target) {
    const labels = (urls = []) => urls.map((u) => (0, reporter_1.routeLabel)(u, target));
    const items = issue.items ?? [{ what: issue.detail, pages: issue.routes }];
    const shared = new Set(items.map((i) => JSON.stringify(i.pages))).size <= 1;
    return { pages: shared ? labels(issue.routes) : [], places: items.map((i) => ({ what: i.what, pages: shared ? [] : labels(i.pages) })) };
}
function renderReportMarkdown(input, failOn, choice = {}) {
    const result = (0, phi_mask_1.maskResult)(input);
    const v = (0, reporter_1.evaluate)(result.findings, failOn);
    const { chosen, omitted } = chooseIssues(result, choice);
    const target = (0, phi_mask_1.maskSensitive)((0, secrets_1.redactUrl)(result.targetUrl));
    // Text from a scanned page stays text: no tags, and nothing that starts a heading or a link.
    const text = (s) => s.replace(/[\\`*_[\]<>#|]/g, '\\$&').replace(/\r?\n/g, ' ');
    const out = [
        `# Bydor report: ${v.failedOnMerits || v.critical ? 'FAIL' : 'PASS'}`,
        '',
        `${text(target)} · ${result.pages.length} page(s) · ${v.critical} critical, ${v.warning} warning, ${v.info} info, ${v.pass} passed`,
        ...(result.signedIn ? ['', 'Scanned signed in.'] : []),
        ...(result.performanceChecked ? ['', text(result.performanceChecked)] : []),
        ...(result.pageSelection ? ['', text(result.pageSelection)] : []),
        ...(omitted ? ['', `**${text(omitted)}**`] : []),
        ...(v.info ? ['', reporter_1.INFO_NOTE] : []),
        ...(0, baseline_text_1.baselineLines)(result).flatMap((l) => ['', text(l)]),
        ...(result.baseline?.entries.length ? ['', ...result.baseline.entries.map((e) => `- ${text(e.rule)}: ${baseline_text_1.STATE_LABEL[e.state]}, ${e.places} place(s). ${text((0, baseline_text_1.statementOf)(result.baseline, e.state))}`.trimEnd())] : []),
    ];
    for (const i of chosen.filter((x) => x.severity !== 'pass')) {
        out.push('', `## ${i.severity.toUpperCase()}${i.baseline ? ` (${i.baseline})` : ''}: ${text(i.title)}`, `${types_1.CATEGORIES[i.category].group} · ${types_1.CATEGORIES[i.category].label} · ${text(i.id)}`);
        if (choice.detail === 'summary') {
            out.push(`${i.routes?.length ?? 0} page(s)`);
            continue;
        }
        const { pages, places } = placesOf(i, result.targetUrl);
        if (result.pages.length > 1 && pages.length)
            out.push('', `Pages: ${text(pages.join(', '))}`);
        out.push('', 'Problem:', ...places.map((p) => `- ${p.pages.length ? `${text(p.pages.join(', '))}: ` : ''}${text(p.what)}`));
        if (choice.fixes !== false)
            out.push('', `How to fix: ${text(i.remediation)}`);
    }
    const passed = chosen.filter((x) => x.severity === 'pass');
    if (passed.length)
        out.push('', '## Passed', ...passed.map((i) => `- ${text(i.title)}`));
    const untested = (0, untested_1.untestedPages)(result, (u) => (0, reporter_1.routeLabel)(u, result.targetUrl));
    if (untested.length)
        out.push('', `## ${untested_1.NOT_TESTED_TITLE}`, untested_1.NOT_TESTED_NOTE, '', ...untested.map((u) => `- ${text(u.where)}: ${text((0, untested_1.untestedText)(u))}`));
    return `${out.join('\n')}\n`;
}
function buildReportJson(input, failOn, choice = {}) {
    const result = (0, phi_mask_1.maskResult)(input);
    const v = (0, reporter_1.evaluate)(result.findings, failOn);
    const { chosen, omitted, total, included } = chooseIssues(result, choice);
    return {
        targetUrl: (0, phi_mask_1.maskSensitive)((0, secrets_1.redactUrl)(result.targetUrl)), verdict: v.failedOnMerits || v.critical ? 'FAIL' : 'PASS',
        baseline: result.baseline,
        counts: { critical: v.critical, warning: v.warning, info: v.info, pass: v.pass }, pages: result.pages,
        selection: { included, total, note: omitted },
        notClicked: result.notClicked,
        pageSelection: result.pageSelection,
        signedIn: result.signedIn,
        performanceChecked: result.performanceChecked,
        performanceOnly: result.performanceOnly,
        issues: chosen.map(({ location: _l, routes, detail, items, remediation, ...i }) => ({
            ...i, pages: routes ?? [],
            ...(choice.detail === 'summary' ? {} : { detail, items, ...(choice.fixes === false ? {} : { remediation }) }),
        })),
    };
}
