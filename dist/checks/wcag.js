"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkWcag = exports.WCAG_TAGS = void 0;
exports.selectorOf = selectorOf;
exports.violationsToFindings = violationsToFindings;
/**
 * WCAG 2.0/2.1/2.2 (A and AA) checks, run by axe-core through @axe-core/playwright on the desktop page.
 * Critical and serious violations are findings; moderate and minor ones are only counted.
 * Automated testing covers a subset of WCAG, so a pass is not a conformance claim.
 */
const playwright_1 = require("@axe-core/playwright");
const async_1 = require("../utils/async");
exports.WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const AXE_TIMEOUT_MS = 45_000;
const MAX_RULE_FINDINGS = 20;
const MAX_SELECTORS = 3;
/** One selector per node. Targets inside iframes or shadow roots are arrays, which axe nests. */
function selectorOf(target) {
    const flat = (t) => (Array.isArray(t) ? t.flatMap(flat) : [String(t)]);
    const s = flat(target).join(' >> ');
    return s.length > 100 ? `${s.slice(0, 99)}…` : s;
}
/** Turns axe violations into findings. Pure, so it can be tested without a browser. */
function violationsToFindings(violations, location) {
    const out = [];
    const counts = { moderate: 0, minor: 0 };
    const rules = { moderate: new Set(), minor: new Set() };
    const blocking = violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
    for (const v of violations) {
        if (v.impact === 'critical' || v.impact === 'serious')
            continue;
        const k = v.impact === 'moderate' ? 'moderate' : 'minor';
        counts[k] += v.nodes.length;
        rules[k].add(v.id);
    }
    for (const v of blocking.slice(0, MAX_RULE_FINDINGS)) {
        const selectors = [...new Set(v.nodes.map((n) => selectorOf(n.target)))];
        const shown = selectors.slice(0, MAX_SELECTORS).map((s) => `\`${s}\``).join(', ');
        const critical = v.impact === 'critical';
        out.push({
            id: 'a11y/wcag-violation',
            category: 'a11y',
            severity: critical ? 'critical' : 'warning',
            title: `WCAG: ${v.help}`,
            detail: `Rule \`${v.id}\` (${v.impact}) on ${v.nodes.length} element(s): ${shown}${selectors.length > MAX_SELECTORS ? ` (+${selectors.length - MAX_SELECTORS} more)` : ''}. Details: ${v.helpUrl}`,
            remediation: `Fix the listed elements. Guidance and examples: ${v.helpUrl}`,
            location,
        });
    }
    if (blocking.length > MAX_RULE_FINDINGS) {
        out.push({
            id: 'a11y/wcag-violation', category: 'a11y', severity: 'warning',
            title: `WCAG: ${blocking.length - MAX_RULE_FINDINGS} more rule(s) violated`,
            detail: 'Only the first rules are listed individually. Run axe directly for the full list.',
            remediation: 'Fix the listed rules first, then re-run the scan.', location,
        });
    }
    const minor = counts.moderate + counts.minor;
    if (minor) {
        const parts = [
            counts.moderate ? `${counts.moderate} moderate element(s) (${[...rules.moderate].sort().join(', ')})` : '',
            counts.minor ? `${counts.minor} minor element(s) (${[...rules.minor].sort().join(', ')})` : '',
        ].filter(Boolean);
        out.push({
            id: 'a11y/wcag-summary', category: 'a11y', severity: 'info',
            title: 'Lower-impact WCAG issues (not blocking)',
            detail: `${parts.join('; ')}.`,
            remediation: 'Review these when convenient; they do not affect the gate.', location,
        });
    }
    if (!out.length) {
        out.push({
            id: 'a11y/ok', category: 'a11y', severity: 'pass', title: 'No WCAG violations found by axe-core',
            detail: 'axe-core found no WCAG 2.0/2.1/2.2 A or AA violations on this page. Automated tests cover only part of WCAG; manual review is still needed.', remediation: '—', location,
        });
    }
    return out;
}
const checkWcag = async (ctx) => {
    const visit = ctx.visits.find((v) => v.name === 'desktop') ?? ctx.visits[0];
    try {
        const results = await (0, async_1.withTimeout)(new playwright_1.AxeBuilder({ page: visit.page }).withTags(exports.WCAG_TAGS).options({ resultTypes: ['violations'] }).analyze(), AXE_TIMEOUT_MS, 'axe-core did not finish in time');
        return violationsToFindings(results.violations, ctx.targetUrl);
    }
    catch (e) {
        return [{
                id: 'a11y/not-analyzed', category: 'a11y', severity: 'info', title: 'A page could not be checked for accessibility',
                detail: `axe-core could not run: ${e.message.split('\n')[0].slice(0, 200)}.`, remediation: 'Check this page manually.', location: ctx.targetUrl,
            }];
    }
};
exports.checkWcag = checkWcag;
