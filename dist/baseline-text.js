"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.STATE_LABEL = void 0;
exports.baselineLines = baselineLines;
exports.statementOf = statementOf;
exports.STATE_LABEL = {
    'still-present': 'Still present', 'not-found': 'Not found in this scan', 'not-rechecked': 'Not rechecked',
};
const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;
function baselineLines(result) {
    const b = result.baseline;
    if (!b)
        return [];
    const known = result.findings.filter((f) => f.baseline === 'known');
    const critical = known.filter((f) => f.severity === 'critical').length;
    const places = (state) => b.entries.filter((e) => e.state === state).reduce((sum, e) => sum + e.places, 0);
    return [
        `Compared with the baseline saved ${b.savedAt}: ${plural(b.new, 'new problem')}, ${b.known} known.`,
        ...(!b.new && known.length ? [`No new problems; ${critical ? `${critical} known critical` : plural(known.length, 'known problem')} still present.`] : []),
        `Of the places in the baseline: ${places('still-present')} still present, ${places('not-found')} not found in this scan, ${places('not-rechecked')} not rechecked.`,
        ...(b.currentBydor ? [`The baseline was saved with Bydor ${b.bydor} and this is ${b.currentBydor}: changed wording can make an old problem look new. Save it again if so.`] : []),
    ];
}
/** A person's word is only shown where Bydor could not look, and always as theirs. */
function statementOf(b, state) {
    return state === 'not-rechecked' && b.confirmed ? `${b.confirmed.by} states this is fixed (${b.confirmed.date}). Not verified by Bydor.` : '';
}
