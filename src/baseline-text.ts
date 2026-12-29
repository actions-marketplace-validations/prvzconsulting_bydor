/** The words every report uses about a baseline, so they all say the same thing. */
import type { BaselineState, BaselineSummary, ScanResult } from './types';

export const STATE_LABEL: Record<BaselineState, string> = {
  'still-present': 'Still present', 'not-found': 'Not found in this scan', 'not-rechecked': 'Not rechecked',
};

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

export function baselineLines(result: Pick<ScanResult, 'baseline' | 'findings'>): string[] {
  const b = result.baseline;
  if (!b) return [];
  const known = result.findings.filter((f) => f.baseline === 'known');
  const critical = known.filter((f) => f.severity === 'critical').length;
  const places = (state: BaselineState) => b.entries.filter((e) => e.state === state).reduce((sum, e) => sum + e.places, 0);
  const d = b.pagesDiffer;
  const mismatch = d && `This run does not match the baseline's pages: ${[d.added && `${plural(d.added, 'page')} loaded now ${d.added === 1 ? 'is' : 'are'} not in it`,
    d.missing && `${plural(d.missing, 'page')} in it ${d.missing === 1 ? 'was' : 'were'} not loaded now`].filter(Boolean).join(', and ')}.${
    d.added && b.new ? ' A problem marked new may have been there before.' : ''}`;
  return [
    `Compared with the baseline saved ${b.savedAt}: ${plural(b.new, 'new problem')}, ${b.known} known.`,
    ...(!b.new && known.length ? [`No new problems; ${critical ? `${critical} known critical` : plural(known.length, 'known problem')} still present.`] : []),
    `Of the places in the baseline: ${places('still-present')} still present, ${places('not-found')} not found in this scan, ${places('not-rechecked')} not rechecked.`,
    ...(mismatch ? [mismatch] : []),
    ...(b.currentBydor ? [`The baseline was saved with Bydor ${b.bydor} and this is ${b.currentBydor}: changed wording can make an old problem look new. Save it again if so.`] : []),
  ];
}

/** A person's word is only shown where Bydor could not look, and always as theirs. */
export function statementOf(b: BaselineSummary, state: BaselineState): string {
  return state === 'not-rechecked' && b.confirmed ? `${b.confirmed.by} states this is fixed (${b.confirmed.date}). Not verified by Bydor.` : '';
}
