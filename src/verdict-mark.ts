/**
 * The Bydor mark, a dam gate seen from the side inside a shield, and the verdict pane built on it: gate down when the
 * release is held back, gate up when it goes through. Inline SVG with no ids, so the report stays one offline file and
 * the mark can appear more than once in it.
 */
export type GateState = 'held' | 'blocked' | 'passed';

const SHIELD = 'M75 5 145 30V92C145 135 115 163 75 177 35 163 5 135 5 92V30Z';
// Deep water held on the left, a safe level on the right; with the gate up, one level right across.
const HELD_WATER = 'M10 61H61V171C35 158 10 132 10 92ZM89 127H141C135 147 115 163 89 171Z';
const FLOWING_WATER = 'M9 104H141C135 138 112 162 75 174 38 162 15 138 9 104Z';

export function gateMark(state: GateState, size: number): string {
  const passed = state === 'passed';
  return `<svg class="mark ${state}" width="${Math.round((size * 150) / 182)}" height="${size}" viewBox="0 0 150 182" aria-hidden="true">`
    + `<path class="water" d="${passed ? FLOWING_WATER : HELD_WATER}"/>`
    + `<rect class="door" x="66" y="${passed ? 14 : 27}" width="18" height="${passed ? 66 : 147}"/>`
    + `<path class="edge" d="${SHIELD}" fill="none" stroke-width="10" stroke-linejoin="round"/></svg>`;
}

export interface GateVerdict {
  /** The gate's own result for this run or this certificate. */
  blocked: boolean;
  /** Passed, although problems at the blocking threshold or critical ones are still there. */
  remaining?: 'known' | 'allowed';
  /** Blocked on the certificate only: known problems that the baseline gate let through. */
  notSignedOff?: boolean;
}

export function verdictPane(v: GateVerdict): string {
  const line = v.blocked
    ? v.notSignedOff ? 'This run is not signed off: known problems remain.' : 'The release is held back.'
    : v.remaining === 'known' ? 'Nothing new blocks it, but known problems remain.'
      : v.remaining === 'allowed' ? 'This threshold does not block, but critical problems remain.'
        : 'The release flows to production.';
  return `<div class="gate ${v.blocked ? 'FAIL' : 'PASS'}">${gateMark(v.blocked ? 'blocked' : 'passed', 88)}<div><b>${v.blocked ? 'Blocked' : 'Passed'}</b><span>${line}</span></div></div>`;
}

/** Printed at the foot of every PDF page. Chromium renders it apart from the report, so it carries its own styles. */
export const pageFooter = (repo: string): string =>
  `<style>.f{width:100%;display:flex;justify-content:center;align-items:center;gap:6px;font:8px system-ui,sans-serif;color:#475569}.mark .edge{stroke:#0f172a}.mark .water{fill:#138a9c}.mark .door{fill:#0f172a}</style>`
  + `<div class="f">${gateMark('held', 11)}<span>Bydor &middot; ${repo.slice(8)} &middot; page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>`;

export const GATE_CSS = `.gate { display:flex; align-items:center; gap:18px; text-align:left; border:1px solid var(--line); border-radius:10px; padding:14px 20px; margin:16px 0 0; break-inside:avoid; }
  .gate b { display:block; font-size:22px; } .gate span { color:var(--muted); }
  .gate.FAIL b { color:var(--red); } .gate.PASS b { color:var(--green); }
  .mark { flex-shrink:0; } .mark .edge { stroke:var(--ink); } .mark .water { fill:#138a9c; }
  .mark .door { fill:var(--ink); } .mark.blocked .door { fill:var(--red); } .mark.passed .door { fill:var(--green); }
  .brand .mark { vertical-align:-5px; margin-right:8px; }`;
