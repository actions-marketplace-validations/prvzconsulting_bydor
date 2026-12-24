/** Draws the executive summary as one self-contained HTML page that also prints to A4. No scripts, no external files. */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { chromium } from 'playwright';
import { buildExecutive } from './executive';
import { maskResult } from './utils/phi-mask';
import type { FailOn, ScanResult } from './types';
import type { Cell, ExecutiveIssue, ExecutiveSummary } from './executive';
import { pathOf } from './executive';

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const COLOUR = { critical: '#d02b1f', warning: '#c07a00', info: '#3566b8' };
const TAG = { critical: 'ERROR', warning: 'WARN', info: 'INFO' };
/** Up to this many pages get a column each; above it, pages are grouped by the first parts of their address. */
const MAX_COLUMNS = 6;
/** A longer list of one group's pages is left to the appendix. */
const MAX_LISTED = 6;
/** Issue columns that fit beside the page address on A4; more issues continue in a further table. */
const APPENDIX_COLUMNS = 12;
/** Keeps the start and the end of a long address, which is where two of them differ. */
const short = (address: string, max: number) => (address.length > max ? `${address.slice(0, max - 20)}…${address.slice(-19)}` : address);

export interface PageGroup { name: string; hint: string; pages: number[] }

const titleCase = (s: string) => s.replace(/[-_]+/g, ' ').replace(/^./, (c) => c.toUpperCase());
const segments = (path: string) => path.split('?')[0].split('/').filter(Boolean);
const isHome = (path: string) => /^\/(index\.[a-z]+)?$/i.test(path);

export function groupPages(pages: string[]): PageGroup[] {
  if (pages.length <= MAX_COLUMNS) {
    return pages.map((p, i) => {
      const last = segments(p).at(-1)?.replace(/\.[a-z]+$/i, '');
      const name = isHome(p) || !last ? 'Home' : titleCase(last);
      return { name: name.length > 18 ? `${name.slice(0, 17)}…` : name, hint: p, pages: [i] };
    });
  }
  const by = new Map<string, number[]>();
  const add = (key: string, i: number) => by.set(key, [...(by.get(key) ?? []), i]);
  pages.forEach((p, i) => add(isHome(p) ? '' : `/${segments(p)[0]}`, i));
  // One folder holding most of the site says nothing as a column, so split it by its own sub-folders.
  for (const [key, list] of [...by]) {
    if (!key || list.length <= pages.length / 2) continue;
    const sub = new Map<string, number[]>();
    for (const i of list) { const [a, b] = segments(pages[i]); const k = b ? `/${a}/${b}` : key; sub.set(k, [...(sub.get(k) ?? []), i]); }
    by.delete(key);
    for (const [k, l] of sub) for (const i of l) add(l.length >= 3 ? k : key, i);
  }
  const home = by.get('');
  const rest = [...by].filter(([k, l]) => k && l.length > 1).sort((a, b) => b[1].length - a[1].length).slice(0, MAX_COLUMNS - (home ? 2 : 1));
  const used = new Set([...(home ?? []), ...rest.flatMap(([, l]) => l)]);
  const other = pages.map((_, i) => i).filter((i) => !used.has(i));
  return [
    ...(home ? [{ name: 'Home', hint: home.map((i) => pages[i]).join(', '), pages: home }] : []),
    ...rest.map(([k, l]) => ({ name: `${titleCase(segments(k).at(-1)!)} pages`, hint: `${k}/…`, pages: l })),
    ...(other.length ? [{ name: 'Other pages', hint: count(other.length, 'page'), pages: other }] : []),
  ];
}

const found = (cells: [Cell, Cell]) => cells.includes('found');
const unchecked = (cells: [Cell, Cell]) => cells.every((c) => c === 'unchecked');

function chart(issue: ExecutiveIssue, groups: PageGroup[], perPage: boolean): string {
  const colour = COLOUR[issue.severity];
  return `<div class="strip">${groups.map((g) => {
    if (perPage) return `<div class="pg two">${issue.cells[g.pages[0]].map((c) => `<i class="${c}"${c === 'found' ? ` style="background:${colour}"` : ''}></i>`).join('')}</div>`;
    const cells = g.pages.map((i) => issue.cells[i]);
    const hit = cells.filter(found).length;
    if (cells.every(unchecked)) return '<div class="pg"><i class="unchecked"></i></div>';
    return `<div class="pg"><i class="clear"><b style="width:${(100 * hit) / cells.length}%;background:${colour}"></b></i><small>${hit ? `${hit} of ${cells.length}` : 'clear'}</small></div>`;
  }).join('')}</div>`;
}

function affected(issue: ExecutiveIssue, pages: string[], groups: PageGroup[]): string {
  const perPage = pages.length <= MAX_COLUMNS;
  const spans = (list: string[]) => list.map((p) => `<span>${esc(short(p, 70))}</span>`).join('');
  const blocks = pages.length > 1 && issue.pages.length === pages.length
    ? [`<div class="where"><b>All ${pages.length} pages scanned</b></div>`]
    : groups.map((g) => {
      const list = g.pages.map((i) => pages[i]).filter((p) => issue.pages.includes(p));
      if (!list.length) return '';
      const head = g.pages.length > 1 ? `<b>${esc(g.name)}, ${list.length} of ${g.pages.length}</b>` : '';
      return `<div class="where">${head}${perPage || list.length <= MAX_LISTED ? spans(list) : `${spans(list.slice(0, MAX_LISTED))}<div>and ${list.length - MAX_LISTED} more, marked in the appendix</div>`}</div>`;
    });
  if (issue.otherAddresses.length) blocks.push(`<div class="where">${spans(issue.otherAddresses.slice(0, MAX_LISTED))}</div>`);
  const body = blocks.join('');
  return body ? `<label class="wl">Where</label>${body}` : '';
}

const CSS = `@page{size:A4;margin:12mm 0 14mm}@page:first{margin-top:0}*{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:#fff;font:10.5pt/1.45 "IBM Plex Sans","Segoe UI",system-ui,sans-serif;color:#151a21}
.sheet{max-width:210mm;margin:0 auto}h2,h3,.line,header,.strip,.row>span,.price,.band{font-family:"IBM Plex Mono",Consolas,ui-monospace,monospace}
header{background:#10141b;color:#8d97a5;padding:5mm 14mm 4mm}.top{display:flex;justify-content:space-between;gap:8mm}.when{color:#fff;font-weight:700}
.meta{text-align:right;color:#d5dae1;font-size:8.5pt;overflow-wrap:anywhere}.meta div+div{color:#8d97a5}.sumline{color:#aab3bf;margin-top:1mm;font-size:10pt}
.verdict{color:#fff;font-weight:700;font-size:17pt;margin:.5mm 0 2.5mm}.log{font-size:6.5pt;line-height:1.55;color:#e0a53a;overflow-wrap:anywhere}
main{padding:0 14mm 10mm}h2{font-size:11pt;margin:4mm 0 2mm;border-bottom:1.5px solid #151a21;padding-bottom:2mm}
.decide{display:flex;gap:6mm;justify-content:space-between;border-bottom:1.5px solid #151a21;padding-bottom:3mm}.decide b{font-size:13pt}.decide p{margin:1mm 0 0;color:#4b5563}
.price{font-size:13pt;font-weight:700;color:#0f7a4f;white-space:nowrap}.price.no{color:#d02b1f}
.row{display:flex;align-items:center;gap:4mm;margin:1.6mm 0;break-inside:avoid}.row>span{width:66mm;font-size:8pt}.row.first{align-items:flex-end}.row .strip,.chart{flex:1}
.strip{display:flex;gap:2.5mm}.pg{flex:1;min-width:0;border-left:1px solid #dde1e7;padding-left:1mm}.pg.two{display:flex;gap:.6mm}
.pg i{position:relative;display:block;flex:1;height:4.5mm}.pg i b{position:absolute;left:0;top:0;bottom:0}.pg small{font-size:6.5pt;color:#6b7280}
i.clear{background:#e6e9ee}i.unchecked{background:repeating-linear-gradient(45deg,#fff 0 2px,#e9ecf0 2px 3px)}
.head .pg{font-size:5.8pt;line-height:1.3;color:#6b7280;overflow-wrap:anywhere}.head .pg b{display:block;font-size:7pt;color:#374151}
.key{font-size:8pt;color:#4b5563;margin-top:3mm;display:flex;gap:5mm;flex-wrap:wrap}.key i{display:inline-block;width:3mm;height:3mm;margin-right:1.5mm;vertical-align:-1px}
.band{break-after:avoid;background:#10141b;color:#fff;display:flex;justify-content:space-between;padding:2.5mm 4mm;margin-top:4mm;font-size:11pt}.band span{color:#9aa4b2;font-size:8.5pt}
article{break-inside:avoid;padding:3.5mm 4mm 3mm;border-bottom:1px solid #c6ccd4}h3{margin:0 0 2mm;font-size:11pt;display:flex;align-items:center;gap:3mm}
h3 em{font-style:normal;color:#6b7280}h3 u{text-decoration:none;font-size:8.5pt}h3 s{text-decoration:none;margin-left:auto;font-size:7.5pt;padding:.5mm 2mm;border:1.2px solid #151a21;white-space:nowrap}
s.solid{background:#151a21;color:#fff}.line{background:#eef0f3;font-size:7.2pt;color:#4b5563;padding:1.5mm 3mm;overflow-wrap:anywhere}.chart{margin:2mm 0}
.cols{display:grid;grid-template-columns:1fr 1fr 34mm;gap:5mm;font-size:9.5pt}label{display:block;color:#6b7280;font-size:8pt}
.wl{margin-top:2.5mm}.where{font-size:8pt;margin-top:1mm}.where b{display:block}.where span{display:inline-block;vertical-align:top;width:50%;padding-right:2mm;font:6.8pt Consolas,monospace;color:#4b5563;overflow-wrap:anywhere}
.band.app{break-before:page}col.addr{width:46%}table{table-layout:fixed;margin-bottom:5mm;width:100%;border-collapse:collapse;font:7.5pt Consolas,monospace}th,td{border-bottom:1px solid #e3e6eb;padding:.7mm 1mm;text-align:center}
th:first-child,td:first-child{text-align:left;overflow-wrap:anywhere}.grp td{background:#eef0f3;font-weight:700}tr{break-inside:avoid}
@media screen and (max-width:700px){.cols{grid-template-columns:1fr}.row{flex-wrap:wrap}.row>span{width:100%}.where span{width:100%}}`;

export function renderExecutiveHtml(s: ExecutiveSummary): string {
  const issues = s.sections.flatMap((section) => section.issues);
  const groups = groupPages(s.pages);
  const perPage = s.pages.length <= MAX_COLUMNS;
  const heads = `<div class="strip head">${groups.map((g) => `<div class="pg"><b>${esc(g.name)}</b>(${esc(g.hint.length > 70 ? `${g.hint.slice(0, 69)}…` : g.hint)})</div>`).join('')}</div>`;
  const day = new Date(s.scannedAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
  let host = s.target;
  try { host = new URL(s.target).host; } catch { /* keep what was given */ }
  const screens = s.screens.join(' and ');
  const headline = s.blocking ? `${count(s.blocking, 'issue blocks', 'issues block')} this release` : '0 issues block this release';

  const body = s.sections.map((section, i) => `<div class="band"><b>${i + 1} ${section.name}</b><span>${count(section.issues.length, 'issue')}</span></div>${section.issues.map((it) => `<article>
<h3><em>${it.number}</em><u style="color:${COLOUR[it.severity]}">${TAG[it.severity]}</u>${esc(it.title)}<s class="${it.status === 'BLOCKS' || it.status === 'TO FIX' ? 'solid' : ''}">${it.status}</s></h3>
<div class="line">${esc(it.evidence)}</div>
${s.pages.length > 1 ? `<div class="chart">${heads}${chart(it, groups, perPage)}</div>` : '<div class="chart"></div>'}
<div class="cols"><div><label>Impact</label>${esc(it.impact)}</div><div><label>Next step</label>${esc(it.nextStep)}</div><div><label>Usually fixed by</label>${esc(it.owner)}</div></div>
${affected(it, s.pages, groups)}</article>`).join('')}`).join('');

  const overview = s.pages.length > 1 && issues.length ? `<h2>Where it happens</h2><div class="row first"><span></span>${heads}</div>${issues.map((it) => `<div class="row"><span>${it.number} ${esc(it.title)}</span>${chart(it, groups, perPage)}</div>`).join('')}
<div class="key">${(['critical', 'warning', 'info'] as const).filter((k) => issues.some((i) => i.severity === k)).map((k) => `<span><i style="background:${COLOUR[k]}"></i>${TAG[k]}</span>`).join('')}<span><i class="clear"></i>checked, clear</span><span><i class="unchecked" style="border:1px solid #dde1e7"></i>not checked</span><span>${perPage ? `Each page: desktop, then mobile` : 'Bar length: share of that group’s pages'}</span></div>` : '';

  // With pages grouped, the appendix is where every single one is written out.
  const tables = perPage ? [] : Array.from({ length: Math.ceil(issues.length / APPENDIX_COLUMNS) }, (_, n) => issues.slice(n * APPENDIX_COLUMNS, (n + 1) * APPENDIX_COLUMNS));
  const table = (columns: ExecutiveIssue[]) => `<table><colgroup><col class="addr">${'<col>'.repeat(columns.length)}</colgroup><thead><tr><th>Page</th>${columns.map((i) => `<th>${i.number}</th>`).join('')}</tr></thead><tbody>${groups.map((g) => `<tr class="grp"><td colspan="${columns.length + 1}">${esc(g.name)}</td></tr>${g.pages.map((p) => `<tr><td>${esc(short(s.pages[p], 160))}</td>${columns.map((it) => (found(it.cells[p]) ? `<td style="color:${COLOUR[it.severity]}">●</td>` : unchecked(it.cells[p]) ? '<td>–</td>' : '<td></td>')).join('')}</tr>`).join('')}`).join('')}</tbody></table>`;
  const appendix = tables.length ? `<div class="band app"><b>Appendix: every page</b><span>● found · – not checked · blank clear</span></div>${tables.map(table).join('')}` : '';

  const log = issues.slice(0, 5).map((i) => `<div>${TAG[i.severity].padEnd(5)} ${esc(i.findingIds[0])}${i.pages.length ? ` pages=${i.pages.length}` : ''}</div>`).join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Release check: ${esc(host)}</title><style>${CSS}</style></head><body><div class="sheet">
<header><div class="top"><div class="when">Release check</div><div class="meta"><div>${esc(host)}${esc(pathOf(s.target, s.target).replace(/^\/$/, ''))} · ${day}</div>${s.runBy ? `<div>Run by ${esc(s.runBy)}</div>` : ''}</div></div>
<div class="sumline">${count(s.pages.length, 'page')} on ${screens} · ${count(issues.length, 'issue')}</div><div class="verdict">${headline}</div><div class="log">${log}</div></header>
<main><h2>Decision</h2><div class="decide"><div><b>${esc(s.decision.headline)}</b><p>${esc(s.decision.reason)}</p></div><div class="price${s.blocking ? ' no' : ''}">${s.verdict}</div></div>
${overview}${body}${appendix}</main></div></body></html>`;
}

/** Writes the executive report: a PDF when the file name ends in .pdf, otherwise HTML. */
export async function writeExecutiveReport(result: ScanResult, file: string, options: { failOn: FailOn; runBy?: string }): Promise<string> {
  const target = path.resolve(file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const html = renderExecutiveHtml(buildExecutive(maskResult(result), options));
  if (!/\.pdf$/i.test(target)) {
    fs.writeFileSync(target, html);
    return target;
  }
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await (await browser.newContext({ javaScriptEnabled: false })).newPage();
    await page.setContent(html, { waitUntil: 'load' });
    await page.pdf({
      path: target, format: 'A4', printBackground: true, preferCSSPageSize: true, displayHeaderFooter: true, headerTemplate: '<span></span>',
      footerTemplate: '<div style="width:100%;font:7pt Consolas,monospace;color:#8a93a0;padding:0 14mm;display:flex;justify-content:space-between"><span>Bydor release check</span><span><span class="pageNumber"></span>/<span class="totalPages"></span></span></div>',
    });
  } finally {
    await browser.close();
  }
  return target;
}
