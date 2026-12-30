import { CATEGORIES, type FailOn, type Finding, type ScanResult, type Severity } from './types';
import { redactUrl } from './checks/secrets';
import { baselineLines, STATE_LABEL, statementOf } from './baseline-text';
import { maskResult, maskSensitive } from './utils/phi-mask';
import { chooseIssues, placesOf, type ReportChoice } from './report';
import { NOT_TESTED_NOTE, NOT_TESTED_TITLE, untestedPages } from './untested';
import { gateMark, GATE_CSS, verdictPane } from './verdict-mark';
import { CONTACT_URL, EARLY_ADOPTER_NOTE, REPO_URL, evaluate, routeLabel, INFO_NOTE } from './reporter';

const esc = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const LABEL: Record<Severity, string> = { critical: 'Critical', warning: 'Warning', info: 'Info', pass: 'Pass' };
const ORDER: Severity[] = ['critical', 'warning', 'info', 'pass'];

function riskSummary(critical: number, warning: number, failed: boolean, performanceOnly = false): string {
  if (performanceOnly) return 'Only performance was checked: how the site is delivered and built. Nothing here blocks a release, and it says nothing about security.';
  if (critical > 0) {
    return `This build is <b>not ready to release</b>: ${critical} critical issue${critical === 1 ? '' : 's'} could expose data or break the product for customers and should be fixed first.`;
  }
  if (warning > 0) {
    return `No critical risks were found. ${warning} lower-severity issue${warning === 1 ? '' : 's'} should be reviewed${failed ? ' (the configured threshold treats warnings as blocking)' : ', but they do not block release'}.`;
  }
  return 'No security or quality issues were detected by this scan. The build looks ready to release.';
}

export interface ReportOptions extends ReportChoice {
  /** Adds a sign-off certificate as the first printed page. */
  certificate?: { sha?: string; branch?: string };
}

function baselineBlock(result: ScanResult): string {
  const b = result.baseline;
  if (!b) return '';
  const rows = b.entries.map((e) => `<tr><td><code>${esc(e.rule)}</code></td><td>${STATE_LABEL[e.state]}${statementOf(b, e.state) ? `<br><i>${esc(statementOf(b, e.state))}</i>` : ''}</td><td>${e.places}</td><td>${esc(e.pages.join(', '))}</td></tr>`).join('');
  return `<div class="summary">${baselineLines(result).map(esc).join('<br>')}</div>${rows ? `
  <table class="short base"><thead><tr><th>Baseline rule</th><th>Now</th><th>Places</th><th>Pages</th></tr></thead><tbody>${rows}</tbody></table>` : ''}`;
}

const tag = (f: Finding) => (f.baseline ? `<span class="tag ${f.baseline}">${f.baseline === 'new' ? 'New' : 'Known'}</span>` : '');

const FOOTER_LINK = `${EARLY_ADOPTER_NOTE} &middot; <a href="${CONTACT_URL}">support@prvzconsulting.com</a> &middot; <a href="${REPO_URL}">${REPO_URL.slice(8)}</a>`;

function certificateBlock(result: ScanResult, target: string, when: string, failOn: FailOn, git: { sha?: string; branch?: string }, omitted: string, summary: boolean): string {
  const v = evaluate(result.findings, failOn);
  // A sign-off never says PASS over critical findings, whatever the CI threshold is.
  const verdict = v.failedOnMerits || v.critical > 0 ? 'FAIL' : 'PASS';
  const pane = verdictPane({ blocked: verdict === 'FAIL', notSignedOff: verdict === 'FAIL' && !v.failed && v.failedOnMerits, remaining: verdict === 'PASS' && v.critical ? 'allowed' : undefined });
  const row = (k: string, value: string) => `<tr><th>${k}</th><td>${value}</td></tr>`;
  return `
<section class="cert">
  <div class="brand">${gateMark('held', 24)}Bydor</div>
  <h1>${result.performanceOnly ? 'Performance Check' : 'Production Readiness &amp; QA Sign-Off Certificate'}</h1>
  ${result.performanceOnly ? '<p><b>Security not checked</b></p>' : pane}
  <table>
    ${row('Target URL', esc(target))}
    ${row('Pages scanned', String(result.pages.length))}
    ${row('Timestamp (UTC)', esc(when))}
    ${row('Git commit', esc(git.sha ?? 'Not available'))}
    ${row('Git branch', esc(git.branch ?? 'Not available'))}
    ${row('Gate threshold', esc(failOn))}
    ${result.ignoredCount ? row('Suppressed by allowlist', String(result.ignoredCount)) : ''}
  </table>
  <table class="sev">
    <tr><th>Critical</th><th>Warning</th><th>Info</th><th>Passed</th></tr>
    <tr><td>${v.critical}</td><td>${v.warning}</td><td>${v.info}</td><td>${v.pass}</td></tr>
  </table>
  ${omitted ? `<p class="scope"><b>${esc(omitted)}</b></p>` : ''}
  ${result.baseline ? `<div class="scope">${baselineBlock(result)}</div>` : ''}
  ${v.info ? `<p class="scope">${esc(INFO_NOTE)}</p>` : ''}
  <div class="sign"><span>Reviewed by</span><span>Signature</span><span>Date</span></div>
  <p class="scope">This certificate records the result of automated, black-box checks of the pages scanned${summary ? '' : ' (listed in this report)'} at the time shown. It is not a penetration test or a guarantee that no defects exist. Git references identify the CI run and are not verified against the deployed build.</p>
  ${result.performanceChecked ? `<p class="scope">${esc(result.performanceChecked)}</p>` : ''}
  ${result.pageSelection ? `<p class="scope">${esc(result.pageSelection)}</p>` : ''}
  <p class="scope">${FOOTER_LINK}</p>
</section>`;
}

/** Addresses named in full under one finding before the rest are given by their number in the list at the end. */
const NAMED_PAGES = 3;
/** 1, 2, 3, 7 -> "1-3, 7" */
function ranges(numbers: number[]): string {
  const out: string[] = [];
  const sorted = [...numbers].sort((a, b) => a - b);
  for (let i = 0; i < sorted.length; i++) {
    const from = sorted[i];
    while (sorted[i + 1] === sorted[i] + 1) i++;
    out.push(sorted[i] === from ? `${from}` : `${from}-${sorted[i]}`);
  }
  return out.join(', ');
}

function untestedBlock(result: ScanResult): string {
  const rows = untestedPages(result, (u) => routeLabel(u, result.targetUrl));
  if (!rows.length) return '';
  // One tag per control, so a long list can be read at a glance.
  const tags = (title: string, names: string[]) => (names.length ? `<div class="controls"><span class="kind">${title}</span>${names.map((n) => {
    const [, name, times] = /^“?(.*?)”?(?: ×(\d+))?$/.exec(n)!;
    return `<span class="control">${esc(name)}${times ? ` <em>×${times}</em>` : ''}</span>`;
  }).join('')}</div>` : '');
  return `<section class="group"><h2 class="gh">${NOT_TESTED_TITLE}</h2><p class="scope">${esc(NOT_TESTED_NOTE)}</p><ul class="untested">${rows.map((r) => `<li><b>${esc(r.where)}</b>${tags('Buttons', r.buttons)}${tags('Forms', r.forms)}</li>`).join('')}</ul></section>`;
}

export function generateHtmlReport(input: ScanResult, targetUrl: string, failOn: FailOn, options: ReportOptions = {}): string {
  // The PDF certificate is rendered from this HTML, so masking here covers both.
  const result = maskResult(input);
  const target = maskSensitive(redactUrl(targetUrl));
  const v = evaluate(result.findings, failOn);
  const verdict = v.failed ? 'FAIL' : 'PASS';
  const when = new Date();
  // A performance-only run holds nothing back, so it has no gate to show.
  const pane = result.performanceOnly ? '' : verdictPane({ blocked: v.failed, remaining: v.failed ? undefined : v.failedOnMerits ? 'known' : v.critical ? 'allowed' : undefined });
  const labels = result.pages.map((p) => routeLabel(p, result.targetUrl));
  const numberOf = new Map(labels.map((l, i) => [l, i + 1]));
  const { chosen: entries, omitted } = chooseIssues(result, options);
  let numbered = false;
  // Long lists of pages are given by number, against the full list at the end.
  const pagesText = (list: string[]) => {
    if ((list.length <= NAMED_PAGES && list.join(', ').length <= 60) || !list.every((l) => numberOf.has(l))) return list.join(', ');
    numbered = true;
    const numbers = ranges(list.map((l) => numberOf.get(l)!));
    return list.length === 1 ? `Page ${numbers}` : `${list.length} pages (numbers ${numbers}, listed at the end)`;
  };
  const summary = options.detail === 'summary';
  // Each set of pages is named once, with everything found on it underneath.
  const byPages = (places: { what: string; pages: string[] }[]) => {
    const sets = new Map<string, string[]>();
    for (const p of places) {
      const on = p.pages.length ? pagesText(p.pages) : '';
      sets.set(on, [...(sets.get(on) ?? []), p.what]);
    }
    return [...sets].map(([on, what]) => (!on ? what.join('\n') : what.length === 1 ? `${on}: ${what[0]}` : `${on}:\n${what.join('\n')}`)).join('\n');
  };
  const body = (f: Finding) => {
    const { pages, places } = placesOf(f, result.targetUrl);
    const row = (k: string, value: string) => `<dt>${k}</dt><dd>${value}</dd>`;
    return [
      result.pages.length > 1 && pages.length ? row('Page', esc(pagesText(pages))) : '',
      row('Problem', esc(byPages(places))),
      options.fixes === false ? '' : row('How to fix', esc(f.remediation)),
    ].join('');
  };
  const groups = ORDER.map((sev) => ({ sev, items: entries.filter((f) => f.severity === sev) }))
    .filter((g) => g.items.length > 0);

  // A summary is one row per issue: what it is and how many pages have it.
  const table = (items: Finding[]) => `
    <table class="short"><thead><tr><th>Issue</th><th>Pages</th></tr></thead><tbody>${items.map((f) => `
      <tr><td>${tag(f)}${esc(f.title)} <span class="area">${esc(CATEGORIES[f.category].label)}</span></td><td>${f.routes?.length ? `${f.routes.length} of ${result.pages.length}` : 'Whole site'}</td></tr>`).join('')}
    </tbody></table>`;

  const cards = groups.map((g) => `
  <section class="group">
    <h2 class="gh ${g.sev}">${LABEL[g.sev]} <span>(${g.items.length})</span></h2>
    ${g.sev === 'info' ? `<p>${esc(INFO_NOTE)}</p>` : ''}
    ${g.sev === 'pass' ? `<p class="passed">${g.items.map((f) => `${esc(f.title)} <code>${esc(f.id)}</code>`).join(' &middot; ')}</p>` : summary ? table(g.items) : g.items.map((f) => `
    <article class="finding ${f.severity}">
      <div class="top">
        <span class="badge ${f.severity}">${LABEL[f.severity]}</span>${tag(f)}
        <span class="area">${CATEGORIES[f.category].group} &middot; ${esc(CATEGORIES[f.category].label)}</span>
        <code class="rid">${esc(f.id)}</code>
      </div>
      <h3>${esc(f.title)}</h3>
      <dl>
        ${body(f)}
      </dl>
    </article>`).join('')}
  </section>`).join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bydor Release Gate &mdash; ${verdict} &mdash; ${esc(target)}</title>
<style>
  :root { --ink:#0f172a; --muted:#475569; --line:#e2e8f0; --bg:#f1f5f9; --red:#b91c1c; --redbg:#fee2e2; --amber:#92400e; --amberbg:#fef3c7; --green:#166534; --greenbg:#dcfce7; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif; }
  .page { max-width:1000px; margin:24px auto; background:#fff; border-radius:12px; box-shadow:0 4px 24px rgba(15,23,42,.12); padding:32px; }
  header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:2px solid var(--ink); padding-bottom:16px; }
  .brand { font-size:13px; letter-spacing:.14em; text-transform:uppercase; color:var(--muted); font-weight:700; }
  h1 { margin:4px 0 6px; font-size:26px; }
  .meta { color:var(--muted); font-size:13px; word-break:break-all; }
  .meta b { color:var(--ink); }
  .actions { text-align:right; flex-shrink:0; }
  .print-btn { background:var(--ink); color:#fff; border:0; border-radius:8px; padding:10px 16px; font:600 14px system-ui,sans-serif; cursor:pointer; }
  .print-btn:hover { background:#1e293b; }
  ${GATE_CSS}
  .cards { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:24px 0 12px; }
  .card { border:1px solid var(--line); border-radius:10px; padding:14px 16px; break-inside:avoid; }
  .card .k { font-size:12px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }
  .card .n { font-size:32px; font-weight:800; line-height:1.2; }
  .card.critical .n { color:var(--red); } .card.warning .n { color:var(--amber); } .card.pass .n, .card.PASS .n { color:var(--green); } .card.FAIL .n { color:var(--red); }
  table.short { width:100%; border-collapse:collapse; } table.short th, table.short td { text-align:left; vertical-align:top; padding:6px 8px; border-bottom:1px solid #ddd; } table.short td:last-child { white-space:nowrap; } table.short .area { opacity:.6; font-size:12px; }
  .summary { background:var(--bg); border-left:4px solid var(--ink); border-radius:6px; padding:12px 16px; margin-bottom:8px; }
  .gh { margin:28px 0 10px; font-size:18px; padding-bottom:6px; border-bottom:2px solid; }
  .gh span { font-weight:400; color:var(--muted); }
  .gh.critical { border-color:var(--red); color:var(--red); } .gh.warning { border-color:#d97706; color:var(--amber); } .gh.pass { border-color:#16a34a; color:var(--green); } .gh.info { border-color:#2563eb; color:#1d4ed8; }
  .finding { border:1px solid var(--line); border-left-width:5px; border-radius:8px; padding:12px 16px; margin-bottom:10px; }
  .finding.critical { border-left-color:var(--red); } .finding.warning { border-left-color:#d97706; } .finding.pass { border-left-color:#16a34a; } .finding.info { border-left-color:#2563eb; }
  .top { display:flex; flex-wrap:wrap; gap:10px; align-items:center; font-size:12px; color:var(--muted); }
  .badge { padding:2px 10px; border-radius:999px; font-weight:700; text-transform:uppercase; font-size:11px; letter-spacing:.05em; }
  .badge.critical { background:var(--redbg); color:var(--red); } .badge.warning { background:var(--amberbg); color:var(--amber); } .badge.pass { background:var(--greenbg); color:var(--green); } .badge.info { background:#dbeafe; color:#1d4ed8; }
  .rid { margin-left:auto; background:var(--bg); padding:2px 6px; border-radius:4px; color:var(--ink); }
  h3 { margin:8px 0 6px; font-size:16px; }
  dl { margin:0; display:grid; grid-template-columns:90px 1fr; gap:4px 12px; font-size:14px; }
  dt { color:var(--muted); font-weight:600; } dd { margin:0; word-break:break-word; white-space:pre-line; }
  .untested { list-style:none; padding:0; }
  .untested li { margin:12px 0; font-size:13px; word-break:break-word; }
  .controls { display:flex; flex-wrap:wrap; gap:5px; margin-top:5px; align-items:baseline; }
  .kind { min-width:58px; color:var(--muted); font-size:12px; }
  .control { padding:1px 8px; border:1px solid var(--line); border-radius:6px; font-size:12px; }
  .control em { color:var(--muted); font-style:normal; }
  .pages { font-size:12px; word-break:break-all; columns:2; margin-top:4px; }
  .passed { font-size:12.5px; }
  .tag { padding:1px 8px; border:1px solid var(--line); border-radius:999px; font-size:11px; font-weight:700; margin-right:6px; }
  .tag.new { border-color:var(--red); color:var(--red); }
  footer { margin-top:32px; padding-top:14px; border-top:1px solid var(--line); color:var(--muted); font-size:12.5px; }
  @media (max-width:700px) { .cards { grid-template-columns:repeat(2,1fr); } header { flex-direction:column; } .actions { text-align:left; } }
  .cert { display:none; }
  @media print {
    .cert { display:block; text-align:center; }
    /* The certificate page already says this, and it would often spill onto a page of its own. */
    .certified footer { display:none; }
    .certified header, .certified .cards, .certified > .page > .summary, .certified > .page > .gate, .certified > .page > .base { display:none; }
    body, dl { font-size:12px; } h3 { font-size:13px; margin:4px 0; } .gh { margin:14px 0 6px; font-size:15px; }
    .finding { padding:6px 10px; margin-bottom:6px; } footer { margin-top:14px; }
    .cert h1 { font-size:18px; margin:4px 0 8px; }
    .cert table { width:100%; border-collapse:collapse; margin:6px 0; text-align:left; font-size:11px; }
    .cert th, .cert td { border:1px solid var(--line); padding:2px 8px; word-break:break-all; }
    .cert th { background:var(--bg); width:32%; }
    .cert .sev { text-align:center; } .cert .sev th { width:25%; } .cert .sev td { font-size:16px; font-weight:800; }
    .sign { display:flex; gap:24px; margin-top:24px; } .sign span { flex:1; border-top:1px solid var(--ink); padding-top:4px; font-size:12px; text-align:left; }
    .scope { font-size:11px; color:var(--muted); text-align:left; margin-top:14px; }
    @page { margin:14mm; }
    body { background:#fff; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
    .page { max-width:none; margin:0; padding:0; box-shadow:none; border-radius:0; background:#fff; }
    .print-btn { display:none !important; }
    .card, tr { break-inside:avoid; page-break-inside:avoid; }
    table.short td { padding:3px 8px; }
    .finding { break-inside:auto; page-break-inside:auto; } .top, h3 { break-after:avoid; }
    .gh { break-after:avoid; }
  }
</style></head>
<body class="${options.certificate ? 'certified' : ''}"><div class="page">
${options.certificate ? certificateBlock(result, target, when.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC'), failOn, options.certificate, omitted, summary) : ''}
<header>
  <div>
    <div class="brand">${gateMark('held', 24)}Bydor &middot; Release Gate</div>
    <h1>Security &amp; Production Readiness Report</h1>
    <div class="meta"><b>Target:</b> ${esc(target)} &middot; <b>Pages scanned:</b> ${result.pages.length}${result.signedIn ? ' &middot; <b>Scanned signed in</b>' : ''}<br>
      <b>Scanned:</b> ${esc(when.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC'))} &middot; <b>Duration:</b> ${(result.durationMs / 1000).toFixed(1)}s &middot; <b>Fail on:</b> ${esc(failOn)}${result.performanceChecked ? `<br>${esc(result.performanceChecked)}` : ''}${result.pageSelection ? `<br>${esc(result.pageSelection)}` : ''}</div>
  </div>
  <div class="actions">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </div>
</header>
${pane}

<div class="cards">
  <div class="card ${verdict}"><div class="k">Overall verdict</div><div class="n">${verdict}</div></div>
  <div class="card critical"><div class="k">Critical issues</div><div class="n">${v.critical}</div></div>
  <div class="card warning"><div class="k">Warnings</div><div class="n">${v.warning}</div></div>
  <div class="card pass"><div class="k">Passed checks</div><div class="n">${v.pass}</div></div>
</div>
<p class="summary">${riskSummary(v.critical, v.warning, v.failed, result.performanceOnly)}${result.ignoredCount ? ` <i>(${result.ignoredCount} finding${result.ignoredCount === 1 ? '' : 's'} suppressed by the team allowlist.)</i>` : ''}</p>
${omitted ? `<p class="summary"><b>${esc(omitted)}</b></p>` : ''}
${baselineBlock(result)}
${cards}
${!summary && (numbered || (options.certificate && result.pages.length > 1)) ? `<section class="group"><h2 class="gh">Pages by number <span>(${labels.length})</span></h2><ol class="pages">${labels.map((l) => `<li>${esc(l)}</li>`).join("")}</ol></section>` : ""}
${untestedBlock(result)}
<footer>Bydor ran as an outside-in, black-box check against the target URL only. It did not access your source code, repository or infrastructure, and it sends no telemetry or analytics anywhere. This report is a single offline file with no external resources; secrets shown above are redacted.<br>${FOOTER_LINK}</footer>
</div></body></html>
`;
}
