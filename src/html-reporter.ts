import { CATEGORIES, type FailOn, type ScanResult, type Severity } from './types';
import { redactUrl } from './checks/secrets';
import { maskResult, maskSensitive } from './utils/phi-mask';
import { CONTACT_URL, EARLY_ADOPTER_NOTE, evaluate, routeLabel, routeList, INFO_NOTE } from './reporter';

const esc = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const LABEL: Record<Severity, string> = { critical: 'Critical', warning: 'Warning', info: 'Info', pass: 'Pass' };
const ORDER: Severity[] = ['critical', 'warning', 'info', 'pass'];

function riskSummary(critical: number, warning: number, failed: boolean): string {
  if (critical > 0) {
    return `This build is <b>not ready to release</b>: ${critical} critical issue${critical === 1 ? '' : 's'} could expose data or break the product for customers and should be fixed first.`;
  }
  if (warning > 0) {
    return `No critical risks were found. ${warning} lower-severity issue${warning === 1 ? '' : 's'} should be reviewed${failed ? ' (the configured threshold treats warnings as blocking)' : ', but they do not block release'}.`;
  }
  return 'No security or quality issues were detected by this scan. The build looks ready to release.';
}

export interface ReportOptions {
  /** Adds a sign-off certificate as the first printed page. */
  certificate?: { sha?: string; branch?: string };
}

const FOOTER_LINK = `${EARLY_ADOPTER_NOTE} &middot; <a href="${CONTACT_URL}">support@prvzconsulting.com</a>`;

function certificateBlock(result: ScanResult, target: string, when: string, failOn: FailOn, git: { sha?: string; branch?: string }): string {
  const v = evaluate(result.findings, failOn);
  // A sign-off never says PASS over critical findings, whatever the CI threshold is.
  const verdict = v.failed || v.critical > 0 ? 'FAIL' : 'PASS';
  const row = (k: string, value: string) => `<tr><th>${k}</th><td>${value}</td></tr>`;
  const pages = result.pages.slice(0, 15).map((p) => `<li>${esc(routeLabel(p, result.targetUrl))}</li>`).join('');
  return `
<section class="cert">
  <div class="brand">Bydor</div>
  <h1>Production Readiness &amp; QA Sign-Off Certificate</h1>
  <div class="stamp ${verdict}">${verdict}</div>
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
  ${v.info ? `<p class="scope">${esc(INFO_NOTE)}</p>` : ''}
  <h2>Pages covered</h2>
  <ul>${pages}${result.pages.length > 15 ? `<li>+${result.pages.length - 15} more</li>` : ''}</ul>
  <div class="sign"><span>Reviewed by</span><span>Signature</span><span>Date</span></div>
  <p class="scope">This certificate records the result of automated, black-box checks of the pages listed above at the time shown. It is not a penetration test or a guarantee that no defects exist. Git references identify the CI run and are not verified against the deployed build.</p>
  <p class="scope">${FOOTER_LINK}</p>
</section>`;
}

/** Addresses named in full under one finding before the rest are given by their number in the list at the end. */
const NAMED_PAGES = 3;
const LONG_URL = 120;

const shortUrls = (text: string) => text.replace(/https?:\/\/[^\s'"<>)]+/g, (u) => (u.length > LONG_URL ? `${u.slice(0, LONG_URL - 30)}…${u.slice(-29)}` : u));
const shortPath = (path: string) => (path.length > 90 ? `${path.slice(0, 60)}…${path.slice(-29)}` : path);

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

/** A few addresses as examples, then every page by number. Undefined when the list is short or holds something not scanned. */
function pageSummary(labels: string[], numberOf: Map<string, number>): string | undefined {
  if (labels.length <= NAMED_PAGES || !labels.every((l) => numberOf.has(l))) return undefined;
  return `${labels.length} pages, such as ${labels.slice(0, NAMED_PAGES).map(shortPath).join(', ')} (page numbers ${ranges(labels.map((l) => numberOf.get(l)!))}, listed at the end)`;
}

const compactEvidence = (detail: string, numberOf: Map<string, number>) => detail.split('\n').map((line) => {
  const m = /^(\s*(?:Found on: |\(\+\d+ more, on ))(.*?)(\)?)$/.exec(line);
  const summary = m && pageSummary(m[2].split(', '), numberOf);
  return summary ? `${m[1]}${summary}${m[3]}` : shortUrls(line);
}).join('\n');

export function generateHtmlReport(input: ScanResult, targetUrl: string, failOn: FailOn, options: ReportOptions = {}): string {
  // The PDF certificate is rendered from this HTML, so masking here covers both.
  const result = maskResult(input);
  const target = maskSensitive(redactUrl(targetUrl));
  const v = evaluate(result.findings, failOn);
  const verdict = v.failed ? 'FAIL' : 'PASS';
  const when = new Date();
  const labels = result.pages.map((p) => routeLabel(p, result.targetUrl));
  const numberOf = new Map(labels.map((l, i) => [l, i + 1]));
  let numbered = false;
  const compact = (text: string | undefined) => { if (text?.includes('listed at the end')) numbered = true; return text; };
  const routes = (f: ScanResult['findings'][number]) => compact(pageSummary((f.routes ?? []).map((r) => routeLabel(r, result.targetUrl)), numberOf)) ?? routeList(f, result.targetUrl, 8);
  const groups = ORDER.map((sev) => ({ sev, items: result.findings.filter((f) => f.severity === sev).sort((a, b) => a.id.localeCompare(b.id)) }))
    .filter((g) => g.items.length > 0);

  const cards = groups.map((g) => `
  <section class="group">
    <h2 class="gh ${g.sev}">${LABEL[g.sev]} <span>(${g.items.length})</span></h2>
    ${g.sev === 'info' ? `<p>${esc(INFO_NOTE)}</p>` : ''}
    ${g.items.map((f) => `
    <article class="finding ${f.severity}">
      <div class="top">
        <span class="badge ${f.severity}">${LABEL[f.severity]}</span>
        <span class="area">${CATEGORIES[f.category].group} &middot; ${esc(CATEGORIES[f.category].label)}</span>
        <code class="rid">${esc(f.id)}</code>
      </div>
      <h3>${esc(f.title)}</h3>
      <dl>
        ${result.pages.length > 1 ? `<dt>Route</dt><dd>${esc(routes(f))}</dd>` : ''}
        <dt>Evidence</dt><dd>${esc(compact(compactEvidence(f.detail, numberOf))!)}</dd>
        ${f.severity === 'pass' ? '' : `<dt>How to fix</dt><dd>${esc(f.remediation)}</dd>`}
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
  .vbadge { display:inline-block; margin-top:10px; padding:4px 14px; border-radius:999px; font-weight:800; letter-spacing:.06em; }
  .vbadge.PASS { background:var(--greenbg); color:var(--green); } .vbadge.FAIL { background:var(--redbg); color:var(--red); }
  .cards { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:24px 0 12px; }
  .card { border:1px solid var(--line); border-radius:10px; padding:14px 16px; break-inside:avoid; }
  .card .k { font-size:12px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }
  .card .n { font-size:32px; font-weight:800; line-height:1.2; }
  .card.critical .n { color:var(--red); } .card.warning .n { color:var(--amber); } .card.pass .n, .card.PASS .n { color:var(--green); } .card.FAIL .n { color:var(--red); }
  .summary { background:var(--bg); border-left:4px solid var(--ink); border-radius:6px; padding:12px 16px; margin-bottom:8px; }
  .gh { margin:28px 0 10px; font-size:18px; padding-bottom:6px; border-bottom:2px solid; }
  .gh span { font-weight:400; color:var(--muted); }
  .gh.critical { border-color:var(--red); color:var(--red); } .gh.warning { border-color:#d97706; color:var(--amber); } .gh.pass { border-color:#16a34a; color:var(--green); } .gh.info { border-color:#2563eb; color:#1d4ed8; }
  .finding { border:1px solid var(--line); border-left-width:5px; border-radius:8px; padding:12px 16px; margin-bottom:10px; break-inside:avoid; page-break-inside:avoid; }
  .finding.critical { border-left-color:var(--red); } .finding.warning { border-left-color:#d97706; } .finding.pass { border-left-color:#16a34a; } .finding.info { border-left-color:#2563eb; }
  .top { display:flex; flex-wrap:wrap; gap:10px; align-items:center; font-size:12px; color:var(--muted); }
  .badge { padding:2px 10px; border-radius:999px; font-weight:700; text-transform:uppercase; font-size:11px; letter-spacing:.05em; }
  .badge.critical { background:var(--redbg); color:var(--red); } .badge.warning { background:var(--amberbg); color:var(--amber); } .badge.pass { background:var(--greenbg); color:var(--green); } .badge.info { background:#dbeafe; color:#1d4ed8; }
  .rid { margin-left:auto; background:var(--bg); padding:2px 6px; border-radius:4px; color:var(--ink); }
  h3 { margin:8px 0 6px; font-size:16px; }
  dl { margin:0; display:grid; grid-template-columns:90px 1fr; gap:4px 12px; font-size:14px; }
  dt { color:var(--muted); font-weight:600; } dd { margin:0; word-break:break-word; white-space:pre-line; }
  .pages { font-size:12.5px; word-break:break-all; }
  footer { margin-top:32px; padding-top:14px; border-top:1px solid var(--line); color:var(--muted); font-size:12.5px; }
  @media (max-width:700px) { .cards { grid-template-columns:repeat(2,1fr); } header { flex-direction:column; } .actions { text-align:left; } }
  .cert { display:none; }
  @media print {
    .cert { display:block; break-after:page; page-break-after:always; text-align:center; }
    .cert h1 { font-size:22px; margin:6px 0 14px; }
    .cert h2 { font-size:13px; margin:16px 0 4px; text-align:left; }
    .cert table { width:100%; border-collapse:collapse; margin:12px 0; text-align:left; font-size:13px; }
    .cert th, .cert td { border:1px solid var(--line); padding:5px 10px; word-break:break-all; }
    .cert th { background:var(--bg); width:32%; }
    .cert .sev { text-align:center; } .cert .sev th { width:25%; } .cert .sev td { font-size:22px; font-weight:800; }
    .cert ul { text-align:left; font-size:12px; margin:0; columns:2; word-break:break-all; }
    .stamp { display:inline-block; border:4px solid; border-radius:10px; padding:4px 34px; font-size:34px; font-weight:800; letter-spacing:.1em; }
    .stamp.PASS { color:var(--green); background:var(--greenbg); } .stamp.FAIL { color:var(--red); background:var(--redbg); }
    .sign { display:flex; gap:24px; margin-top:34px; } .sign span { flex:1; border-top:1px solid var(--ink); padding-top:4px; font-size:12px; text-align:left; }
    .scope { font-size:11px; color:var(--muted); text-align:left; margin-top:14px; }
    @page { margin:14mm; }
    body { background:#fff; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
    .page { max-width:none; margin:0; padding:0; box-shadow:none; border-radius:0; background:#fff; }
    .print-btn { display:none !important; }
    .finding, .card, tr { break-inside:avoid; page-break-inside:avoid; }
    .gh { break-after:avoid; }
  }
</style></head>
<body><div class="page">
${options.certificate ? certificateBlock(result, target, when.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC'), failOn, options.certificate) : ''}
<header>
  <div>
    <div class="brand">Bydor &middot; Release Gate</div>
    <h1>Security &amp; Production Readiness Report</h1>
    <div class="meta"><b>Target:</b> ${esc(target)} &middot; <b>Pages scanned:</b> ${result.pages.length}<br>
      <b>Scanned:</b> ${esc(when.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC'))} &middot; <b>Duration:</b> ${(result.durationMs / 1000).toFixed(1)}s &middot; <b>Fail on:</b> ${esc(failOn)}</div>
  </div>
  <div class="actions">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button><br>
    <span class="vbadge ${verdict}">${verdict}</span>
  </div>
</header>

<div class="cards">
  <div class="card ${verdict}"><div class="k">Overall verdict</div><div class="n">${verdict}</div></div>
  <div class="card critical"><div class="k">Critical issues</div><div class="n">${v.critical}</div></div>
  <div class="card warning"><div class="k">Warnings</div><div class="n">${v.warning}</div></div>
  <div class="card pass"><div class="k">Passed checks</div><div class="n">${v.pass}</div></div>
</div>
<p class="summary">${riskSummary(v.critical, v.warning, v.failed)}${result.ignoredCount ? ` <i>(${result.ignoredCount} finding${result.ignoredCount === 1 ? '' : 's'} suppressed by the team allowlist.)</i>` : ''}</p>
${cards}
${numbered ? `<section class="group"><h2 class="gh">Pages by number <span>(${labels.length})</span></h2><ol class="pages">${labels.map((l) => `<li>${esc(l)}</li>`).join("")}</ol></section>` : ""}
<footer>Bydor ran as an outside-in, black-box check against the target URL only. It did not access your source code, repository or infrastructure, and it sends no telemetry or analytics anywhere. This report is a single offline file with no external resources; secrets shown above are redacted.<br>${FOOTER_LINK}</footer>
</div></body></html>
`;
}
