"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkFioriHygiene = exports.hasUsableToken = exports.UI5_REVIEW_BELOW = exports.UI5_OUT_OF_MAINTENANCE_BELOW = exports.sapPiiFieldNames = exports.hasStackTrace = exports.isODataUrl = exports.UI5_BUSY_SELECTOR = exports.UI5_SETTLE_TIMEOUT_MS = void 0;
exports.prepareUi5 = prepareUi5;
exports.serviceRoot = serviceRoot;
exports.parseODataBatch = parseODataBatch;
exports.internalLeaks = internalLeaks;
exports.scanControllerSource = scanControllerSource;
exports.odataRows = odataRows;
exports.innererrorKinds = innererrorKinds;
exports.ui5VersionStatus = ui5VersionStatus;
exports.weakTokenReasons = weakTokenReasons;
const async_1 = require("../utils/async");
const origin_1 = require("../utils/origin");
const phi_mask_1 = require("../utils/phi-mask");
const sensitive_1 = require("../utils/sensitive");
const secrets_1 = require("./secrets");
exports.UI5_SETTLE_TIMEOUT_MS = 10_000;
const MAX_METADATA_PROBES = 5;
const POLL_MS = 150;
const UI5_TRAFFIC = /sap-ui-(?:core|boot)[\w-]*\.js/i;
/**
 * What UI5 shows while it loads: the block layer, local busy indicators, `sap.m.BusyIndicator` and the
 * `sap.m.BusyDialog`. Shared with the capture and verification tooling so there is one definition.
 */
exports.UI5_BUSY_SELECTOR = '.sapUiBlockLayer, #sap-ui-blocklayer-popup, .sapUiLocalBusy, .sapUiLocalBusyIndicator, .sapUiBusy, .sapMBusyIndicator, .sapMBusyDialog';
/** Runs in the page: how it identifies as UI5, its version, and whether it runs in debug mode. Reads only. */
const readUi5Signals = () => {
    const w = window;
    const sap = w.sap;
    const signals = [];
    if (sap?.ui)
        signals.push('sap.ui');
    if (typeof sap?.ui?.getCore === 'function')
        signals.push('sap.ui.getCore()');
    if (sap?.ui?.version)
        signals.push('sap.ui.version');
    if (sap?.ushell?.Container)
        signals.push('sap.ushell.Container');
    const core = document.querySelector('script[src*="sap-ui-core"], script[src*="sap-ui-boot"]');
    if (core)
        signals.push('sap-ui-core.js');
    if (Array.from(document.querySelectorAll('script, body, html')).some((el) => Array.from(el.attributes).some((a) => a.name.startsWith('data-sap-ui-'))))
        signals.push('data-sap-ui-*');
    const params = (u) => { try {
        return new URL(u, location.href).searchParams;
    }
    catch {
        return new URLSearchParams();
    } };
    const param = (p, name) => { for (const [k, v] of p)
        if (k.toLowerCase() === name.toLowerCase())
            return v; return null; };
    const on = (v) => v !== null && v !== undefined && !/^(?:false|0|off|no)?$/i.test(v);
    const page = params(location.href);
    const boot = core ? params(core.src) : new URLSearchParams();
    const debug = [];
    if (on(param(page, 'sap-ui-debug')))
        debug.push('sap-ui-debug is set in the page URL');
    if (on(param(boot, 'sap-ui-debug')))
        debug.push('sap-ui-debug is set in the bootstrap URL');
    if (on(core?.getAttribute('data-sap-ui-debug')))
        debug.push('data-sap-ui-debug is set on the bootstrap script');
    if (on(w['sap-ui-debug']))
        debug.push('window["sap-ui-debug"] is set');
    try {
        if (sap?.ui?.getCore?.()?.getConfiguration?.()?.getDebug?.())
            debug.push('UI5 reports debug mode as active');
    }
    catch { /* not exposed by this version */ }
    const preload = param(page, 'sap-ui-xx-componentPreload') ?? param(boot, 'sap-ui-xx-componentPreload') ?? core?.getAttribute('data-sap-ui-xx-componentpreload') ?? '';
    return { signals, version: sap?.ui?.version, shell: !!sap?.ushell?.Container, coreSrc: core?.src, debug, preloadOff: /^off$/i.test(preload) };
};
/** Runs in the page: is any UI5 busy indicator showing? */
const readUi5Busy = (selector) => {
    const shown = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none';
    if (Array.from(document.querySelectorAll(selector)).some(shown))
        return true;
    try {
        return !!window.sap?.ui?.getCore?.()?.getUIDirty?.();
    }
    catch {
        return false;
    }
};
/** OData calls the page made that have not been answered or failed. A stalled one is bounded by the caller's deadline. */
const pendingODataCount = (visit) => visit.requests.filter((r) => !r.responded && !r.failure && (0, exports.isODataUrl)(r.url)).length;
/**
 * Detects SAPUI5/OpenUI5 on a loaded page and waits (bounded) until UI5 is ready, so later checks, including
 * layout and axe, never judge a half-rendered view. Ready means: no busy indicator or block layer is showing,
 * no `getUIDirty()`, and no OData request is still pending. A request that never completes cannot hold the
 * scan: the wait ends at the deadline and the page is reported as not settled. Writes the outcome to `visit.ui5`.
 */
async function prepareUi5(visit, framework, timeoutMs = exports.UI5_SETTLE_TIMEOUT_MS) {
    const forced = framework === 'fiori';
    const seen = await (0, async_1.withTimeout)(visit.page.evaluate(readUi5Signals), 3_000).catch(() => undefined);
    const signals = [...(visit.requests.some((r) => UI5_TRAFFIC.test(r.url)) ? ['sap-ui-core.js (network)'] : []), ...(seen?.signals ?? [])];
    if (!forced && !signals.length) {
        visit.ui5 = { detected: false, settled: true, waitedMs: 0 };
        return;
    }
    const debug = [...(seen?.debug ?? [])];
    if (visit.requests.some((r) => /\/(?:resources|sap)\/.*-dbg\.js(?:$|\?)/i.test(r.url)))
        debug.push('debug sources (-dbg.js) were loaded');
    const started = Date.now();
    const deadline = started + timeoutMs;
    const outcome = await (0, async_1.withTimeout)(visit.page.evaluate(async ({ budget, BUSY }) => {
        const w = window;
        const t0 = Date.now();
        const left = () => budget - (Date.now() - t0);
        const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
        const shown = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none';
        const busy = () => {
            if (Array.from(document.querySelectorAll(BUSY)).some(shown))
                return true;
            try {
                return !!w.sap?.ui?.getCore?.()?.getUIDirty?.();
            }
            catch {
                return false;
            }
        };
        // The official "wait until UI5 is idle" API, used when the runtime offers it.
        const req = w.sap?.ui?.require;
        if (typeof req === 'function') {
            await new Promise((resolve) => {
                // Leave time for the DOM confirmation below, which must always get a turn.
                const allowed = Math.max(0, Math.min(left() - 600, 4_000));
                const cap = setTimeout(resolve, allowed);
                const done = () => { clearTimeout(cap); resolve(); };
                try {
                    const use = (rr) => {
                        const api = rr;
                        if (api?.waitForUI5)
                            api.waitForUI5({ timeout: Math.max(100, allowed) }).then(done, done);
                        else
                            done();
                    };
                    const loaded = req('sap/ui/test/RecordReplay');
                    if (loaded)
                        use(loaded);
                    else
                        req(['sap/ui/test/RecordReplay'], use);
                }
                catch {
                    done();
                }
            });
        }
        // Fallback and confirmation: no busy layer for two polls in a row.
        let quiet = 0;
        while (left() > 0) {
            quiet = busy() ? 0 : quiet + 1;
            if (quiet >= 2)
                return { settled: true, version: w.sap?.ui?.version };
            await sleep(100);
        }
        return { settled: false, version: w.sap?.ui?.version };
    }, { budget: timeoutMs, BUSY: exports.UI5_BUSY_SELECTOR }), timeoutMs + 3_000).catch(() => undefined);
    // The view is ready only if OData the page asked for has also answered. Both conditions must hold on two polls in a
    // row, inside what is left of the budget. A call that never completes simply runs this out; it never blocks the scan.
    let settled = outcome?.settled ?? false;
    if (settled) {
        let quiet = 0;
        settled = false;
        while (Date.now() < deadline) {
            const stillBusy = pendingODataCount(visit) > 0 || await (0, async_1.withTimeout)(visit.page.evaluate(readUi5Busy, exports.UI5_BUSY_SELECTOR), 1_500).catch(() => false);
            quiet = stillBusy ? 0 : quiet + 1;
            if (quiet >= 2) {
                settled = true;
                break;
            }
            await new Promise((r) => setTimeout(r, POLL_MS));
        }
    }
    visit.ui5 = {
        detected: true, version: outcome?.version ?? seen?.version, settled, waitedMs: Date.now() - started, signals: [...new Set(signals)],
        shell: seen?.shell, pendingOData: pendingODataCount(visit), coreSrc: seen?.coreSrc, debug: [...new Set(debug)], preloadOff: seen?.preloadOff,
    };
}
// ── OData helpers ────────────────────────────────────────────────────────────────
const WRITE_METHODS = /^(?:POST|PUT|PATCH|MERGE|DELETE)$/i;
const pathOf = (url) => { try {
    return new URL(url).pathname;
}
catch {
    return '';
} };
/** True for OData service traffic: SAP gateway paths and any `$metadata` or `$batch` endpoint. */
const isODataUrl = (url) => /\/sap\/opu\/odata/i.test(pathOf(url)) || /\/\$(?:metadata|batch)$/i.test(pathOf(url));
exports.isODataUrl = isODataUrl;
/** The service root of an OData URL, without a trailing slash, or undefined. */
function serviceRoot(url) {
    const p = pathOf(url);
    const meta = /^(.*?)\/\$(?:metadata|batch)$/i.exec(p);
    if (meta)
        return meta[1];
    const m = /^(\/sap\/opu\/odata4?\/(?:(?:sap|iwbep|iwfnd|iwpgw|ui2)\/)?[^/?]+)/i.exec(p);
    return m?.[1];
}
/** Parses a `multipart/mixed` OData `$batch` response, including change sets, into its sub-responses. */
function parseODataBatch(body, contentType, depth = 0) {
    const boundary = /boundary="?([^";\s]+)"?/i.exec(contentType)?.[1];
    if (!boundary || depth > 3)
        return [];
    const delimiter = new RegExp(`^--${boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:--)?[ \\t]*\\r?$`, 'm');
    const parts = [];
    for (const raw of body.split(delimiter)) {
        const chunk = raw.replace(/^\r?\n/, '');
        const split = /\r?\n\r?\n/.exec(chunk);
        if (!chunk.trim() || !split)
            continue;
        const mime = chunk.slice(0, split.index);
        const content = chunk.slice(split.index + split[0].length);
        const type = /^content-type:\s*(.+)$/im.exec(mime)?.[1] ?? '';
        if (/multipart\/mixed/i.test(type)) {
            parts.push(...parseODataBatch(content, type, depth + 1));
            continue;
        }
        const status = /^\s*HTTP\/\d(?:\.\d)?\s+(\d{3})[ \t]*([^\r\n]*)/.exec(content);
        if (!status)
            continue;
        const rest = content.slice(status[0].length);
        const bodySplit = /\r?\n\r?\n/.exec(rest);
        parts.push({ status: Number(status[1]), statusText: status[2].trim(), body: bodySplit ? rest.slice(bodySplit.index + bodySplit[0].length).trim() : '' });
    }
    return parts;
}
const STACK_TRACE = /\bCX_[A-Z0-9_]{3,}\b|\bSAPSQL_[A-Z_]+\b|ABAP runtime error|Traceback \(most recent call last\)|\bat [\w.$<>]+\([\w.$\-/]+:\d+(?::\d+)?\)|\.abap:\d+|\b[A-Z][A-Z0-9_]{2,}=>[A-Z0-9_~]+|\/usr\/sap\/|call ?stack|stack ?trace|Exception in thread/i;
const hasStackTrace = (text) => STACK_TRACE.test(text);
exports.hasStackTrace = hasStackTrace;
const INTERNAL_HOST = /\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:corp|internal|intranet|lan|local|dummy\.nodomain)\b/gi;
const SAP_CLIENT = /\bsap-client["']?\s*[:=]\s*["']?\d{3}\b/gi;
/** What an error body gives away about the SAP landscape, described without repeating it. */
function internalLeaks(text) {
    const out = new Set();
    if (new RegExp(SAP_CLIENT.source, 'i').test(text))
        out.add('SAP client number (sap-client)');
    for (const m of text.matchAll(INTERNAL_HOST))
        out.add(`internal hostname (*.${m[0].split('.').slice(-1)[0].toLowerCase()})`);
    return [...out];
}
/** A short, safe description of an error body: OData message text with landscape details and PHI masked. */
function excerpt(body) {
    let text = body;
    try {
        const j = JSON.parse(body);
        const m = j.error?.message;
        text = (typeof m === 'string' ? m : m?.value) ?? body;
    }
    catch { /* not JSON: use the start of the body */ }
    const clean = (0, phi_mask_1.maskSensitive)(text.replace(SAP_CLIENT, 'sap-client=***').replace(INTERNAL_HOST, '[internal-host]').replace(/\s+/g, ' ').trim());
    return clean.length > 90 ? `${clean.slice(0, 90)}…` : clean;
}
// ── Static scan of first-party UI5 controller code ───────────────────────────────
const LITERAL = /^\s*(?:"[^"\\]*"|'[^'\\]*'|`[^`$\\]*`)\s*[;,)]?\s*$/;
/** Unsafe HTML patterns in first-party UI5 code. Empty for code that is not a UI5 module. */
function scanControllerSource(src) {
    if (!/sap\.ui\.(?:define|controller)|sap\/ui\/core\/mvc\/Controller/.test(src))
        return [];
    const out = new Set();
    for (const m of src.matchAll(/\.(?:innerHTML|outerHTML)\s*\+?=\s*([^;\n]+)/g))
        if (!LITERAL.test(m[1]))
            out.add('innerHTML/outerHTML assigned from a non-literal value');
    for (const m of src.matchAll(/\.insertAdjacentHTML\s*\(([^)]*)\)/g))
        if (!/^\s*['"][a-z]+['"]\s*,\s*(['"`])[^'"`$]*\1\s*$/i.test(m[1]))
            out.add('insertAdjacentHTML with a non-literal value');
    for (const m of src.matchAll(/new\s+(?:sap\.ui\.core\.)?HTML\s*\(\s*\{([^}]*)\}/g)) {
        const content = /content\s*:\s*([^,}]+)/.exec(m[1])?.[1];
        if (content !== undefined && !LITERAL.test(content) && !/sanitizeContent\s*:\s*true/.test(m[1]))
            out.add('sap.ui.core.HTML with dynamic content and no sanitizeContent');
    }
    return [...out];
}
/** Reads the rendered DOM for executable content inside UI5 controls. Runs in the page. */
const readUnsafeControls = () => {
    const found = new Map();
    const URI_ATTRS = ['href', 'src', 'action', 'formaction', 'xlink:href', 'data'];
    for (const el of Array.from(document.querySelectorAll('[data-sap-ui], [data-sap-ui] *'))) {
        const owner = el.closest('[data-sap-ui]');
        if (!owner)
            continue;
        const reasons = [];
        if (el.tagName === 'SCRIPT')
            reasons.push('inline <script>');
        for (const a of Array.from(el.attributes)) {
            if (/^on[a-z]+$/i.test(a.name))
                reasons.push(`${a.name.toLowerCase()}= handler`);
            // eslint-disable-next-line no-control-regex
            else if (URI_ATTRS.includes(a.name.toLowerCase()) && /^[\s\u0000-\u001f]*javascript:/i.test(a.value))
                reasons.push('javascript: URI');
        }
        if (!reasons.length)
            continue;
        const id = owner.getAttribute('data-sap-ui') ?? owner.id ?? 'control';
        const set = found.get(id) ?? new Set();
        reasons.forEach((r) => set.add(r));
        found.set(id, set);
    }
    return [...found].slice(0, 10).map(([id, reasons]) => ({ id, reasons: [...reasons] }));
};
// ── Anonymous rows, verbose errors, versions ──────────────────────────────────────
const normalizeKey = (k) => k.replace(/[_-]/g, '').toLowerCase();
/** Personal-data fields common in SAP entity sets, on top of the shared list. Names only; values are never read out. */
const SAP_PII_KEY = /^(?:emailaddress|smtpaddr|smtpaddress|telephone|telnumber|tel1numbr|mobile|mobilephone|phonenumber|street|streetname|iban|bankaccount|bankacct|taxnumber|taxid|birthdate|dateofbirth|firstname|lastname|fullname|namefirst|namelast)$/;
/**
 * Entity rows in an OData V2 (`d.results`, `d`) or V4 (`value`) JSON body, or undefined if the body holds none.
 * Service documents and metadata are not rows. Returns counts and field names, never values.
 */
function odataRows(body) {
    let json;
    try {
        json = JSON.parse(body);
    }
    catch {
        return undefined;
    }
    if (!json || typeof json !== 'object')
        return undefined;
    const root = json;
    const d = root.d;
    let rows;
    if (Array.isArray(root.value)) {
        const items = root.value;
        const isServiceDoc = items.length > 0 && items.every((i) => !!i && typeof i === 'object' && 'name' in i && 'kind' in i);
        rows = isServiceDoc ? undefined : items;
    }
    else if (Array.isArray(d))
        rows = d;
    else if (d && typeof d === 'object') {
        if (Array.isArray(d.results))
            rows = d.results;
        else if ('__metadata' in d)
            rows = [d];
    }
    if (!Array.isArray(rows))
        return undefined;
    const objects = rows.filter((r) => !!r && typeof r === 'object' && !Array.isArray(r));
    if (!objects.length)
        return undefined;
    const fields = new Set();
    const populated = new Set();
    for (const o of objects.slice(0, 50)) {
        for (const [k, v] of Object.entries(o)) {
            if (k.startsWith('__') || k.startsWith('@') || k.includes('@odata') || (v !== null && typeof v === 'object'))
                continue;
            fields.add(k);
            if (v !== null && v !== '' && v !== 0 && v !== false)
                populated.add(k);
        }
    }
    return { count: objects.length, fields: [...fields], populated: [...populated], secrets: (0, sensitive_1.sensitiveFields)(objects.slice(0, 50), { anonymous: true }) };
}
/** Which of the given field names are personal data. Names only. */
const sapPiiFieldNames = (fields) => fields.filter((f) => SAP_PII_KEY.test(normalizeKey(f)) || (0, sensitive_1.piiFields)({ [f]: 'v1' }).length > 0);
exports.sapPiiFieldNames = sapPiiFieldNames;
/** What an OData error's `innererror` hands to the browser, described without repeating any value. */
function innererrorKinds(body) {
    const kinds = new Set();
    let inner;
    try {
        inner = JSON.parse(body).error?.innererror;
    }
    catch { /* maybe XML */ }
    if (inner && typeof inner === 'object') {
        for (const k of Object.keys(inner)) {
            const key = normalizeKey(k);
            if (key === 'application')
                kinds.add('the SAP application component and service');
            else if (key === 'transactionid')
                kinds.add('a gateway transaction id');
            else if (key === 'errorresolution')
                kinds.add('SAP error-resolution hints');
            else if (/^(?:stack|stacktrace|trace|callstack|backtrace)$/.test(key))
                kinds.add('a stack trace');
        }
        if ((0, exports.hasStackTrace)(JSON.stringify(inner)))
            kinds.add('an ABAP or runtime stack trace');
    }
    else {
        const xml = /<innererror\b[\s\S]*?<\/innererror>/i.exec(body)?.[0];
        if (xml) {
            if (/<application\b/i.test(xml))
                kinds.add('the SAP application component and service');
            if (/<transactionid\b/i.test(xml))
                kinds.add('a gateway transaction id');
            if (/<Error_Resolution\b/i.test(xml))
                kinds.add('SAP error-resolution hints');
            if ((0, exports.hasStackTrace)(xml))
                kinds.add('an ABAP or runtime stack trace');
        }
    }
    return [...kinds];
}
/** SAPUI5 below this minor release (1.x) is treated as out of maintenance, below REVIEW as one to check. A heuristic: SAP's release page is the authority. */
exports.UI5_OUT_OF_MAINTENANCE_BELOW = 96;
exports.UI5_REVIEW_BELOW = 108;
function ui5VersionStatus(version) {
    const m = /^(\d+)\.(\d+)/.exec(version ?? '');
    if (!m)
        return undefined;
    const major = Number(m[1]);
    const minor = Number(m[2]);
    if (major < 1)
        return 'old';
    if (major > 1)
        return 'ok';
    return minor < exports.UI5_OUT_OF_MAINTENANCE_BELOW ? 'old' : minor < exports.UI5_REVIEW_BELOW ? 'review' : 'ok';
}
/** Does this look like a session/CSRF token a server would issue (not a placeholder, long enough, not a single repeated character)? Returns the problems. */
function weakTokenReasons(token) {
    const out = [];
    if (token.length < 16)
        out.push('shorter than 16 characters');
    if (new Set(token).size < 6)
        out.push('very few distinct characters');
    return out;
}
const TOKEN_PLACEHOLDER = /^(?:fetch|required|unsafe|null|undefined)?$/i;
/** True if a request's X-CSRF-Token header carries a real token rather than `Fetch`, `Required` or nothing. */
const hasUsableToken = (value) => !!value && !TOKEN_PLACEHOLDER.test(value.trim());
exports.hasUsableToken = hasUsableToken;
const EMPTY_DOM = { iconButtons: [], tables: [], blockLayer: false };
/** Runs in the page. Reads the rendered UI5 controls for accessible names and a block layer that is still covering the view. */
const readUi5Dom = () => {
    const shown = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none' && !el.closest('[aria-hidden="true"]');
    const text = (el) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
    const named = (el) => {
        if (!el)
            return false;
        if ((el.getAttribute('aria-label') ?? '').trim() || (el.getAttribute('title') ?? '').trim())
            return true;
        return (el.getAttribute('aria-labelledby') ?? '').split(/\s+/).filter(Boolean).some((id) => text(document.getElementById(id)) !== '');
    };
    const label = (el, kind) => el.id || kind;
    const iconButtons = [];
    for (const b of Array.from(document.querySelectorAll('.sapMBtn, button.sapMBtnBase'))) {
        if (!shown(b) || !b.querySelector('.sapUiIcon, .sapMBtnIcon') || text(b) !== '' || named(b))
            continue;
        iconButtons.push(label(b, 'sap.m.Button'));
    }
    const tables = [];
    const seen = new Set();
    for (const t of Array.from(document.querySelectorAll('.sapMListTbl, .sapMList, .sapUiTable'))) {
        const isTable = t.classList.contains('sapUiTable') || t.classList.contains('sapMListTbl') || !!t.querySelector('table');
        if (!isTable || seen.has(t) || !shown(t))
            continue;
        seen.add(t);
        const inner = t.querySelector('table, [role="grid"], [role="treegrid"], [role="table"]');
        const caption = text(t.querySelector('caption'));
        if (named(t) || named(inner) || caption)
            continue;
        tables.push(label(t, t.classList.contains('sapUiTable') ? 'sap.ui.table.Table' : 'sap.m.Table'));
    }
    const viewport = window.innerWidth * window.innerHeight;
    const dialogOpen = Array.from(document.querySelectorAll('.sapMDialogOpen, .sapMPopup-CLS, [role="dialog"], [role="alertdialog"]')).some(shown);
    const blockLayer = !dialogOpen && Array.from(document.querySelectorAll('#sap-ui-blocklayer-popup, .sapUiBlockLayer, .sapUiBLy')).some((el) => {
        if (!shown(el))
            return false;
        const r = el.getBoundingClientRect();
        return r.width * r.height >= viewport * 0.5;
    });
    return { iconButtons: iconButtons.slice(0, 20), tables: tables.slice(0, 20), blockLayer };
};
/** Tolerates a page that answers with something else, such as a test double. */
const asDom = (raw) => {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw))
        return EMPTY_DOM;
    const r = raw;
    return { iconButtons: Array.isArray(r.iconButtons) ? r.iconButtons : [], tables: Array.isArray(r.tables) ? r.tables : [], blockLayer: !!r.blockLayer };
};
// ── Shell pages and cookies ──────────────────────────────────────────────────────
const SHELL_PATH = /FioriLaunchpad\.html|\/ushell\/|\/sap\/bc\/ui2\/flp|\/sap\/flp\b|\/cp\.portal\b|\/shells\/abap\b/i;
const SHELL_BODY = /sap[./]ushell|sap-ushell-config|FioriLaunchpad/i;
const SESSION_COOKIE = /^(?:MYSAPSSO2|SAP_SESSIONID_.+|sap-contextid|saplb_.+|JSESSIONID|SESSION|connect\.sid|.*session[-_]?id.*)$/i;
const noHash = (u) => u.split('#')[0];
/** Holds the SAP client and language. Read by scripts and the server, so HttpOnly is not expected, but Secure and SameSite are. */
const USER_CONTEXT_COOKIE = /^sap-usercontext$/i;
function isShellPage(visit) {
    if (visit.ui5?.shell)
        return true;
    if (SHELL_PATH.test(pathOf(visit.url)))
        return true;
    const doc = visit.resources.find((r) => r.resourceType === 'document' && noHash(r.url) === noHash(visit.url));
    return !!doc?.body && SHELL_BODY.test(doc.body);
}
function parseSetCookie(raw) {
    const [pair, ...attrs] = raw.split(';').map((s) => s.trim());
    const lower = attrs.map((a) => a.toLowerCase());
    return { name: pair.split('=')[0].trim(), secure: lower.includes('secure'), httpOnly: lower.includes('httponly'), sameSite: lower.map((a) => /^samesite=(.+)$/.exec(a)?.[1]).find(Boolean) };
}
// ── The check ────────────────────────────────────────────────────────────────────
const checkFioriHygiene = async (ctx) => {
    const visits = ctx.visits.filter((v) => v.ui5?.detected);
    if (!visits.length)
        return []; // dormant: not a UI5 page
    const desktop = visits.find((v) => v.name === 'desktop') ?? visits[0];
    const route = desktop.url;
    const resources = ctx.resources();
    const out = [];
    const add = (id, severity, title, detail, remediation) => out.push({ id: `fiori/${id}`, category: 'fiori', severity, title, detail, remediation, location: ctx.targetUrl });
    const list = (items, n = 4) => items.slice(0, n).join('; ') + (items.length > n ? ` (+${items.length - n} more)` : '');
    const label = (r) => `${r.method} ${(0, secrets_1.redactUrl)(pathOf(r.url))}`;
    const odata = resources.filter((r) => (0, exports.isODataUrl)(r.url));
    // 1. Unsafe HTML controls: rendered DOM first, then first-party controller source.
    const renderedRaw = await (0, async_1.withTimeout)(desktop.page.evaluate(readUnsafeControls), 10_000).catch(() => []);
    const rendered = Array.isArray(renderedRaw) ? renderedRaw : [];
    if (rendered.length) {
        add('unsafe-html-control', 'critical', 'Executable content rendered inside a UI5 HTML control', `Control(s) ${list(rendered.map((c) => `\`${c.id}\` (${c.reasons.join(', ')})`))} contain content a browser can execute, which is XSS if any part of it can be influenced by a user.`, 'Do not render untrusted markup with sap.ui.core.HTML. Set sanitizeContent: true, or build the view with UI5 controls and data binding, and remove inline scripts, on* handlers and javascript: URIs.');
    }
    const unsafeCode = new Map();
    for (const r of resources) {
        if (r.resourceType !== 'script' || !r.body || !(0, origin_1.isFirstParty)(r.url, route) || /\/resources\/sap\/|sap-ui-/i.test(pathOf(r.url)))
            continue;
        const reasons = scanControllerSource(r.body);
        if (reasons.length)
            unsafeCode.set((0, secrets_1.redactUrl)(pathOf(r.url)), reasons);
    }
    if (unsafeCode.size) {
        add('unsafe-html-control', 'warning', 'Unsafe HTML handling in UI5 controller code', list([...unsafeCode].map(([file, reasons]) => `${file}: ${reasons.join(', ')}`)), 'Prefer data binding or sap.m.FormattedText. If HTML is required, set sanitizeContent: true or sanitize the value first.');
    }
    // 1b. Fiori / UI5 accessibility and a block layer that never lifted.
    const dom = asDom(await (0, async_1.withTimeout)(desktop.page.evaluate(readUi5Dom), 10_000).catch(() => undefined));
    if (dom.iconButtons.length) {
        add('icon-button-no-label', 'warning', 'Icon-only sap.m.Button without an accessible name', `${dom.iconButtons.length} icon-only button(s) have no text, tooltip, aria-label or aria-labelledby: ${list(dom.iconButtons.map((i) => `\`${i}\``))}. Screen-reader users hear only "button".`, 'Give each icon-only sap.m.Button a tooltip, or an ariaLabelledBy pointing at a sap.ui.core.InvisibleText. Text the button in the i18n bundle.');
    }
    if (dom.tables.length) {
        add('table-no-label', 'warning', 'Table without an accessible label', `${dom.tables.length} table(s) have no aria-label, aria-labelledby, title or caption: ${list(dom.tables.map((i) => `\`${i}\``))}.`, 'Set ariaLabelledBy on sap.m.Table / sap.ui.table.Table to the table title (or an InvisibleText) so assistive technology can announce what the table lists.');
    }
    if (dom.blockLayer) {
        add('stuck-blocklayer', 'warning', 'A UI5 block layer is still covering the page', 'A sap-ui-blocklayer overlay covers at least half the viewport after the page settled and no dialog is open, so users cannot click anything.', 'A busy state is never cleared: call setBusy(false) / BusyIndicator.hide() in a finally block and handle failed OData requests so the screen is released.');
    }
    // 2. OData: state-changing requests accepted without a CSRF token.
    const unprotected = odata.filter((r) => WRITE_METHODS.test(r.method) && r.status >= 200 && r.status < 300
        && !(0, exports.hasUsableToken)(r.requestHeaders['x-csrf-token']) && !(r.requestHeaders.authorization && !r.requestHeaders.cookie));
    if (unprotected.length) {
        add('odata-csrf-or-exposure', 'critical', 'OData change requests accepted without an X-CSRF-Token', `${list([...new Set(unprotected.map(label))])} succeeded with no usable X-CSRF-Token header (absent, empty, or still \`Fetch\`/\`Required\`). Bydor only observed requests the page made; it sent none itself.`, 'Require a valid X-CSRF-Token on every POST, PUT, MERGE, PATCH and DELETE to the gateway, and keep the CSRF protection of the OData service enabled.');
    }
    // 3. OData: $metadata readable without credentials.
    const exposed = new Set();
    const isEdmx = (body) => !!body && /<(?:edmx:)?Edmx\b|<Schema\b|"\$EntityContainer"/i.test(body);
    const roots = new Set();
    for (const r of odata) {
        const root = serviceRoot(r.url);
        if (root && new URL(r.url).origin === ctx.origin)
            roots.add(root);
        if (/\/\$metadata$/i.test(pathOf(r.url)) && r.method === 'GET' && r.status === 200 && isEdmx(r.body)
            && !r.requestHeaders.authorization && !r.requestHeaders.cookie && root)
            exposed.add(root);
    }
    for (const root of [...roots].filter((r) => !exposed.has(r)).slice(0, MAX_METADATA_PROBES)) {
        const res = await ctx.probe(`${root}/$metadata`, {}, { anonymous: true }).catch(() => null);
        if (res?.status === 200 && isEdmx(res.body))
            exposed.add(root);
    }
    if (exposed.size) {
        add('odata-csrf-or-exposure', 'warning', 'OData $metadata is readable without credentials', `Service description served to an anonymous request: ${list([...exposed].map((p) => `${(0, secrets_1.redactUrl)(p)}/$metadata`))}. It lists every entity, property and function import.`, 'Require authentication for the whole OData service, or restrict $metadata to signed-in users. Preview and staging URLs should not be public.');
    }
    // 3b. Service document (the list of entity sets) readable without credentials.
    const isServiceDoc = (body) => !!body && (/"EntitySets"\s*:/.test(body) || /<service\b[\s\S]*<workspace\b/i.test(body) || /"@odata\.context"[\s\S]*"value"\s*:\s*\[\s*\{[^}]*"kind"/.test(body));
    const docs = new Set();
    for (const r of odata) {
        const root = serviceRoot(r.url);
        if (root && r.method === 'GET' && r.status === 200 && pathOf(r.url).replace(/\/$/, '') === root && isServiceDoc(r.body) && !r.requestHeaders.authorization && !r.requestHeaders.cookie)
            docs.add(root);
    }
    for (const root of [...roots].filter((r) => !docs.has(r)).slice(0, MAX_METADATA_PROBES)) {
        const res = await ctx.probe(`${root}/`, {}, { anonymous: true }).catch(() => null);
        if (res?.status === 200 && isServiceDoc(res.body))
            docs.add(root);
    }
    if (docs.size) {
        add('odata-csrf-or-exposure', 'warning', 'OData service document is readable without credentials', `The list of entity sets was served to an anonymous request: ${list([...docs].map((p) => (0, secrets_1.redactUrl)(p)))}.`, 'Require authentication for the whole OData service, not only for its entity sets.');
    }
    // 4. Error responses (including $batch sub-responses) that reveal the SAP landscape.
    const batches = odata.filter((r) => /\/\$batch$/i.test(pathOf(r.url)) && /multipart\/mixed/i.test(r.contentType) && !!r.body);
    const leaks = new Set();
    for (const r of odata)
        if (r.status >= 400 && r.body)
            internalLeaks(r.body).forEach((l) => leaks.add(l));
    const parsed = batches.map((r) => ({ r, parts: parseODataBatch(r.body, r.contentType) }));
    for (const { parts } of parsed)
        for (const p of parts)
            if (p.status >= 400)
                internalLeaks(p.body).forEach((l) => leaks.add(l));
    if (leaks.size) {
        add('odata-csrf-or-exposure', 'warning', 'OData error responses reveal internal SAP details', `Found in 4xx/5xx responses: ${list([...leaks])}. Values are not repeated here.`, 'Return generic error messages to browsers; keep hostnames, client numbers and stack traces in the SAP system log (ST22, /IWFND/ERROR_LOG).');
    }
    // 5. $batch envelopes that return 200 while a sub-request failed.
    for (const { r, parts } of parsed) {
        if (r.status !== 200)
            continue;
        const failed = parts.filter((p) => p.status >= 500 || (0, exports.hasStackTrace)(p.body));
        if (!failed.length)
            continue;
        const kinds = [...new Set(failed.map((p) => `${p.status} ${p.statusText}`.trim()))];
        add('odata-batch-error', 'critical', 'OData $batch returned HTTP 200 but a sub-request failed', `${failed.length} of ${parts.length} sub-request(s) in ${label(r)} failed (${list(kinds)})${failed.some((p) => (0, exports.hasStackTrace)(p.body)) ? ', with a stack trace in the response' : ''}. Message: "${excerpt(failed[0].body)}".`, 'Make the $batch envelope reflect failure, or fix the failing request. Hidden errors leave Fiori screens half-loaded while monitoring sees only 200s.');
    }
    // 5b. error.innererror detail in error responses.
    const verbose = new Set();
    for (const r of odata)
        if (r.status >= 400 && r.body)
            innererrorKinds(r.body).forEach((k) => verbose.add(k));
    for (const { parts } of parsed)
        for (const p of parts)
            if (p.status >= 400)
                innererrorKinds(p.body).forEach((k) => verbose.add(k));
    if (verbose.size) {
        add('odata-verbose-error', 'warning', 'OData error responses include innererror detail', `\`error.innererror\` in 4xx/5xx responses reveals ${list([...verbose])}. Values are not repeated here.`, 'Turn off verbose errors for production (/IWFND/ERROR_LOG and ST22 keep the detail), or return only the message text to browsers. For V4 set the error-detail level to minimal.');
    }
    // 5c. Entity rows delivered to a visitor who is not signed in. Field names and counts only, never values.
    if (!ctx.authenticated && !ctx.hasCredentials) {
        const sets = new Map();
        const addRows = (name, body) => {
            const rows = body ? odataRows(body) : undefined;
            if (!rows)
                return;
            const cur = sets.get(name) ?? { rows: 0, populated: new Set(), secrets: new Set() };
            cur.rows = Math.max(cur.rows, rows.count);
            rows.populated.forEach((f) => cur.populated.add(f));
            rows.secrets.forEach((f) => cur.secrets.add(f));
            sets.set(name, cur);
        };
        for (const r of odata) {
            if (r.method !== 'GET' || r.status !== 200 || r.requestHeaders.authorization || /\/\$(?:metadata|batch)$/i.test(pathOf(r.url)))
                continue;
            addRows(label(r).replace(/\([^)]*\)/g, '(…)'), r.body);
        }
        for (const { r, parts } of parsed) {
            if (r.requestHeaders.authorization)
                continue;
            for (const p of parts)
                if (p.status === 200)
                    addRows(`${(0, secrets_1.redactUrl)(serviceRoot(r.url) ?? '')}/$batch`, p.body);
        }
        if (sets.size) {
            const pii = new Set();
            const secrets = new Set();
            let rowsTotal = 0;
            for (const v of sets.values()) {
                rowsTotal += v.rows;
                (0, exports.sapPiiFieldNames)([...v.populated]).forEach((f) => pii.add(f));
                v.secrets.forEach((f) => secrets.add(f));
            }
            const named = [...sets].map(([n, v]) => `${n} (${v.rows} row${v.rows === 1 ? '' : 's'})`);
            const severity = secrets.size ? 'critical' : pii.size ? 'warning' : 'info';
            add('odata-anonymous-data', severity, 'OData entity rows are returned to a visitor who is not signed in', `${list(named)} returned ${rowsTotal} row(s) with no credentials${secrets.size ? `; secret-like fields: ${list([...secrets])}` : ''}${pii.size ? `; personal fields: ${list([...pii])}` : ''}${severity === 'info' ? '; no personal fields recognised' : ''}. Field values are not repeated here.`, 'Require authentication (or a restricted technical user and authorisation checks) on the entity sets, and make sure personal fields are not selectable by anonymous callers. Public catalogue data is fine if it is meant to be public.');
        }
    }
    // 5d. CSRF tokens that are weak or shared. Values are never reported.
    const tokensByRoot = new Map();
    for (const v of ctx.visits) {
        for (const r of v.resources) {
            const token = r.headers['x-csrf-token'];
            const root = serviceRoot(r.url);
            if (!root || !(0, exports.isODataUrl)(r.url) || !(0, exports.hasUsableToken)(token))
                continue;
            const byVisit = tokensByRoot.get(root) ?? new Map();
            byVisit.set(v.name, (byVisit.get(v.name) ?? new Set()).add(token));
            tokensByRoot.set(root, byVisit);
        }
    }
    const weak = [];
    for (const [root, byVisit] of tokensByRoot) {
        const reasons = new Set();
        for (const tokens of byVisit.values())
            for (const t of tokens)
                weakTokenReasons(t).forEach((x) => reasons.add(x));
        const desktopTokens = byVisit.get('desktop');
        const mobileTokens = byVisit.get('mobile');
        if (!ctx.authenticated && desktopTokens && mobileTokens && [...desktopTokens].some((t) => mobileTokens.has(t)))
            reasons.add('identical in two separate sessions, so not per session');
        if (reasons.size)
            weak.push(`${(0, secrets_1.redactUrl)(root)} (${[...reasons].join(', ')})`);
    }
    if (weak.length) {
        add('csrf-weak', 'warning', 'The OData CSRF token is weak or not per session', `${list(weak)}. The token value is not repeated here.`, 'Issue a new random X-CSRF-Token for each session (at least 128 bits) and invalidate it on logout. Do not cache or hard-code it.');
    }
    // 5e. Debug mode, preload and the UI5 version.
    const debug = [...new Set(visits.flatMap((v) => v.ui5?.debug ?? []))];
    const preloadOff = visits.some((v) => v.ui5?.preloadOff);
    if (debug.length || preloadOff) {
        const reasons = [...debug, ...(preloadOff ? ['component preload is switched off (sap-ui-xx-componentPreload=off)'] : [])];
        add('debug-mode', debug.length ? 'warning' : 'info', debug.length ? 'SAPUI5 is running in debug mode' : 'SAPUI5 component preload is switched off', `${list(reasons)}. Debug sources are readable, large and slow, and component preload off makes the app fetch every file separately.`, 'Remove sap-ui-debug and sap-ui-xx-componentPreload=off from deployed URLs and the bootstrap tag (data-sap-ui-debug, data-sap-ui-xx-componentPreload).');
    }
    let version = desktop.ui5?.version;
    let versionSource = 'sap.ui.version';
    const fromJson = (body) => { try {
        const v = JSON.parse(body ?? '').version;
        return typeof v === 'string' ? v : undefined;
    }
    catch {
        return undefined;
    } };
    if (!version) {
        const seenJson = resources.find((r) => /sap-ui-version\.json$/i.test(pathOf(r.url)) && r.status === 200);
        version = fromJson(seenJson?.body);
        versionSource = 'sap-ui-version.json';
    }
    const coreSrc = desktop.ui5?.coreSrc;
    if (!version && coreSrc && new URL(coreSrc).origin === ctx.origin) {
        const res = await ctx.probe(coreSrc.replace(/[^/]*$/, 'sap-ui-version.json').replace(ctx.origin, ''), {}, { anonymous: true }).catch(() => null);
        if (res?.status === 200) {
            version = fromJson(res.body);
            versionSource = 'sap-ui-version.json';
        }
    }
    const status = ui5VersionStatus(version);
    if (status === 'old' || status === 'review') {
        add('outdated-ui5', status === 'old' ? 'warning' : 'info', status === 'old' ? 'SAPUI5 version is out of maintenance' : 'SAPUI5 version should be checked against SAP maintenance', `SAPUI5 ${version} (from ${versionSource}) is ${status === 'old' ? `older than 1.${exports.UI5_OUT_OF_MAINTENANCE_BELOW}, which no longer receives fixes` : `older than 1.${exports.UI5_REVIEW_BELOW}; confirm it is still in maintenance`}. This is a heuristic: SAP's version overview is the authority.`, 'Upgrade to a maintained SAPUI5 release (see the SAPUI5 Versions Maintenance Status page) and keep the Fiori front-end server patched.');
    }
    // 6. Launchpad / shell pages: caching and session cookies.
    for (const v of visits.filter((x) => x.name === 'desktop').filter(isShellPage)) {
        const problems = [];
        if (v.mainStatus === 200 && !/no-store/i.test(v.mainHeaders['cache-control'] ?? ''))
            problems.push('the shell page has no `Cache-Control: no-store`');
        const secureMatters = /^https:/i.test(v.url) || !(0, origin_1.isLoopback)(v.url);
        const cookies = [...v.mainSetCookies, ...v.resources.filter((r) => (0, origin_1.isFirstParty)(r.url, v.url)).flatMap((r) => r.setCookies)]
            .map(parseSetCookie).filter((c) => SESSION_COOKIE.test(c.name));
        const noHttpOnly = [...new Set(cookies.filter((c) => !c.httpOnly).map((c) => c.name))];
        const noSecure = secureMatters ? [...new Set(cookies.filter((c) => !c.secure).map((c) => c.name))] : [];
        if (noHttpOnly.length)
            problems.push(`session cookie(s) without HttpOnly: ${noHttpOnly.join(', ')}`);
        if (noSecure.length)
            problems.push(`session cookie(s) without Secure: ${noSecure.join(', ')}`);
        if (problems.length) {
            add('session-cache-hygiene', 'warning', 'Fiori Launchpad session hygiene', `${problems.join('; ')}.`, 'Send `Cache-Control: no-store` on the launchpad and set Secure and HttpOnly on session cookies (ICF logon settings, or the web dispatcher/reverse proxy).');
        }
    }
    // 6b. SAP session cookies on every UI5 page: SameSite everywhere; Secure and HttpOnly here unless the shell check above has them.
    for (const v of visits.filter((x) => x.name === 'desktop')) {
        const shell = isShellPage(v);
        const secureMatters = /^https:/i.test(v.url) || !(0, origin_1.isLoopback)(v.url);
        const cookies = [...v.mainSetCookies, ...v.resources.filter((r) => (0, origin_1.isFirstParty)(r.url, v.url)).flatMap((r) => r.setCookies)]
            .map(parseSetCookie).filter((c) => SESSION_COOKIE.test(c.name) || USER_CONTEXT_COOKIE.test(c.name));
        const names = (pred) => [...new Set(cookies.filter(pred).map((c) => c.name))];
        const covered = (c) => shell && SESSION_COOKIE.test(c.name);
        const noHttpOnly = names((c) => !c.httpOnly && !covered(c) && !USER_CONTEXT_COOKIE.test(c.name));
        const noSecure = secureMatters ? names((c) => !c.secure && !covered(c)) : [];
        const noSameSite = names((c) => !c.sameSite || (c.sameSite === 'none' && !c.secure));
        const problems = [
            ...(noHttpOnly.length ? [`without HttpOnly: ${noHttpOnly.join(', ')}`] : []),
            ...(noSecure.length ? [`without Secure: ${noSecure.join(', ')}`] : []),
            ...(noSameSite.length ? [`without a usable SameSite: ${noSameSite.join(', ')}`] : []),
        ];
        if (problems.length) {
            add('session-cookie-flags', noHttpOnly.length || noSecure.length ? 'warning' : 'info', 'SAP session cookie flags are incomplete', `Set-Cookie ${problems.join('; ')}.`, 'Set Secure, HttpOnly and SameSite=Lax (or Strict) on SAP_SESSIONID_*, MYSAPSSO2 and JSESSIONID, and Secure plus SameSite on sap-usercontext (ICF logon settings, profile parameter login/ticket_*, or the web dispatcher).');
        }
    }
    // Settlement is reported so a half-rendered page is never mistaken for a clean one.
    const unsettled = visits.filter((v) => !v.ui5.settled);
    if (unsettled.length) {
        add('not-settled', 'info', 'UI5 was still busy when the scan ran', `The busy indicator did not clear within ${exports.UI5_SETTLE_TIMEOUT_MS / 1000}s on ${unsettled.map((v) => v.name).join(' and ')}; results may reflect a partly rendered view.${unsettled.some((v) => (v.ui5?.pendingOData ?? 0) > 0) ? ` ${Math.max(...unsettled.map((v) => v.ui5?.pendingOData ?? 0))} OData request(s) had not answered.` : ''}`, 'Check that the app finishes loading for an anonymous visitor, or scan a signed-in session with --auth-state.');
    }
    if (!out.length) {
        add('ok', 'pass', 'SAPUI5 / Fiori hygiene checks passed', `SAPUI5${desktop.ui5?.version ? ` ${desktop.ui5.version}` : ''} detected: no unsafe HTML controls, unprotected OData changes, exposed $metadata, hidden $batch failures or launchpad session problems seen.`, '—');
    }
    return out;
};
exports.checkFioriHygiene = checkFioriHygiene;
