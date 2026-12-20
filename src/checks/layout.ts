import type { Check, Finding, Visit } from '../types';
import { redactText, redactUrl } from './secrets';
import { withTimeout } from '../utils/async';
import { isFirstParty, isSameOrigin } from '../utils/origin';

const EVALUATE_TIMEOUT_MS = 15_000;

interface Metrics {
  overflow: { scrollWidth: number; clientWidth: number; offenders: string[] };
  obscured: string[];
  brokenImages: string[];
}

async function measure(visit: Visit): Promise<Metrics> {
  const { page } = visit;
  // Encourage lazy images to load before measuring.
  await withTimeout(page.evaluate(() => document.querySelectorAll('img[loading="lazy"]').forEach((i) => ((i as HTMLImageElement).loading = 'eager'))), 5_000).catch(() => {});
  await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {});

  return withTimeout(page.evaluate(() => {
    const describe = (el: Element) => {
      const e = el as HTMLElement;
      const cls = typeof e.className === 'string' ? e.className.trim().split(/\s+/).filter(Boolean).slice(0, 2).join('.') : '';
      const txt = (e.innerText || (e as HTMLInputElement).value || '').trim().slice(0, 24);
      return `${el.tagName.toLowerCase()}${e.id ? '#' + e.id : ''}${cls ? '.' + cls : ''}${txt ? ` "${txt}"` : ''}`;
    };
    const de = document.documentElement;
    const vw = de.clientWidth;
    const scrollWidth = Math.max(de.scrollWidth, document.body?.scrollWidth ?? 0);

    const clippedByAncestor = (el: Element) => {
      for (let p = el.parentElement; p && p !== document.body && p !== de; p = p.parentElement) {
        const ox = getComputedStyle(p).overflowX;
        if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return true;
      }
      return false;
    };
    const offenders: { d: string; right: number }[] = [];
    if (scrollWidth > vw + 1) {
      const all = Array.from(document.body.querySelectorAll('*')).slice(0, 4000);
      for (const el of all) {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.right > vw + 1 && getComputedStyle(el).display !== 'none' && !clippedByAncestor(el)) {
          offenders.push({ d: describe(el), right: Math.round(r.right) });
        }
      }
      offenders.sort((a, b) => b.right - a.right);
    }

    const INTERACTIVE = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link]';
    const obscured: string[] = [];
    const els = Array.from(document.querySelectorAll(INTERACTIVE)).slice(0, 150);
    for (const el of els) {
      const h = el as HTMLElement;
      const cs = getComputedStyle(h);
      if ((h as HTMLButtonElement).disabled || h.closest('[aria-hidden="true"],[inert]')) continue;
      if (cs.visibility === 'hidden' || cs.display === 'none' || cs.pointerEvents === 'none' || Number(cs.opacity) === 0) continue;
      let r = h.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) continue;
      h.scrollIntoView({ block: 'center', inline: 'nearest' });
      r = h.getBoundingClientRect();
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;
      if (cx < 0 || cy < 0 || cx > window.innerWidth || cy > window.innerHeight) continue; // off-screen: covered by overflow check
      const top = document.elementFromPoint(cx, cy);
      if (!top || h.contains(top) || top.contains(h)) continue;
      const other = top.closest(INTERACTIVE);
      obscured.push(`${describe(h)} ${other ? 'overlapped by' : 'covered by'} ${describe(other ?? top)}`);
    }
    window.scrollTo(0, 0);

    const brokenImages = Array.from(document.images)
      .filter((i) => i.complete && i.naturalWidth === 0 && (i.currentSrc || i.src))
      .map((i) => i.currentSrc || i.src);

    return {
      overflow: { scrollWidth, clientWidth: vw, offenders: offenders.slice(0, 3).map((o) => `${o.d} (right edge ${o.right}px)`) },
      obscured,
      brokenImages,
    };
  }), EVALUATE_TIMEOUT_MS, 'the page did not respond');
}

export const checkLayout: Check = async (ctx) => {
  const out: Finding[] = [];
  const main = ctx.visits[0];
  const loc = (v: Visit) => `${ctx.targetUrl} [${v.name} ${v.width}x${v.height}]`;

  if (main.mainStatus >= 400) {
    // A dead link found while crawling is worth fixing, but only a failing entry page or server error blocks.
    const linked = !main.isEntry && main.mainStatus < 500;
    out.push({
      id: linked ? 'layout/broken-link' : 'layout/main-status', category: 'layout', severity: linked ? 'warning' : 'critical',
      title: linked ? `Linked page returned HTTP ${main.mainStatus}` : `Main document returned HTTP ${main.mainStatus}`,
      detail: `${ctx.targetUrl} did not load successfully, so other results may be incomplete.`,
      remediation: 'Verify the URL, deployment status, and any preview protection (use `extra-headers` / `basic-auth` inputs).',
      location: ctx.targetUrl,
    });
  }

  for (const v of ctx.visits) {
    const before = out.length;
    const tag = `${v.name} ${v.width}x${v.height}`;
    // A frozen page still has network and console results worth reporting.
    const m = await measure(v).catch((e): Metrics => {
      out.push({
        id: `layout/unmeasured-${v.name}`, category: 'layout', severity: 'warning',
        title: `Layout could not be measured at ${tag}`,
        detail: (e as Error).message.split('\n')[0],
        remediation: 'Check the page for long-running or looping scripts that block the main thread.',
        location: loc(v),
      });
      return { overflow: { scrollWidth: 0, clientWidth: 0, offenders: [] }, obscured: [], brokenImages: [] };
    });

    if (m.overflow.scrollWidth > m.overflow.clientWidth + 1) {
      out.push({
        id: `layout/overflow-${v.name}`, category: 'layout', severity: 'warning',
        title: `Horizontal overflow at ${tag}`,
        detail: `scrollWidth ${m.overflow.scrollWidth}px > clientWidth ${m.overflow.clientWidth}px.${m.overflow.offenders.length ? ' Widest: ' + m.overflow.offenders.join('; ') : ''}`,
        remediation: 'Constrain the offending element (`max-width: 100%`, flexible widths, `overflow-wrap`) and test with browser devtools at this width.',
        location: loc(v),
      });
    }
    if (m.obscured.length) {
      out.push({
        id: `layout/obscured-${v.name}`, category: 'layout', severity: 'warning',
        title: `${m.obscured.length} interactive element(s) overlapped or obscured at ${tag}`,
        detail: m.obscured.slice(0, 3).join('; ') + (m.obscured.length > 3 ? ` (+${m.obscured.length - 3} more)` : ''),
        remediation: 'Fix z-index/positioning so controls are not covered by banners, sticky bars, or other elements; ensure they stay clickable.',
        location: loc(v),
      });
    }
    if (m.brokenImages.length) {
      out.push({
        id: `layout/broken-images-${v.name}`, category: 'layout', severity: 'warning',
        title: `${m.brokenImages.length} broken image(s) at ${tag}`,
        detail: m.brokenImages.slice(0, 3).map(redactUrl).join(', ') + (m.brokenImages.length > 3 ? ' …' : ''),
        remediation: 'Fix the image URLs/paths or remove the elements; check deploy artifacts include the assets.',
        location: loc(v),
      });
    }
    // Our own failures block the release; a subdomain's are a warning; other people's are only noted.
    const fiveXX = v.resources.filter((r) => r.status >= 500);
    const groups = [
      { list: fiveXX.filter((r) => isSameOrigin(r.url, ctx.origin)), from: '' },
      { list: fiveXX.filter((r) => !isSameOrigin(r.url, ctx.origin) && isFirstParty(r.url, ctx.origin)), from: ' from a subdomain or sibling origin' },
      { list: fiveXX.filter((r) => !isFirstParty(r.url, ctx.origin)), from: ' from third parties' },
    ];
    for (const [i, { list, from }] of groups.entries()) {
      if (!list.length) continue;
      const hard = list.some((r) => ['document', 'xhr', 'fetch'].includes(r.resourceType));
      out.push({
        id: `layout/http-5xx-${v.name}`, category: 'layout', severity: i === 2 ? 'info' : i === 0 && hard ? 'critical' : 'warning',
        title: `${list.length} HTTP 5xx response(s)${from} at ${tag}`,
        detail: list.slice(0, 3).map((r) => `${r.status} ${r.method} ${redactUrl(r.url)}`).join('; '),
        remediation: i === 2 ? 'Check that the page still works when this third-party service fails.' : 'Check server logs for these endpoints; a release should not ship with failing backend calls.',
        location: loc(v),
      });
    }
    const errs = [...v.pageErrors.map((e) => `uncaught: ${redactText(e, v.cookies)}`), ...v.consoleErrors.map((e) => `console.error: ${redactText(e, v.cookies)}`)];
    if (errs.length) {
      out.push({
        id: `layout/console-errors-${v.name}`, category: 'layout', severity: 'warning',
        title: `${errs.length} uncaught/console error(s) at ${tag}`,
        detail: [...new Set(errs)].slice(0, 3).join(' | '),
        remediation: 'Open devtools on this page, reproduce, and fix the thrown errors before release.',
        location: loc(v),
      });
    }
    if (out.length === before) {
      out.push({
        id: `layout/ok-${v.name}`, category: 'layout', severity: 'pass',
        title: `Layout OK at ${tag}`,
        detail: 'No overflow, obscured controls, broken images, 5xx or console errors.', remediation: '—',
      });
    }
  }
  return out;
};
