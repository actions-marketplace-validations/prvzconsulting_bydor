/**
 * The buttons and forms Bydor saw and did not use. It never clicks or submits, so a report names what that left untested,
 * page by page. Looking only: nothing here touches the page.
 */
import type { Page } from 'playwright';
import { withTimeout } from './utils/async';
import type { ScanResult, UntestedPage } from './types';

export interface Controls { buttons: string[]; forms: string[] }

export const NOT_TESTED_TITLE = 'Not tested: buttons and forms';
export const NOT_TESTED_NOTE = 'Bydor did not click any button or send any form, because that could change data or lead away from the page. What happens after them was not checked. '
  + 'If one opens a screen with its own address, scan that address. Cards, rows and other clickable things that are not marked up as buttons are not listed.';

/** The visible buttons and forms on a page, including those inside open shadow roots, by the name a person would see. */
export async function collectControls(page: Page): Promise<Controls> {
  return withTimeout(page.evaluate(() => {
    const buttons: string[] = [];
    const forms: string[] = [];
    const clean = (s: string | null | undefined) => (s ?? '').replace(/\s+/g, ' ').trim();
    const shown = (el: Element) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
    const labelled = (el: Element) => clean(el.getAttribute('aria-label')) || clean((el.getAttribute('aria-labelledby') ?? '').split(' ')
      .map((id) => (id ? (el.getRootNode() as Document).getElementById?.(id)?.textContent : '')).join(' '));
    const buttonName = (el: Element) => labelled(el) || clean((el as HTMLElement).innerText) || clean((el as HTMLInputElement).value)
      || clean(el.getAttribute('title')) || clean(el.querySelector('img[alt]')?.getAttribute('alt'));
    const formName = (el: Element) => {
      const submit = el.querySelector('button:not([type=button]):not([type=reset]), input[type=submit]');
      return labelled(el) || clean(el.querySelector('legend, h1, h2, h3, h4, h5, h6')?.textContent) || clean(el.getAttribute('name'))
        || clean(el.getAttribute('id')) || (submit ? buttonName(submit) : '');
    };
    const walk = (root: Document | ShadowRoot) => {
      for (const el of Array.from(root.querySelectorAll('*'))) {
        if (el.shadowRoot) walk(el.shadowRoot);
        // A link with a real address is followed, so it is not listed even when it is styled as a button.
        const href = el.getAttribute('href');
        const link = el.tagName === 'A' && !!href && !/^(?:#|javascript:)/i.test(href);
        if (!link && el.matches('button, input[type=button], input[type=submit], input[type=reset], input[type=image], [role=button]') && shown(el)) buttons.push(buttonName(el));
        if (el.tagName === 'FORM' && shown(el)) forms.push(formName(el));
      }
    };
    walk(document);
    return { buttons, forms };
  }), 10_000);
}

const EMAIL = /[^\s@“”"']+@[^\s@“”"']+\.[A-Za-z]{2,}/g;
const MAX_NAME = 60;

/** Names are quoted from the page, so they are shortened and lose any email address. `scrub` removes session values. */
function label(name: string, scrub: (s: string) => string): string {
  const text = scrub(name).replace(EMAIL, '[email]');
  if (!text) return 'unnamed';
  return `“${text.length > MAX_NAME ? `${text.slice(0, MAX_NAME)}…` : text}”`;
}

/** One list for a page from its screen sizes: a control counts as often as the screen that shows it most. */
export function pageControls(screens: Controls[], scrub: (s: string) => string): Controls {
  const merge = (lists: string[][]) => {
    const most = new Map<string, number>();
    for (const list of lists) {
      const here = new Map<string, number>();
      for (const name of list) { const l = label(name, scrub); here.set(l, (here.get(l) ?? 0) + 1); }
      for (const [l, n] of here) most.set(l, Math.max(n, most.get(l) ?? 0));
    }
    return [...most].map(([l, n]) => (n > 1 ? `${l} ×${n}` : l));
  };
  return { buttons: merge(screens.map((s) => s.buttons)), forms: merge(screens.map((s) => s.forms)) };
}

/** What every page shares (a header, a footer) is named once, so each page lists only its own. */
export function untestedPages(result: Pick<ScanResult, 'notClicked' | 'pages'>, pageLabel: (url: string) => string): { where: string; buttons: string[]; forms: string[] }[] {
  const all: UntestedPage[] = result.notClicked ?? [];
  const everywhere = (key: 'buttons' | 'forms') => new Set(result.pages.length > 1 && all.length === result.pages.length
    ? all[0][key].filter((n) => all.every((p) => p[key].includes(n))) : []);
  const shared = { buttons: everywhere('buttons'), forms: everywhere('forms') };
  const rows = all.map((p) => ({ where: pageLabel(p.page), buttons: p.buttons.filter((n) => !shared.buttons.has(n)), forms: p.forms.filter((n) => !shared.forms.has(n)) }));
  return [{ where: 'Every page', buttons: [...shared.buttons], forms: [...shared.forms] }, ...rows].filter((r) => r.buttons.length || r.forms.length);
}

/** `Buttons (2): “Pay”, “Decline”. Forms (1): “Finance”.` */
export function untestedText(row: Controls): string {
  const count = (list: string[]) => list.reduce((n, l) => n + Number(/ ×(\d+)$/.exec(l)?.[1] ?? 1), 0);
  return [row.buttons.length ? `Buttons (${count(row.buttons)}): ${row.buttons.join(', ')}.` : '', row.forms.length ? `Forms (${count(row.forms)}): ${row.forms.join(', ')}.` : ''].filter(Boolean).join(' ');
}
