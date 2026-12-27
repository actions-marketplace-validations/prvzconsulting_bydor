"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.NOT_TESTED_NOTE = exports.NOT_TESTED_TITLE = void 0;
exports.collectControls = collectControls;
exports.pageControls = pageControls;
exports.untestedPages = untestedPages;
exports.untestedText = untestedText;
const async_1 = require("./utils/async");
exports.NOT_TESTED_TITLE = 'Not tested: buttons and forms';
exports.NOT_TESTED_NOTE = 'Bydor did not click any button or send any form, because that could change data or lead away from the page. What happens after them was not checked. '
    + 'If one opens a screen with its own address, scan that address. Cards, rows and other clickable things that are not marked up as buttons are not listed.';
/** The visible buttons and forms on a page, including those inside open shadow roots, by the name a person would see. */
async function collectControls(page) {
    return (0, async_1.withTimeout)(page.evaluate(() => {
        const buttons = [];
        const forms = [];
        const clean = (s) => (s ?? '').replace(/\s+/g, ' ').trim();
        const shown = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
        const labelled = (el) => clean(el.getAttribute('aria-label')) || clean((el.getAttribute('aria-labelledby') ?? '').split(' ')
            .map((id) => (id ? el.getRootNode().getElementById?.(id)?.textContent : '')).join(' '));
        const buttonName = (el) => labelled(el) || clean(el.innerText) || clean(el.value)
            || clean(el.getAttribute('title')) || clean(el.querySelector('img[alt]')?.getAttribute('alt'));
        const formName = (el) => {
            const submit = el.querySelector('button:not([type=button]):not([type=reset]), input[type=submit]');
            return labelled(el) || clean(el.querySelector('legend, h1, h2, h3, h4, h5, h6')?.textContent) || clean(el.getAttribute('name'))
                || clean(el.getAttribute('id')) || (submit ? buttonName(submit) : '');
        };
        const walk = (root) => {
            for (const el of Array.from(root.querySelectorAll('*'))) {
                if (el.shadowRoot)
                    walk(el.shadowRoot);
                // A link with a real address is followed, so it is not listed even when it is styled as a button.
                const href = el.getAttribute('href');
                const link = el.tagName === 'A' && !!href && !/^(?:#|javascript:)/i.test(href);
                if (!link && el.matches('button, input[type=button], input[type=submit], input[type=reset], input[type=image], [role=button]') && shown(el))
                    buttons.push(buttonName(el));
                if (el.tagName === 'FORM' && shown(el))
                    forms.push(formName(el));
            }
        };
        walk(document);
        return { buttons, forms };
    }), 10_000);
}
const EMAIL = /[^\s@“”"']+@[^\s@“”"']+\.[A-Za-z]{2,}/g;
const MAX_NAME = 60;
/** Names are quoted from the page, so they are shortened and lose any email address. `scrub` removes session values. */
function label(name, scrub) {
    const text = scrub(name).replace(EMAIL, '[email]');
    if (!text)
        return 'unnamed';
    return `“${text.length > MAX_NAME ? `${text.slice(0, MAX_NAME)}…` : text}”`;
}
/** One list for a page from its screen sizes: a control counts as often as the screen that shows it most. */
function pageControls(screens, scrub) {
    const merge = (lists) => {
        const most = new Map();
        for (const list of lists) {
            const here = new Map();
            for (const name of list) {
                const l = label(name, scrub);
                here.set(l, (here.get(l) ?? 0) + 1);
            }
            for (const [l, n] of here)
                most.set(l, Math.max(n, most.get(l) ?? 0));
        }
        return [...most].map(([l, n]) => (n > 1 ? `${l} ×${n}` : l));
    };
    return { buttons: merge(screens.map((s) => s.buttons)), forms: merge(screens.map((s) => s.forms)) };
}
/** What every page shares (a header, a footer) is named once, so each page lists only its own. */
function untestedPages(result, pageLabel) {
    const all = result.notClicked ?? [];
    const everywhere = (key) => new Set(result.pages.length > 1 && all.length === result.pages.length
        ? all[0][key].filter((n) => all.every((p) => p[key].includes(n))) : []);
    const shared = { buttons: everywhere('buttons'), forms: everywhere('forms') };
    const rows = all.map((p) => ({ where: pageLabel(p.page), buttons: p.buttons.filter((n) => !shared.buttons.has(n)), forms: p.forms.filter((n) => !shared.forms.has(n)) }));
    return [{ where: 'Every page', buttons: [...shared.buttons], forms: [...shared.forms] }, ...rows].filter((r) => r.buttons.length || r.forms.length);
}
/** `Buttons (2): “Pay”, “Decline”. Forms (1): “Finance”.` */
function untestedText(row) {
    const count = (list) => list.reduce((n, l) => n + Number(/ ×(\d+)$/.exec(l)?.[1] ?? 1), 0);
    return [row.buttons.length ? `Buttons (${count(row.buttons)}): ${row.buttons.join(', ')}.` : '', row.forms.length ? `Forms (${count(row.forms)}): ${row.forms.join(', ')}.` : ''].filter(Boolean).join(' ');
}
