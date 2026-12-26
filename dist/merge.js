"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.mergeFindings = mergeFindings;
const listed_1 = require("./utils/listed");
const titles_1 = require("./utils/titles");
const unique = (items) => [...new Set(items)];
const LAYOUT_SCREEN = /^(layout\/.+)-(desktop|mobile)$/;
const VIEWPORT = / (?:at|on) (?:desktop|mobile) \d+x\d+/;
const sameTitle = (title) => (0, titles_1.problemTitle)(title).replace(VIEWPORT, '');
/**
 * Some messages quote the address of the page they happened on, which would make the same problem read differently on every
 * page of a large site. It is taken out before findings are compared.
 */
function withoutOwnAddress(f) {
    const plain = (text) => {
        for (const route of f.routes ?? []) {
            const exact = route.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            text = text.replace(new RegExp(`${exact}(?=['"\\s),;]|\\.(?:\\s|$)|$)`, 'g'), 'this page');
        }
        return text;
    };
    return { ...f, detail: plain(f.detail), items: f.items?.map((i) => ({ ...i, what: plain(i.what) })) };
}
function combine(group) {
    const [first] = group;
    const routes = unique(group.flatMap((f) => f.routes ?? []));
    if (first.severity === 'pass')
        return { ...first, routes };
    const seen = new Map();
    for (const f of group) {
        for (const item of f.items ?? [{ what: f.detail }]) {
            const what = (0, listed_1.stableText)(item.what);
            const pages = seen.get(what) ?? new Set();
            for (const page of item.pages ?? f.routes ?? [])
                pages.add(page);
            seen.set(what, pages);
        }
    }
    const items = [...seen].map(([what, pages]) => ({ what, pages: [...pages] }));
    const bothScreens = unique(group.map((f) => LAYOUT_SCREEN.exec(f.id)?.[2]).filter(Boolean)).length > 1;
    // Pages with different counts share one finding, so its title cannot quote any one of them.
    const title = bothScreens ? `${sameTitle(first.title)} on desktop and mobile`
        : group.every((f) => f.title === first.title) ? first.title : (0, titles_1.problemTitle)(first.title);
    const location = unique(group.flatMap((f) => f.location?.split(' ') ?? [])).join(' ') || undefined;
    return { ...first, title, routes, location, items, detail: items.map((i) => i.what).join('\n') };
}
function mergeFindings(findings, pages = 1) {
    const groups = new Map();
    for (const f of pages > 1 ? findings.map(withoutOwnAddress) : findings) {
        const key = JSON.stringify(f.severity === 'pass' ? [f.id, f.title]
            : [f.id.replace(LAYOUT_SCREEN, '$1'), f.severity, sameTitle(f.title), f.remediation]);
        groups.set(key, [...(groups.get(key) ?? []), f]);
    }
    return [...groups.values()].map(combine);
}
