"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkDomSecurity = void 0;
exports.analyzeScripts = analyzeScripts;
/**
 * High-confidence client-side sink scanner. Scripts are parsed (acorn) and a small scope-aware
 * taint analysis follows attacker-controllable values into dangerous sinks. It deliberately prefers
 * missing a bug over guessing: unknown function calls are assumed to sanitise their input.
 */
const acorn_1 = require("acorn");
const secrets_1 = require("./secrets");
const async_1 = require("../utils/async");
const RULES = {
    'url-to-sink': {
        title: 'URL input flows into an HTML or code execution sink (DOM XSS)',
        remediation: 'Render URL values with `textContent`, or sanitise with DOMPurify. Never pass them to eval, document.write or string timers.',
    },
    'untrusted-script-or-iframe': {
        title: 'Script or iframe source taken from the URL',
        remediation: 'Load scripts/frames only from a fixed allowlist of URLs, and add a restrictive `sandbox` attribute to iframes.',
    },
    'insecure-postmessage': {
        title: 'Insecure postMessage handling',
        remediation: 'Check `event.origin` against an allowlist before using `event.data`, render it as text, and never send secrets to the `*` target origin.',
    },
    'javascript-href': {
        title: 'User-controlled value assigned to a link URL without blocking javascript:',
        remediation: 'Parse with `new URL(value)` and allow only `http:` / `https:` protocols before assigning href.',
    },
};
const FUNCTION = /^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/;
const SENSITIVE_NAME = /^(?:document\.cookie|pw|passwd|password|secret|client_?secret|cookies?|jwt|session|session_?id|(?:auth|access|refresh|id|session|csrf|reset|bearer)?_?token|api_?key)$/i;
const PASS_THROUGH_FN = new Set(['decodeURIComponent', 'decodeURI', 'unescape', 'atob', 'String']);
const PASS_THROUGH_METHOD = new Set(['slice', 'substring', 'substr', 'split', 'trim', 'toString', 'valueOf', 'toLowerCase', 'toUpperCase', 'concat', 'join', 'pop', 'shift', 'at', 'reverse', 'filter', 'match', 'padStart', 'padEnd']);
const ELEMENT_LOOKUP = new Set(['getElementById', 'querySelector']);
const GLOBALS = new Set(['window', 'self', 'globalThis']);
function children(node) {
    const out = [];
    for (const key in node) {
        const v = node[key];
        if (Array.isArray(v)) {
            for (const x of v)
                if (x && typeof x.type === 'string')
                    out.push(x);
        }
        else if (v && typeof v.type === 'string')
            out.push(v);
    }
    return out;
}
const propName = (m) => !m.computed && m.property.type === 'Identifier' ? m.property.name : typeof m.property?.value === 'string' ? m.property.value : undefined;
function lookup(scope, name) {
    for (let s = scope; s; s = s.parent) {
        const b = s.vars.get(name);
        if (b)
            return b;
    }
    return undefined;
}
function declare(scope, name) {
    let b = scope.vars.get(name);
    if (!b)
        scope.vars.set(name, (b = { tags: new Set() }));
    return b;
}
function patternNames(p) {
    if (!p)
        return [];
    if (p.type === 'Identifier')
        return [p.name];
    if (p.type === 'AssignmentPattern')
        return patternNames(p.left);
    if (p.type === 'RestElement')
        return patternNames(p.argument);
    if (p.type === 'ArrayPattern')
        return p.elements.flatMap(patternNames);
    if (p.type === 'ObjectPattern')
        return p.properties.flatMap((x) => patternNames(x.value ?? x.argument));
    return [];
}
class Unit {
    source;
    ast;
    scopes = new Map();
    parents = new Map();
    nodes = [];
    constructor(source, ast, root) {
        this.source = source;
        this.ast = ast;
        this.build(ast, root);
    }
    build(node, scope) {
        let inner = scope;
        if (node.type === 'FunctionDeclaration' && node.id)
            declare(scope, node.id.name).fn = node;
        if (FUNCTION.test(node.type)) {
            inner = { parent: scope, vars: new Map(), isFunction: true };
            for (const p of node.params)
                for (const n of patternNames(p))
                    declare(inner, n);
        }
        else if (node.type === 'BlockStatement' || node.type === 'CatchClause' || /^For/.test(node.type)) {
            inner = { parent: scope, vars: new Map(), isFunction: false };
            if (node.param)
                for (const n of patternNames(node.param))
                    declare(inner, n);
        }
        else if (node.type === 'VariableDeclaration') {
            let target = scope;
            if (node.kind === 'var')
                while (!target.isFunction && target.parent)
                    target = target.parent;
            for (const d of node.declarations)
                for (const n of patternNames(d.id))
                    declare(target, n);
        }
        else if (node.type === 'ClassDeclaration' && node.id)
            declare(scope, node.id.name);
        this.scopes.set(node, inner);
        this.nodes.push(node);
        for (const c of children(node)) {
            this.parents.set(c, node);
            this.build(c, inner);
        }
    }
    scope(node) { return this.scopes.get(node); }
    /** `name` refers to the browser global, not a local variable that happens to share it. */
    isGlobal(node, name) {
        if (node.type === 'Identifier')
            return node.name === name && !lookup(this.scope(node), name);
        return node.type === 'MemberExpression' && propName(node) === name && node.object.type === 'Identifier' &&
            (GLOBALS.has(node.object.name) || node.object.name === 'document') && !lookup(this.scope(node), node.object.name);
    }
    tags(node, depth = 0) {
        const none = new Set();
        if (!node || depth > 40)
            return none;
        const of = (...ns) => {
            const out = new Set();
            for (const n of ns)
                for (const t of this.tags(n, depth + 1))
                    out.add(t);
            return out;
        };
        switch (node.type) {
            case 'Identifier':
                return lookup(this.scope(node), node.name)?.tags ?? none;
            case 'MemberExpression': {
                const name = propName(node);
                if (this.isGlobal(node.object, 'location'))
                    return name === 'search' || name === 'hash' ? new Set(['url']) : none;
                if (this.isGlobal(node.object, 'localStorage') || this.isGlobal(node.object, 'sessionStorage'))
                    return new Set(['storage']);
                const obj = of(node.object);
                if (obj.has('urlobj'))
                    return name === 'searchParams' ? new Set(['params']) : name === 'search' || name === 'hash' ? new Set(['url']) : none;
                if (obj.has('event'))
                    return name === 'data' ? new Set(['message']) : none;
                if (obj.has('element'))
                    return name === 'value' ? new Set(['input']) : none;
                if (obj.has('params') || name === 'length')
                    return none;
                return obj;
            }
            case 'NewExpression': {
                const callee = node.callee.type === 'Identifier' ? node.callee.name : '';
                const arg = node.arguments[0];
                if (!arg)
                    return none;
                const fromLocation = this.mentionsLocation(arg) || of(arg).has('url');
                if (callee === 'URLSearchParams' && fromLocation)
                    return new Set(['params']);
                if (callee === 'URL' && fromLocation)
                    return new Set(['urlobj']);
                return none;
            }
            case 'CallExpression': {
                const c = node.callee;
                if (c.type === 'Identifier')
                    return PASS_THROUGH_FN.has(c.name) ? of(...node.arguments.slice(0, 1)) : none;
                if (c.type !== 'MemberExpression')
                    return none;
                const method = propName(c) ?? '';
                if (ELEMENT_LOOKUP.has(method))
                    return new Set(['element']);
                if (method === 'getItem' && (this.isGlobal(c.object, 'localStorage') || this.isGlobal(c.object, 'sessionStorage')))
                    return new Set(['storage']);
                if (method === 'parse' && this.isGlobal(c.object, 'JSON'))
                    return of(...node.arguments.slice(0, 1));
                const obj = of(c.object);
                if (obj.has('params'))
                    return method === 'get' || method === 'getAll' ? new Set(['url']) : none;
                if (method === 'replace' || method === 'replaceAll') {
                    const pattern = node.arguments[0];
                    return /<|&/.test(pattern?.regex?.pattern ?? String(pattern?.value ?? '')) ? none : obj; // HTML escaping
                }
                if (method === 'concat')
                    return of(c.object, ...node.arguments);
                return PASS_THROUGH_METHOD.has(method) ? obj : none;
            }
            case 'BinaryExpression': return node.operator === '+' ? of(node.left, node.right) : none;
            case 'LogicalExpression': return of(node.left, node.right);
            case 'ConditionalExpression': return of(node.consequent, node.alternate);
            case 'TemplateLiteral': return of(...node.expressions);
            case 'ArrayExpression': return of(...node.elements.filter(Boolean));
            case 'AssignmentExpression': return of(node.right);
            case 'SequenceExpression': return of(node.expressions[node.expressions.length - 1]);
            case 'AwaitExpression': return of(node.argument);
            case 'ChainExpression': return of(node.expression);
            default: return none;
        }
    }
    mentionsLocation(n) {
        return this.isGlobal(n, 'location') || children(n).some((c) => this.mentionsLocation(c));
    }
    /** One propagation pass over declarations/assignments; returns true if any binding changed. */
    propagate() {
        let changed = false;
        const flow = (target, value) => {
            const tags = this.tags(value);
            for (const name of patternNames(target)) {
                const b = lookup(this.scope(target), name);
                if (!b)
                    continue;
                for (const t of tags)
                    if (!b.tags.has(t)) {
                        b.tags.add(t);
                        changed = true;
                    }
                if (target.type !== 'Identifier')
                    continue;
                if (FUNCTION.test(value.type))
                    b.fn = value;
                if (value.type === 'CallExpression' && value.callee.type === 'MemberExpression' && propName(value.callee) === 'createElement') {
                    b.elementType = String(value.arguments[0]?.value ?? '').toLowerCase();
                }
            }
        };
        for (const n of this.nodes) {
            if (n.type === 'VariableDeclarator' && n.init) {
                if (n.id.type === 'ObjectPattern' && this.isGlobal(n.init, 'location')) {
                    for (const p of n.id.properties) {
                        if (p.key?.name !== 'search' && p.key?.name !== 'hash')
                            continue;
                        for (const name of patternNames(p.value))
                            lookup(this.scope(n), name)?.tags.add('url');
                    }
                }
                else
                    flow(n.id, n.init);
            }
            else if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier' && (n.operator === '=' || n.operator === '+=')) {
                flow(n.left, n.right);
            }
        }
        return changed;
    }
    /** Mark event parameters of window 'message' handlers that never look at the sender's origin. */
    markMessageHandlers() {
        for (const n of this.nodes) {
            let handler;
            if (n.type === 'CallExpression' && n.arguments[0]?.value === 'message') {
                const c = n.callee;
                const onWindow = c.type === 'Identifier'
                    ? c.name === 'addEventListener'
                    : c.type === 'MemberExpression' && propName(c) === 'addEventListener' && c.object.type === 'Identifier' && GLOBALS.has(c.object.name);
                if (onWindow)
                    handler = n.arguments[1];
            }
            else if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression' && propName(n.left) === 'onmessage' &&
                n.left.object.type === 'Identifier' && n.left.object.name === 'window') {
                handler = n.right;
            }
            if (handler?.type === 'Identifier')
                handler = lookup(this.scope(handler), handler.name)?.fn;
            if (!handler || !FUNCTION.test(handler.type) || !handler.params[0])
                continue;
            if (/\borigin\b/.test(this.source.code.slice(handler.start, handler.end)))
                continue;
            const param = handler.params[0];
            const scope = this.scopes.get(handler);
            if (param.type === 'Identifier')
                lookup(scope, param.name)?.tags.add('event');
            else if (param.type === 'ObjectPattern') {
                for (const p of param.properties) {
                    if (p.key?.name === 'data')
                        for (const name of patternNames(p.value))
                            lookup(scope, name)?.tags.add('message');
                }
            }
        }
    }
    literalText(n) {
        if (n.type === 'Literal')
            return typeof n.value === 'string' ? n.value : '';
        if (n.type === 'TemplateElement')
            return n.value.raw;
        return children(n).map((c) => this.literalText(c)).join(' ');
    }
    sensitiveReference(n) {
        if (n.type === 'Identifier')
            return SENSITIVE_NAME.test(n.name);
        if (n.type === 'MemberExpression') {
            const name = propName(n) ?? '';
            return SENSITIVE_NAME.test(name) || this.sensitiveReference(n.object);
        }
        if (n.type === 'Property') {
            return SENSITIVE_NAME.test(String(n.key.name ?? n.key.value ?? '')) && n.value.type !== 'Literal' || this.sensitiveReference(n.value);
        }
        if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && propName(n.callee) === 'getItem') {
            return SENSITIVE_NAME.test(String(n.arguments[0]?.value ?? ''));
        }
        return children(n).some((c) => this.sensitiveReference(c));
    }
    hasProtocolGuard(node) {
        const texts = [];
        for (let p = this.parents.get(node); p; p = this.parents.get(p)) {
            if (FUNCTION.test(p.type)) {
                texts.push(this.source.code.slice(p.start, p.end));
                break;
            }
            if (p.type === 'IfStatement' || p.type === 'ConditionalExpression')
                texts.push(this.source.code.slice(p.test.start, p.test.end));
        }
        return texts.some((t) => /javascript:|\.protocol\b|https\?|['"`/^]https?:/i.test(t));
    }
    /** The part of the value that decides the URL scheme. `'/search?q=' + x` is safe. */
    leading(n) {
        if (n.type === 'BinaryExpression')
            return this.leading(n.left);
        if (n.type === 'TemplateLiteral' && n.quasis[0].value.raw === '' && n.expressions[0])
            return n.expressions[0];
        return n;
    }
    sinks() {
        const hits = [];
        const hit = (node, id, severity = 'critical') => {
            const snippet = (0, secrets_1.redactText)(this.source.code.slice(node.start, node.end).replace(/\s+/g, ' '));
            hits.push({ id, severity, label: this.source.label, line: node.loc.start.line, snippet: snippet.length > 110 ? `${snippet.slice(0, 110)}…` : snippet });
        };
        const codeSink = (node, value) => {
            const tags = this.tags(value);
            if (tags.has('url')) {
                const html = this.literalText(value);
                const loadsRemote = /<script\b/i.test(html) || (/<iframe\b/i.test(html) && !/\bsandbox\b/i.test(html));
                hit(node, loadsRemote && /\bsrc\s*=/i.test(html) ? 'untrusted-script-or-iframe' : 'url-to-sink');
            }
            if (tags.has('message'))
                hit(node, 'insecure-postmessage');
        };
        const hrefSink = (node, value) => {
            const tags = this.tags(this.leading(value));
            if ((tags.has('url') || tags.has('input') || tags.has('storage')) && !this.hasProtocolGuard(node))
                hit(node, 'javascript-href', 'warning');
        };
        const srcSink = (node, target, value) => {
            if (target.type !== 'Identifier' || !this.tags(this.leading(value)).has('url'))
                return;
            const b = lookup(this.scope(target), target.name);
            if (b?.elementType === 'script' || (b?.elementType === 'iframe' && !b.sandboxed))
                hit(node, 'untrusted-script-or-iframe');
        };
        // Sandbox attributes first, so order of statements does not matter.
        for (const n of this.nodes) {
            let target;
            if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression' && propName(n.left) === 'sandbox')
                target = n.left.object;
            if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression') {
                if (propName(n.callee) === 'setAttribute' && n.arguments[0]?.value === 'sandbox')
                    target = n.callee.object;
                if (n.callee.object.type === 'MemberExpression' && propName(n.callee.object) === 'sandbox')
                    target = n.callee.object.object;
            }
            const b = target?.type === 'Identifier' ? lookup(this.scope(target), target.name) : undefined;
            if (b)
                b.sandboxed = true;
        }
        for (const n of this.nodes) {
            if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression') {
                const name = propName(n.left);
                if (name === 'innerHTML' || name === 'outerHTML')
                    codeSink(n, n.right);
                else if (name === 'href')
                    hrefSink(n, n.right);
                else if (name === 'src')
                    srcSink(n, n.left.object, n.right);
            }
            else if (n.type === 'CallExpression') {
                const c = n.callee;
                const [first, second] = n.arguments;
                if (c.type === 'Identifier' && !lookup(this.scope(c), c.name)) {
                    if (c.name === 'eval' && first)
                        codeSink(n, first);
                    if ((c.name === 'setTimeout' || c.name === 'setInterval') && first)
                        codeSink(n, first);
                }
                const method = c.type === 'MemberExpression' ? propName(c) : c.type === 'Identifier' ? c.name : undefined;
                if (c.type === 'MemberExpression') {
                    if ((method === 'write' || method === 'writeln') && this.isGlobal(c.object, 'document'))
                        n.arguments.forEach((a) => codeSink(n, a));
                    if ((method === 'setTimeout' || method === 'setInterval' || method === 'eval') && c.object.type === 'Identifier' && GLOBALS.has(c.object.name) && first)
                        codeSink(n, first);
                    if (method === 'insertAdjacentHTML' && second)
                        codeSink(n, second);
                    if (method === 'setAttribute' && second) {
                        if (first.value === 'href')
                            hrefSink(n, second);
                        if (first.value === 'src')
                            srcSink(n, c.object, second);
                    }
                }
                const wildcard = second?.value === '*' ||
                    (second?.type === 'ObjectExpression' && second.properties.some((p) => p.key?.name === 'targetOrigin' && p.value.value === '*'));
                if (method === 'postMessage' && wildcard && first && this.sensitiveReference(first))
                    hit(n, 'insecure-postmessage');
            }
        }
        return hits;
    }
}
function parseScript(code) {
    const options = { ecmaVersion: 'latest', locations: true, allowHashBang: true };
    try {
        return (0, acorn_1.parse)(code, { ...options, sourceType: 'script' });
    }
    catch {
        return (0, acorn_1.parse)(code, { ...options, sourceType: 'module' });
    }
}
/** Pure function so it can be unit-tested without a browser. */
function analyzeScripts(sources) {
    const skipped = [];
    const hits = [];
    const pageGlobals = { vars: new Map(), isFunction: true }; // inline scripts share one global scope
    const units = [];
    for (const source of sources) {
        try {
            const globals = source.inline ? pageGlobals : { vars: new Map(), isFunction: true };
            units.push(new Unit(source, parseScript(source.code), globals));
        }
        catch {
            skipped.push(source.label);
        }
    }
    const attempt = (unit, fn) => {
        try {
            fn();
        }
        catch {
            if (!skipped.includes(unit.source.label))
                skipped.push(unit.source.label);
        }
    };
    for (const u of units)
        attempt(u, () => u.markMessageHandlers());
    for (let pass = 0, changed = true; changed && pass < 6; pass++) {
        changed = false;
        for (const u of units)
            attempt(u, () => { changed = u.propagate() || changed; });
    }
    for (const u of units)
        attempt(u, () => hits.push(...u.sinks()));
    return { hits, skipped };
}
const VENDOR = /(?:^|\/)(?:jquery|react|react-dom|vue|angular|lodash|moment|bootstrap|vendors?|chunk-vendors|polyfills?|gtm|gtag|analytics)(?:[.~_-][^/]*)?\.m?js$|\/(?:node_modules|vendors?)\//i;
const MAX_SCRIPT = 2 * 1024 * 1024;
const checkDomSecurity = async (ctx) => {
    const sources = [];
    const seen = new Set();
    const add = (label, code, inline) => {
        if (!code.trim() || seen.has(code))
            return;
        seen.add(code);
        sources.push({ label, code, inline });
    };
    const unread = [];
    for (const visit of ctx.visits) {
        const inline = await (0, async_1.withTimeout)(visit.page.evaluate(() => Array.from(document.scripts)
            .filter((s) => !s.src && /^(?:|module|(?:text|application)\/(?:java|ecma)script)$/i.test(s.type))
            .map((s) => s.textContent ?? '')), 15_000).catch(() => { unread.push(`inline scripts (${visit.name})`); return []; });
        inline.forEach((code, i) => add(`inline script #${i + 1}`, code.slice(0, MAX_SCRIPT), true));
    }
    for (const r of ctx.resources()) {
        if (r.resourceType !== 'script' || !r.body || r.body.length > MAX_SCRIPT)
            continue;
        const url = new URL(r.url);
        if (url.origin !== ctx.origin || VENDOR.test(url.pathname))
            continue;
        add((0, secrets_1.redactUrl)(r.url), r.body, false);
    }
    const { hits, skipped } = analyzeScripts(sources);
    skipped.push(...unread);
    const out = [];
    for (const [rule, meta] of Object.entries(RULES)) {
        const matches = hits.filter((h) => h.id === rule);
        if (!matches.length)
            continue;
        const list = [...new Set(matches.map((h) => `\`${h.snippet}\` (${h.label}, line ${h.line})`))];
        out.push({
            id: `dom/${rule}`, category: 'dom', severity: matches[0].severity, title: meta.title,
            detail: list.slice(0, 4).join('; ') + (list.length > 4 ? ` (+${list.length - 4} more)` : ''),
            remediation: meta.remediation,
            location: [ctx.targetUrl, ...new Set(matches.map((h) => h.label))].join(' '),
        });
    }
    if (skipped.length) {
        out.push({
            id: 'dom/not-analyzed', category: 'dom', severity: 'info',
            title: `${skipped.length} script(s) could not be analyzed`,
            detail: skipped.slice(0, 5).join(', '), remediation: 'Review these scripts manually.',
        });
    }
    if (!hits.length) {
        out.push({
            id: 'dom/ok', category: 'dom', severity: 'pass',
            title: 'No high-confidence DOM XSS or postMessage sinks found',
            detail: `Analyzed ${sources.length - (skipped.length - unread.length)} inline/first-party script(s).`, remediation: '—',
        });
    }
    return out;
};
exports.checkDomSecurity = checkDomSecurity;
