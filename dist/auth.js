"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.resolveAuth = resolveAuth;
exports.loadStorageState = loadStorageState;
exports.hasVisiblePasswordField = hasVisiblePasswordField;
exports.performLogin = performLogin;
exports.authSecrets = authSecrets;
exports.scrub = scrub;
/**
 * Zero-infrastructure authentication applied before scanning: a Playwright storageState file, or a
 * one-off form login. Nothing here may put a credential into an error message or log line.
 */
const fs = __importStar(require("node:fs"));
const path = __importStar(require("node:path"));
const async_1 = require("./utils/async");
const USERNAME_FIELDS = 'input[type="email"], input[name*="user" i], input[name*="email" i], input[autocomplete="username"], input[id*="user" i], input[id*="email" i]';
const PASSWORD_FIELD = 'input[type="password"]';
/** Explicit values win over BYDOR_LOGIN_URL / BYDOR_USERNAME / BYDOR_PASSWORD. */
function resolveAuth(inputs, env = process.env) {
    const url = inputs.loginUrl || env.BYDOR_LOGIN_URL || '';
    // Credentials in the environment alone do not turn login on.
    const username = url ? inputs.username || env.BYDOR_USERNAME || '' : inputs.username || '';
    const password = url ? inputs.password || env.BYDOR_PASSWORD || '' : inputs.password || '';
    const wantsLogin = !!(url || username || password);
    if (inputs.authState && wantsLogin)
        throw new Error('Use either auth-state or form login (login-url), not both.');
    if (inputs.authState)
        return { storageStatePath: inputs.authState };
    if (!wantsLogin)
        return undefined;
    if (!url || !username || !password)
        throw new Error('Form login needs all of: login URL, username and password.');
    if (!/^https?:\/\//i.test(url) || !URL.canParse(url))
        throw new Error('login-url must be an http(s) URL.');
    return { login: { url, username, password } };
}
function loadStorageState(file) {
    let raw;
    try {
        raw = fs.readFileSync(path.resolve(file), 'utf8');
    }
    catch {
        throw new Error(`Could not read auth state file "${file}".`);
    }
    let state;
    try {
        state = JSON.parse(raw);
    }
    catch {
        // The parser's own message quotes the file content, so it is deliberately dropped.
        throw new Error(`Auth state file "${file}" is not valid JSON.`);
    }
    if (!state || !Array.isArray(state.cookies) || !Array.isArray(state.origins)) {
        throw new Error(`Auth state file "${file}" is not a Playwright storageState (expected "cookies" and "origins" arrays).`);
    }
    return state;
}
async function hasVisiblePasswordField(page) {
    return (0, async_1.withTimeout)(page.locator(PASSWORD_FIELD).locator('visible=true').count(), 10_000).then((n) => n > 0, () => false);
}
/** Fills and submits a single-step login form in `context`; throws if the form is still there afterwards. */
async function performLogin(context, login, openPage = () => context.newPage()) {
    const page = await openPage();
    let step = 'open the login page';
    try {
        await page.goto(login.url, { waitUntil: 'load', timeout: 45_000 });
        step = 'find a visible password field';
        const password = page.locator(PASSWORD_FIELD).locator('visible=true').first();
        await password.waitFor({ timeout: 15_000 });
        step = 'find a visible email/username field';
        const form = password.locator('xpath=ancestor::form[1]');
        const scope = (await form.count()) ? form : page.locator('body');
        let username = scope.locator(USERNAME_FIELDS).locator('visible=true').first();
        if (!(await username.count()))
            username = scope.locator('input[type="text"], input:not([type])').locator('visible=true').first();
        step = 'fill the form';
        await username.fill(login.username, { timeout: 10_000 });
        await password.fill(login.password, { timeout: 10_000 });
        step = 'submit the form';
        const submit = scope.locator('button[type="submit"], input[type="submit"], button:not([type])').locator('visible=true').first();
        if (await submit.count())
            await submit.click({ timeout: 10_000 });
        else
            await password.press('Enter', { timeout: 10_000 });
        await password.waitFor({ state: 'hidden', timeout: 15_000 }).catch(() => { });
        await page.waitForLoadState('load').catch(() => { });
        await page.waitForLoadState('networkidle', { timeout: 8_000 }).catch(() => { });
        step = 'leave the login form (check the credentials; CAPTCHA, MFA and two-step logins are not supported, use auth-state)';
        if (await hasVisiblePasswordField(page))
            throw new Error('still on form');
    }
    catch {
        // Playwright's messages include the typed values, so only the failing step is reported.
        throw new Error(`Login failed: could not ${step}.`);
    }
    finally {
        await page.close().catch(() => { });
    }
}
/** Every value that must never appear in a report or log. */
function authSecrets(password, states) {
    const out = new Set();
    const add = (v, min) => {
        if (!v || v.length < min)
            return;
        out.add(v);
        out.add(encodeURIComponent(v));
        try {
            out.add(decodeURIComponent(v));
        }
        catch { /* not URI encoded */ }
    };
    add(password, 4);
    for (const state of states) {
        for (const c of state?.cookies ?? [])
            add(c.value, 8);
        for (const o of state?.origins ?? [])
            for (const item of o.localStorage ?? [])
                add(item.value, 8);
    }
    return [...out];
}
function scrub(text, secrets) {
    // Longest first, so a secret that contains another is removed whole.
    return [...secrets].sort((a, b) => b.length - a.length).reduce((t, s) => (s ? t.split(s).join('[redacted]') : t), text);
}
