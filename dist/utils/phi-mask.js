"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.maskResult = exports.maskFinding = exports.hasSsn = exports.PAN_TOKEN = exports.PHI_TOKEN = void 0;
exports.luhnValid = luhnValid;
exports.maskPan = maskPan;
exports.maskSensitive = maskSensitive;
const sensitive_1 = require("./sensitive");
Object.defineProperty(exports, "PHI_TOKEN", { enumerable: true, get: function () { return sensitive_1.PHI_TOKEN; } });
exports.PAN_TOKEN = '[REDACTED-PAN]';
// XXX-XX-XXXX, not inside a longer run of digits or dashes.
const SSN = /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g;
// 13-19 digits, optionally grouped with single spaces or dashes; confirmed by the Luhn check below.
const PAN_CANDIDATE = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
/** Luhn checksum over a string of digits. */
function luhnValid(digits) {
    if (!/^\d+$/.test(digits))
        return false;
    let sum = 0;
    let double = false;
    for (let i = digits.length - 1; i >= 0; i--) {
        let d = digits.charCodeAt(i) - 48;
        if (double) {
            d *= 2;
            if (d > 9)
                d -= 9;
        }
        sum += d;
        double = !double;
    }
    return sum % 10 === 0;
}
/** How card numbers of the known networks start, and how long they are. Timestamps and account IDs often pass Luhn alone. */
const CARD_SHAPE = /^(?:4\d{12,18}|[2356]\d{13,18})$/;
/** Masks card numbers (a known network's shape and Luhn-valid). */
function maskPan(text) {
    return text.replace(PAN_CANDIDATE, (m) => {
        const digits = m.replace(/[ -]/g, '');
        return CARD_SHAPE.test(digits) && luhnValid(digits) ? exports.PAN_TOKEN : m;
    });
}
/** True when the text holds an SSN-shaped value. */
const hasSsn = (text) => new RegExp(SSN.source).test(text);
exports.hasSsn = hasSsn;
/** Masks SSNs, ssn=/mrn=/dob=-style values and card numbers. Safe to apply twice. */
function maskSensitive(text) {
    return maskPan((0, sensitive_1.redactPhi)(text).replace(SSN, sensitive_1.PHI_TOKEN));
}
const maskFinding = (f) => ({
    ...f,
    title: maskSensitive(f.title),
    detail: maskSensitive(f.detail),
    items: f.items?.map((i) => ({ what: maskSensitive(i.what), pages: i.pages?.map(maskSensitive) })),
    remediation: maskSensitive(f.remediation),
    location: f.location === undefined ? undefined : maskSensitive(f.location),
    routes: f.routes?.map(maskSensitive),
});
exports.maskFinding = maskFinding;
/** A copy of the result with every text field masked. Reporters call this first. */
const maskResult = (result) => ({
    ...result,
    targetUrl: maskSensitive(result.targetUrl),
    pages: result.pages.map(maskSensitive),
    findings: result.findings.map(exports.maskFinding),
    ...(result.notClicked ? { notClicked: result.notClicked.map((p) => ({ page: maskSensitive(p.page), buttons: p.buttons.map(maskSensitive), forms: p.forms.map(maskSensitive) })) } : {}),
});
exports.maskResult = maskResult;
