/**
 * Global masking of patient identifiers and card numbers.
 * Everything that leaves Bydor (findings, logs, PR comments, HTML, PDF, webhooks) passes through here,
 * so a check that forgets to redact cannot leak test data into CI logs.
 */
import type { Finding, ScanResult } from '../types';
import { PHI_TOKEN, redactPhi } from './sensitive';

export { PHI_TOKEN };
export const PAN_TOKEN = '[REDACTED-PAN]';

// XXX-XX-XXXX, not inside a longer run of digits or dashes.
const SSN = /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g;
// 13-19 digits, optionally grouped with single spaces or dashes; confirmed by the Luhn check below.
const PAN_CANDIDATE = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;

/** Luhn checksum over a string of digits. */
export function luhnValid(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** How card numbers of the known networks start, and how long they are. Timestamps and account IDs often pass Luhn alone. */
const CARD_SHAPE = /^(?:4\d{12,18}|[2356]\d{13,18})$/;

/** Masks card numbers (a known network's shape and Luhn-valid). */
export function maskPan(text: string): string {
  return text.replace(PAN_CANDIDATE, (m) => {
    const digits = m.replace(/[ -]/g, '');
    return CARD_SHAPE.test(digits) && luhnValid(digits) ? PAN_TOKEN : m;
  });
}

/** True when the text holds an SSN-shaped value. */
export const hasSsn = (text: string): boolean => new RegExp(SSN.source).test(text);

/** Masks SSNs, ssn=/mrn=/dob=-style values and card numbers. Safe to apply twice. */
export function maskSensitive(text: string): string {
  return maskPan(redactPhi(text).replace(SSN, PHI_TOKEN));
}

export const maskFinding = (f: Finding): Finding => ({
  ...f,
  title: maskSensitive(f.title),
  detail: maskSensitive(f.detail),
  items: f.items?.map((i) => ({ what: maskSensitive(i.what), pages: i.pages?.map(maskSensitive) })),
  remediation: maskSensitive(f.remediation),
  location: f.location === undefined ? undefined : maskSensitive(f.location),
  routes: f.routes?.map(maskSensitive),
});

/** A copy of the result with every text field masked. Reporters call this first. */
export const maskResult = (result: ScanResult): ScanResult => ({
  ...result,
  targetUrl: maskSensitive(result.targetUrl),
  pages: result.pages.map(maskSensitive),
  findings: result.findings.map(maskFinding),
  ...(result.notClicked ? { notClicked: result.notClicked.map((p) => ({ page: maskSensitive(p.page), buttons: p.buttons.map(maskSensitive), forms: p.forms.map(maskSensitive) })) } : {}),
});
