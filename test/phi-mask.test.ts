import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hasSsn, luhnValid, maskFinding, maskPan, maskResult, maskSensitive, PAN_TOKEN, PHI_TOKEN } from '../src/utils/phi-mask';
import type { ScanResult } from '../src/types';

/** A Luhn-valid number of `length` digits starting with `prefix`. */
function withLuhn(prefix: string, length: number): string {
  const body = prefix + '7'.repeat(length - prefix.length - 1);
  for (let check = 0; check < 10; check++) if (luhnValid(body + check)) return body + check;
  throw new Error('unreachable');
}

test('luhn: known test cards pass, one wrong digit fails', () => {
  for (const pan of ['4111111111111111', '5555555555554444', '378282246310005', '6011111111111117', '3530111333300000', '4222222222222']) {
    assert.ok(luhnValid(pan), pan);
    const bad = pan.slice(0, -1) + String((Number(pan.at(-1)) + 1) % 10);
    assert.ok(!luhnValid(bad), bad);
  }
  assert.ok(!luhnValid(''));
  assert.ok(!luhnValid('4111-1111'));
});

test('pan: every length from 13 to 19 is masked, 12 and 20 are not', () => {
  for (let len = 13; len <= 19; len++) {
    const pan = withLuhn('4', len);
    assert.equal(maskPan(`card ${pan} end`), `card ${PAN_TOKEN} end`, `${len} digits`);
  }
  for (const len of [12, 20]) {
    const n = withLuhn('4', len);
    assert.equal(maskPan(`x ${n} y`), `x ${n} y`, `${len} digits stay`);
  }
});

test('pan: separators, surroundings and false positives', () => {
  assert.equal(maskSensitive('pan 4111 1111 1111 1111.'), `pan ${PAN_TOKEN}.`);
  assert.equal(maskSensitive('pan 4111-1111-1111-1111;'), `pan ${PAN_TOKEN};`);
  assert.equal(maskSensitive('378282246310005'), PAN_TOKEN);
  assert.equal(maskSensitive('a=4111111111111111&b=5555555555554444'), `a=${PAN_TOKEN}&b=${PAN_TOKEN}`);
  assert.equal(maskSensitive('{"n":"4111111111111111"}'), `{"n":"${PAN_TOKEN}"}`);
  // 16 digits that fail Luhn are not cards: order ids, timestamps, hashes.
  assert.equal(maskSensitive('order 4111111111111112'), 'order 4111111111111112');
  assert.equal(maskSensitive('ts 1700000000001'), 'ts 1700000000001');
  // Part of a longer digit run: not a card.
  const long = withLuhn('4', 16) + '1234';
  assert.equal(maskSensitive(long), long);
  assert.equal(maskSensitive('2026-12-19 10:00:00'), '2026-12-19 10:00:00');
  assert.equal(maskSensitive('call 555-123-4567'), 'call 555-123-4567');
});

test('ssn: masked bare, in context and with surrounding punctuation', () => {
  assert.equal(maskSensitive('SSN 123-45-6789 on file'), `SSN ${PHI_TOKEN} on file`);
  assert.equal(maskSensitive('(123-45-6789)'), `(${PHI_TOKEN})`);
  assert.equal(maskSensitive('a 123-45-6789, b 987-65-4321'), `a ${PHI_TOKEN}, b ${PHI_TOKEN}`);
  assert.ok(hasSsn('x 123-45-6789 y'));
  // Not SSN-shaped.
  for (const text of ['1123-45-67890', '123-45-678', '12-345-6789', 'v1.2.3-45-6789', 'id 123-456-7890']) assert.ok(!hasSsn(text), text);
  assert.equal(maskSensitive('1123-45-67890'), '1123-45-67890');
});

test('phi keys: ssn, mrn, dob in query strings, JSON and text', () => {
  assert.equal(maskSensitive('https://a.test/p?mrn=987654&x=1'), `https://a.test/p?mrn=${PHI_TOKEN}&x=1`);
  assert.equal(maskSensitive('?dob=1980-02-03&ssn=123456789'), `?dob=${PHI_TOKEN}&ssn=${PHI_TOKEN}`);
  assert.equal(maskSensitive('MRN: 55120 and Dob=1990-01-01'), `MRN: ${PHI_TOKEN} and Dob=${PHI_TOKEN}`);
  assert.equal(maskSensitive('{"ssn":"123-45-6789","mrn":"A99812"}'), `{"ssn":"${PHI_TOKEN}","mrn":"${PHI_TOKEN}"}`);
  assert.equal(maskSensitive('date_of_birth=1980-02-03'), `date_of_birth=${PHI_TOKEN}`);
  assert.equal(maskSensitive('https://a.test/?mrn%3D987654%26x%3D1'), `https://a.test/?mrn%3D${PHI_TOKEN}%26x%3D1`);
  // Empty and placeholder values are not data.
  for (const text of ['mrn=', 'mrn=null', 'patientId: undefined']) assert.equal(maskSensitive(text), text);
  // Words that merely contain a key.
  for (const text of ['dobson=5', 'pmrn=5', 'mrnx=5']) assert.equal(maskSensitive(text), text);
});

test('mask: idempotent, order-independent and cheap on hostile input', () => {
  const dirty = `mrn=987654 ssn 123-45-6789 card ${withLuhn('5', 16)} ${'9'.repeat(40)}`;
  const once = maskSensitive(dirty);
  assert.equal(maskSensitive(once), once);
  assert.doesNotMatch(once, /987654|123-45-6789/);
  const hostile = ['1'.repeat(200_000), '1 '.repeat(100_000), '-'.repeat(200_000), 'mrn='.repeat(50_000), '1-'.repeat(100_000)];
  const t0 = Date.now();
  for (const h of hostile) maskSensitive(h);
  assert.ok(Date.now() - t0 < 3_000, `took ${Date.now() - t0}ms`);
});

test('mask: results and findings are masked in every text field, without mutating the input', () => {
  const finding = {
    id: 'x/y', category: 'hipaa' as const, severity: 'critical' as const,
    title: 'ssn=123-45-6789', detail: 'mrn=987654 pan 4111111111111111', remediation: 'dob=1980-02-03',
    location: 'https://a.test/p?mrn=987654', routes: ['https://a.test/p?ssn=123-45-6789'],
  };
  const masked = maskFinding(finding);
  assert.doesNotMatch(JSON.stringify(masked), /987654|123-45-6789|4111111111111111|1980-02-03/);
  assert.match(JSON.stringify(masked), /REDACTED-PHI/);
  assert.match(JSON.stringify(masked), /REDACTED-PAN/);
  assert.equal(finding.title, 'ssn=123-45-6789', 'input is untouched');
  const result: ScanResult = { targetUrl: 'https://a.test/p?mrn=987654', pages: ['https://a.test/p?mrn=987654'], findings: [finding], ignoredCount: 0, durationMs: 1 };
  assert.doesNotMatch(JSON.stringify(maskResult(result)), /987654|123-45-6789|4111111111111111/);
  assert.equal(maskResult(result).findings[0].id, 'x/y');
  assert.equal(maskFinding({ ...finding, location: undefined, routes: undefined }).location, undefined);
});
