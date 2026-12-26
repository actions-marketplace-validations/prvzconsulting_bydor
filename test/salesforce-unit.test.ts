import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  emailCount, extractApexControllers, hasDebugMode, idChecksum, isAuraPath, isLwrPath, isSalesforceDataUrl, isValidId18, parseSalesforceBody,
  recordIdTypes, recordObjects, sitePrefix, trafficSignals, unwrapUiApi, verboseErrorKinds, weakScriptSources,
} from '../src/checks/salesforce-hygiene';
import { parseFramework } from '../src/options';

// Real IDs have the case-checksum suffix. These are built with it, and the first three were worked out by hand.
const id18 = (id15: string) => id15 + idChecksum(id15);
const ACCOUNT = id18('001D000000AbCdE');
const CONTACT = id18('003xx000004TmiQ');

test('idChecksum: matches the documented algorithm (hand-computed cases)', () => {
  assert.equal(idChecksum('001000000000001'), 'AAA'); // no upper-case letters
  assert.equal(idChecksum('00100000000000A'), 'AAQ'); // last char of chunk 3 is upper-case: bit 4 -> Q
  assert.equal(idChecksum('A0A0A0A0A0A0A0A'), 'VKV'); // alternating
  assert.equal(idChecksum('AAAAAAAAAAAAAAA'), '555'); // all bits set: 31 -> '5'
});

test('isValidId18: accepts a correct suffix, rejects a wrong one and bad shapes', () => {
  assert.ok(isValidId18(ACCOUNT));
  assert.ok(!isValidId18(ACCOUNT.slice(0, 17) + (ACCOUNT.endsWith('A') ? 'B' : 'A')));
  assert.ok(!isValidId18(ACCOUNT.slice(0, 15)), '15 characters');
  assert.ok(!isValidId18(ACCOUNT + 'A'), '19 characters');
  assert.ok(!isValidId18('00100000000000$AAA'), 'non-alphanumeric');
});

test('recordIdTypes: 18-character IDs need a valid checksum, anywhere in the URL', () => {
  assert.deepEqual(recordIdTypes(`https://x.test/collect?dl=/s/case/${ACCOUNT}/detail`), ['Account']);
  assert.deepEqual(recordIdTypes(`/a?x=${CONTACT}&y=${ACCOUNT}`).sort(), ['Account', 'Contact']);
  assert.deepEqual(recordIdTypes(`/a?token=${'Q7mZk2LpV9xT4aWc8N'}`), [], 'random 18-character token');
  assert.deepEqual(recordIdTypes(`/a?x=${ACCOUNT.slice(0, 17)}Z`), [], 'bad checksum');
  assert.deepEqual(recordIdTypes(`/a?x=${ACCOUNT}9`), [], 'longer token that merely contains an ID');
});

test('recordIdTypes: 15-character IDs need URL context and a known prefix', () => {
  assert.deepEqual(recordIdTypes('/s/case/500xx000000abcD'), ['Case']);
  assert.deepEqual(recordIdTypes('/page?recordId=001xx000003DGb2'), ['Account']);
  assert.deepEqual(recordIdTypes('/page?id=a01xx0000000001'), ['custom object'], 'custom object prefix a..');
  assert.deepEqual(recordIdTypes('/lightning/r/Account/001xx000003DGb2/view'), ['Account']);
  assert.deepEqual(recordIdTypes('/page?retURL=%2Fs%2Fcase%2F500xx000000abcD'), ['Case'], 'encoded');
  assert.deepEqual(recordIdTypes('/page?x=001xx000003DGb2'), [], 'no context');
  assert.deepEqual(recordIdTypes('/page?id=9ZZxx000003DGb2'), [], 'unknown prefix');
  assert.deepEqual(recordIdTypes('/page?id=001xx000003DGb'), [], 'too short');
  assert.deepEqual(recordIdTypes('/page?id=001xx000003DGb2X'), [], 'too long');
});

test('recordIdTypes: the same ID in 15 and 18 character form counts once', () => {
  assert.deepEqual(recordIdTypes(`/p?id=${ACCOUNT.slice(0, 15)}&dl=${ACCOUNT}`), ['Account']);
});

test('emailCount: distinct addresses, encoded or not', () => {
  assert.equal(emailCount('/p?e=jane.doe@example.com'), 1);
  assert.equal(emailCount('/p?e=jane.doe%40example.com&f=JANE.DOE%40EXAMPLE.COM'), 1, 'case-insensitive, deduplicated');
  assert.equal(emailCount('/p?e=a@b.io&f=c@d.io'), 2);
  assert.equal(emailCount('/p?e=%2540'), 0);
  assert.equal(emailCount('/p?handle=@jane'), 0);
  assert.equal(emailCount('/a?dl=https%253A%252F%252Fx.test%252F%253Fe%253Dx%2540y.com'), 1, 'double-encoded page URL');
});

test('parseSalesforceBody: tolerates Aura prefixes and rejects junk', () => {
  assert.deepEqual(parseSalesforceBody('{"a":1}'), { a: 1 });
  assert.deepEqual(parseSalesforceBody('while(1);\n{"a":1}'), { a: 1 });
  assert.deepEqual(parseSalesforceBody('/*ERROR*/{"a":1}'), { a: 1 });
  assert.deepEqual(parseSalesforceBody('  /*ERROR*/ while (1) ; {"a":1}'), { a: 1 });
  assert.equal(parseSalesforceBody('<html>'), undefined);
  assert.equal(parseSalesforceBody(''), undefined);
});

test('recordObjects: UI API, REST and Aura shapes', () => {
  assert.deepEqual(recordObjects({ records: [{ apiName: 'Contact', fields: { Email: {} } }, { apiName: 'Contact', fields: {} }] }), { count: 2, types: ['Contact'] });
  assert.deepEqual(recordObjects({ records: [{ attributes: { type: 'Case' }, Id: 'x' }] }), { count: 1, types: ['Case'] });
  assert.deepEqual(recordObjects({ actions: [{ returnValue: { records: [{ record: { sobjectType: 'Lead' } }] } }] }), { count: 1, types: ['Lead'] });
  assert.deepEqual(recordObjects({ apiName: 'Contact' }), { count: 0, types: [] }, 'apiName without fields is not a record');
  assert.deepEqual(recordObjects('text'), { count: 0, types: [] });
  assert.deepEqual(recordObjects(null), { count: 0, types: [] });
});

test('unwrapUiApi: unwraps { value, displayValue } only', () => {
  assert.deepEqual(unwrapUiApi({ fields: { Email: { value: 'a@b.io', displayValue: null }, N: { value: 3, displayValue: '3' } } }), { fields: { Email: 'a@b.io', N: 3 } });
  assert.deepEqual(unwrapUiApi({ x: { value: { nested: 1 }, displayValue: null } }), { x: { value: { nested: 1 }, displayValue: null } }, 'object values stay');
  assert.deepEqual(unwrapUiApi({ value: 1, other: 2, more: 3, evenMore: 4 }), { value: 1, other: 2, more: 3, evenMore: 4 });
  assert.equal(unwrapUiApi(null), null);
});

test('extractApexControllers: Aura and LWR forms, split by kind, names only', () => {
  const src = [
    '"apex://AccountController/ACTION$getAccounts"', "'apex://AccountController/ACTION$getAccounts'", '"apex://OrderService/ACTION$place"',
    '"apex://acme__Pkg/ACTION$run"', '"apex://aura.Foo/ACTION$bar"', '"apex://ui.Thing/ACTION$go"',
    'import m from "@salesforce/apex/ContactController.getContacts";', 'import n from "@salesforce/apex/acme.Pkg.load";', 'import p from "@salesforce/apex/force.Core.tick";',
  ].join('\n');
  const r = extractApexControllers(src);
  assert.deepEqual(r.custom, ['AccountController.getAccounts', 'ContactController.getContacts', 'OrderService.place']);
  assert.equal(r.packaged, 2, 'acme__Pkg and acme.Pkg');
  assert.equal(r.platform, 3, 'aura., ui., force.');
  assert.deepEqual(extractApexControllers('nothing here'), { custom: [], packaged: 0, platform: 0 });
});

test('weakScriptSources: eval, inline, nonces and fallbacks', () => {
  assert.deepEqual(weakScriptSources("script-src 'self'"), []);
  assert.deepEqual(weakScriptSources("script-src 'self' 'unsafe-inline' 'unsafe-eval'"), ["'unsafe-eval'", "'unsafe-inline'"]);
  assert.deepEqual(weakScriptSources("script-src 'self' 'unsafe-inline' 'nonce-abc'"), [], 'a nonce neutralises unsafe-inline');
  assert.deepEqual(weakScriptSources("script-src 'unsafe-inline' 'sha256-xyz'"), [], 'so does a hash');
  assert.deepEqual(weakScriptSources("script-src 'unsafe-eval' 'nonce-abc'"), ["'unsafe-eval'"], 'but never unsafe-eval');
  assert.deepEqual(weakScriptSources("default-src 'self' 'unsafe-inline'"), ["'unsafe-inline'"], 'default-src fallback');
  assert.deepEqual(weakScriptSources("default-src 'unsafe-inline'; script-src 'self'"), [], 'script-src wins');
  assert.deepEqual(weakScriptSources("img-src *"), ['no script-src or default-src']);
  assert.deepEqual(weakScriptSources("SCRIPT-SRC 'UNSAFE-EVAL'"), ["'unsafe-eval'"], 'case-insensitive');
});

test('hasDebugMode and verboseErrorKinds', () => {
  assert.ok(hasDebugMode('{"isDebugMode":true}'));
  assert.ok(!hasDebugMode('{"isDebugMode":false}'));
  assert.ok(hasDebugMode('{"fwuid":"x","mode":"DEV"}'));
  assert.ok(hasDebugMode('aura.context={"context":{"mode":"JSTEST"}}'));
  assert.ok(!hasDebugMode('{"mode":"DEV"}'), 'a bare mode field is not enough');
  assert.ok(!hasDebugMode('{"fwuid":"x","mode":"PROD"}'));
  assert.deepEqual(verboseErrorKinds('Class.Foo.bar: line 42, column 1'), ['an Apex stack frame']);
  assert.deepEqual(verboseErrorKinds('System.QueryException: List has no rows'), ['an Apex or system exception name']);
  assert.deepEqual(verboseErrorKinds('select Id, Email from Contact where x=1'), ['SOQL query text']);
  assert.deepEqual(verboseErrorKinds('{"message":"List has no rows\\nClass.Foo.bar: line 42, column 1"}'), ['an Apex stack frame'], 'after an escaped newline in raw JSON');
  assert.deepEqual(verboseErrorKinds('An internal server error has occurred. Error ID: 123'), [], 'the generic platform message is fine');
  assert.deepEqual(verboseErrorKinds('Class.Foo.bar: line 1, column 1 System.DmlException').length, 2);
});

test('paths: Aura, LWR, data endpoints and site prefixes', () => {
  for (const p of ['/aura', '/s/sfsites/aura', '/support/s/sfsites/aura', '/auraFW/javascript/abc/aura_prod.js', '/s/sfsites/l/%7B%7D/app.js']) assert.ok(isAuraPath(p), p);
  for (const p of ['/s/pricing', '/aurafoo', '/blog/aura-reading', '/laura']) assert.ok(!isAuraPath(p), p);
  assert.ok(isLwrPath('/webruntime/api/x') && isLwrPath('/webruntime'));
  assert.ok(!isLwrPath('/webruntimes') && !isLwrPath('/web/runtime'));
  assert.ok(isSalesforceDataUrl('https://a.test/s/sfsites/aura?r=1') && isSalesforceDataUrl('https://a.test/webruntime/api/services/data/v60.0/ui-api/records/1'));
  assert.ok(isSalesforceDataUrl('https://a.test/services/data/v60.0/query') && !isSalesforceDataUrl('https://a.test/api/orders'));
  assert.equal(sitePrefix('https://a.test/s/'), '');
  assert.equal(sitePrefix('https://a.test/support/s/login'), '/support');
  assert.equal(sitePrefix('https://a.test/s'), '');
  assert.equal(sitePrefix('https://a.test/a/b/s/'), '', 'only one leading segment is a prefix');
  assert.equal(sitePrefix('https://a.test/shop/sale'), '');
});

test('trafficSignals: needs real Aura/LWR traffic or markup, not just an /s/ path', () => {
  const req = (url: string) => ({ url, method: 'GET', resourceType: 'script', isTarget: false, responded: true });
  const doc = (body: string) => ({ url: 'https://a.test/', resourceType: 'document', body }) as never;
  assert.deepEqual([...trafficSignals({ requests: [req('https://a.test/s/pricing')], resources: [] })], []);
  assert.deepEqual([...trafficSignals({ requests: [req('https://a.test/s/sfsites/aura')], resources: [] })], ['aura-traffic']);
  assert.deepEqual([...trafficSignals({ requests: [req('https://a.test/webruntime/x.js')], resources: [doc('<script>window.LWR={}</script>')] })].sort(), ['lwr-markup', 'lwr-traffic']);
  assert.deepEqual([...trafficSignals({ requests: [], resources: [doc('{"fwuid":"abc"}')] })], ['aura-markup']);
  assert.deepEqual([...trafficSignals({ requests: [], resources: [doc('<h1>Hello</h1>')] })], []);
});

test('options: --framework accepts salesforce, and rejects near misses', () => {
  assert.deepEqual(parseFramework('salesforce'), ['salesforce']);
  assert.deepEqual(parseFramework(' Salesforce ,ai'), ['salesforce', 'ai']);
  for (const bad of ['sfdc', 'lwc', 'auto', 'aura']) assert.throws(() => parseFramework(bad), /Invalid framework/, bad);
});
