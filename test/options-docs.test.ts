import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { complianceFor, parseDisabledChecks, parseFramework } from '../src/options';
import { CATEGORIES, FRAMEWORKS } from '../src/types';
import { fiori, others, salesforce, ai } from './docs-ids';

const read = (f: string) => fs.readFileSync(f, 'utf8').replace(/\r\n/g, '\n');
const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { encoding: 'utf8', timeout: 60_000 });

test('options: the framework is required, and nothing is chosen for the user', () => {
  for (const none of [undefined, '', ' , ']) assert.throws(() => parseFramework(none), /framework is required/);
  assert.deepEqual(parseFramework('Fiori'), ['fiori']);
  assert.deepEqual(parseFramework('salesforce, HIPAA ,salesforce'), ['salesforce', 'hipaa']);
  for (const f of FRAMEWORKS) assert.deepEqual(parseFramework(f), [f]);
  for (const bad of ['auto', 'sap', 'https', 'a11y', 'ui5', 'sfdc', 'web;ai']) assert.throws(() => parseFramework(bad), /Invalid framework/, bad);
});

test('options: a compliance check runs only when its name is given', () => {
  assert.deepEqual(complianceFor(['web']), { auto: false, modules: [] });
  assert.deepEqual(complianceFor(['salesforce', 'ai']), { auto: false, modules: [] });
  assert.deepEqual(complianceFor(['wcag']).modules, ['a11y']);
  assert.deepEqual(complianceFor(['hipaa', 'pci', 'gdpr', 'wcag']).modules.slice().sort(), ['a11y', 'gdpr', 'hipaa', 'pci']);
});

test('options: --disable-checks refuses a misspelt name', () => {
  assert.deepEqual(parseDisabledChecks(undefined), []);
  assert.deepEqual(parseDisabledChecks(' Secrets, cors '), ['secrets', 'cors']);
  assert.throws(() => parseDisabledChecks('secret'), /Unknown check "secret"/);
});

test('cli: --help documents every new flag and value', () => {
  const r = cli('--help');
  assert.equal(r.status, 0, r.stderr);
  for (const text of ['--framework', '--disable-checks', 'web', 'wcag', 'pci', 'hipaa', 'gdpr', 'fiori', 'WCAG', 'PCI-DSS', 'SAPUI5', 'salesforce', 'not certification']) assert.ok(r.stdout.includes(text), text);
});

test('cli: invalid values fail fast with exit code 2 and a clear message', () => {
  const a = cli('http://127.0.0.1:9/');
  assert.equal(a.status, 2);
  assert.match(a.stderr, /framework is required/);
  const b = cli('http://127.0.0.1:9/', '--framework', 'sap');
  assert.equal(b.status, 2);
  assert.match(b.stderr, /Invalid framework "sap"/);
});

test('action.yml: inputs and environment are wired for the new options', () => {
  const yml = read('action.yml');
  for (const input of ['framework', 'disable-checks']) {
    assert.match(yml, new RegExp(`\\n  ${input}:\\n    description:`), `${input} input`);
    assert.match(yml, new RegExp(`INPUT_${input.toUpperCase()}: \\$\\{\\{ inputs\\.${input} \\}\\}`), `${input} env`);
    assert.ok(read('src/index.ts').includes(`core.getInput('${input}')`), `${input} read`);
  }
  assert.match(yml, /\n  framework:\n    description:[^\n]*\n    required: true\n/);
  assert.ok(!/\n  compliance:/.test(yml), 'no separate compliance input');
});

test('reporters: every area has its own labelled section', () => {
  for (const [key, label] of [['pci', 'PCI-DSS'], ['hipaa', 'HIPAA'], ['gdpr', 'GDPR'], ['a11y', 'WCAG'], ['fiori', 'Fiori'], ['salesforce', 'Salesforce']] as const) {
    assert.ok(key in CATEGORIES, key);
    assert.ok(`${CATEGORIES[key].label} ${CATEGORIES[key].summary}`.includes(label), `${key} -> ${label}`);
  }
  assert.ok(!('compliance' in CATEGORIES), 'the single catch-all category is gone');
});

test('README documents every finding id the new modules can produce', () => {
  const readme = read('README.md');
  const missing = [...fiori, ...salesforce, ...ai, ...others].filter((id) => !readme.includes(`\`${id}\``));
  assert.deepEqual(missing, []);
  for (const text of ['--framework', '--disable-checks', '--fast', '--block-private-networks', '--report-json', 'never clicks', 'RecordReplay', 'REDACTED-PHI', 'REDACTED-PAN', 'not a legal assessment', 'synthetic fixtures', 'sfsec', 'GuestShield', '@lwc/eslint-plugin-lwc']) assert.ok(readme.includes(text), `README mentions ${text}`);
});
