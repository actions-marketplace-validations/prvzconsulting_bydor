import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { parseCompliance, parseFramework } from '../src/options';
import { CATEGORIES, COMPLIANCE_MODULES } from '../src/types';
import { fiori, others, salesforce, ai } from './docs-ids';

const read = (f: string) => fs.readFileSync(f, 'utf8').replace(/\r\n/g, '\n');
const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { encoding: 'utf8', timeout: 60_000 });

test('options: --compliance parsing', () => {
  assert.deepEqual(parseCompliance(undefined), { auto: true, modules: COMPLIANCE_MODULES });
  assert.deepEqual(parseCompliance(''), { auto: true, modules: COMPLIANCE_MODULES });
  assert.deepEqual(parseCompliance(' AUTO '), { auto: true, modules: COMPLIANCE_MODULES });
  assert.deepEqual(parseCompliance('none'), { auto: false, modules: [] });
  assert.deepEqual(parseCompliance('pci'), { auto: false, modules: ['pci'] });
  assert.deepEqual(parseCompliance('PCI, hipaa ,pci'), { auto: false, modules: ['pci', 'hipaa'] });
  assert.deepEqual(parseCompliance('a11y,gdpr,hipaa,pci').modules.slice().sort(), ['a11y', 'gdpr', 'hipaa', 'pci']);
  for (const bad of ['bogus', 'pci,bogus', 'auto,pci', 'none,pci', 'wcag', 'pci;gdpr']) assert.throws(() => parseCompliance(bad), /Invalid compliance/, bad);
});

test('options: --framework parsing', () => {
  assert.equal(parseFramework(undefined), 'auto');
  assert.equal(parseFramework(''), 'auto');
  assert.equal(parseFramework('Fiori'), 'fiori');
  assert.equal(parseFramework('auto'), 'auto');
  for (const bad of ['sap', 'ui5', 'react', 'sfdc']) assert.throws(() => parseFramework(bad), /Invalid framework/, bad);
});

test('cli: --help documents every new flag and value', () => {
  const r = cli('--help');
  assert.equal(r.status, 0, r.stderr);
  for (const text of ['--compliance', '--framework', 'auto', 'none', 'pci', 'hipaa', 'gdpr', 'a11y', 'fiori', 'WCAG', 'PCI-DSS', 'SAPUI5', 'salesforce', 'not certification']) assert.ok(r.stdout.includes(text), text);
});

test('cli: invalid values fail fast with exit code 2 and a clear message', () => {
  const a = cli('http://127.0.0.1:9/', '--compliance', 'bogus');
  assert.equal(a.status, 2);
  assert.match(a.stderr, /Invalid compliance "bogus"/);
  const b = cli('http://127.0.0.1:9/', '--framework', 'sap');
  assert.equal(b.status, 2);
  assert.match(b.stderr, /Invalid framework "sap"/);
});

test('action.yml: inputs and environment are wired for the new options', () => {
  const yml = read('action.yml');
  for (const input of ['compliance', 'framework']) {
    assert.match(yml, new RegExp(`\\n  ${input}:\\n    description:`), `${input} input`);
    assert.match(yml, new RegExp(`INPUT_${input.toUpperCase()}: \\$\\{\\{ inputs\\.${input} \\}\\}`), `${input} env`);
  }
  assert.match(yml, /compliance:[\s\S]*?default: 'auto'/);
  assert.match(yml, /framework:[\s\S]*?default: 'auto'/);
  assert.match(read('src/index.ts'), /core\.getInput\('compliance'\)/);
  assert.match(read('src/index.ts'), /core\.getInput\('framework'\)/);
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
  for (const text of ['--compliance', '--framework', '--fast', '--block-private-networks', '--report-json', 'never clicks', 'RecordReplay', 'REDACTED-PHI', 'REDACTED-PAN', 'not a legal assessment', 'synthetic fixtures', 'sfsec', 'GuestShield', '@lwc/eslint-plugin-lwc']) assert.ok(readme.includes(text), `README mentions ${text}`);
});
