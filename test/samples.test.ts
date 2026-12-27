import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

const root = path.join(__dirname, '..');
const read = (file: string) => fs.readFileSync(path.join(root, file), 'utf8');
const FILES = ['examples/sample-report.png', 'examples/sample-report.md', 'examples/sample-report.html', 'examples/sample-certificate.pdf'];

test('the README shows the screenshot and links each sample', () => {
  const readme = read('README.md');
  assert.match(readme, /!\[[^\]]+\]\(examples\/sample-report\.png\)/);
  for (const file of FILES) {
    assert.ok(readme.includes(`(${file})`), `README does not link ${file}`);
    assert.ok(fs.statSync(path.join(root, file)).size > 1000, `${file} is missing or empty`);
  }
});

test('no sample is left out of git by the ignore rules', () => {
  // check-ignore exits 1 when nothing is ignored.
  assert.equal(spawnSync('git', ['check-ignore', '--no-index', ...FILES], { cwd: root }).status, 1);
});

test('the samples report the problems planted in the demo site', () => {
  for (const file of ['examples/sample-report.md', 'examples/sample-report.html']) {
    const report = read(file);
    for (const rule of ['secrets/stripe-secret-key', 'headers/exposed-env', 'cors/wildcard-credentials', 'cors/unauth-pii', 'headers/csp-missing', 'layout/overflow-mobile']) {
      assert.ok(report.includes(rule), `${file} lacks ${rule}`);
    }
  }
});

test('the samples show no planted value in full and no local file path', () => {
  for (const file of ['examples/sample-report.md', 'examples/sample-report.html']) {
    const report = read(file);
    for (const value of ['sk_live_test1234567890abcdef', 'fixture-not-a-real-secret', 'alice@example.test', '555-0100']) assert.ok(!report.includes(value), `${file} shows ${value}`);
    assert.doesNotMatch(report, /[A-Z]:\\|\/Users\/|\/home\//);
  }
});
