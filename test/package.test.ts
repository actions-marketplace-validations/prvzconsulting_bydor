import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

const root = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as { version: string; private: boolean; bin: { bydor: string }; files: string[] };
const cli = path.join(root, pkg.bin.bydor);

test('the bydor command points at a built script that node can run', () => {
  assert.equal(fs.readFileSync(cli, 'utf8').split(/\r?\n/)[0], '#!/usr/bin/env node');
});

test('--version prints the package version', () => {
  assert.equal(execFileSync(process.execPath, [cli, '--version'], { encoding: 'utf8' }).trim(), pkg.version);
});

test('--help shows the command as bydor', () => {
  assert.match(execFileSync(process.execPath, [cli, '--help'], { encoding: 'utf8' }), /^Usage: bydor <url> --framework web/);
});

test('a missing framework is an error that says what to type', () => {
  const run = spawnSync(process.execPath, [cli, 'https://example.com'], { encoding: 'utf8' });
  assert.equal(run.status, 2);
  assert.match(run.stderr, /framework is required\. Use 'web'/);
});

test('the package ships only what runs, and publishing stays blocked', () => {
  assert.deepEqual(pkg.files, ['dist', 'data']);
  assert.equal(pkg.private, true);
});
