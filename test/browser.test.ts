import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ensureBrowser, install } from '../src/browser';

const run = async (launch: () => Promise<{ close(): Promise<void> }>) => {
  let downloads = 0;
  await ensureBrowser(() => {}, launch, () => { downloads++; });
  return downloads;
};

test('a missing Chromium is downloaded once', async () => {
  assert.equal(await run(() => Promise.reject(new Error("browserType.launch: Executable doesn't exist at C:\\x\\chrome.exe"))), 1);
});

test('an installed Chromium is left alone', async () => {
  assert.equal(await run(() => Promise.resolve({ close: async () => {} })), 0);
});

test('another launch failure does not start a download', async () => {
  assert.equal(await run(() => Promise.reject(new Error('Host system is missing dependencies to run browsers'))), 0);
});

test('the download runs install chromium without showing an npx path to Playwright', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bydor-_npx-'));
  const cli = path.join(dir, 'cli.js');
  fs.writeFileSync(cli, "require('fs').writeFileSync(require('path').join(__dirname, 'argv.json'), JSON.stringify(process.argv.slice(1)));");
  install(cli, 'ignore');
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, 'argv.json'), 'utf8')), ['bydor', 'install', 'chromium']);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a failed download is reported in plain words', () => {
  assert.throws(() => install(path.join(os.tmpdir(), 'no-such-cli.js'), 'ignore'), /Chromium could not be downloaded/);
});
