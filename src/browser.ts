import { spawnSync, type StdioOptions } from 'node:child_process';
import * as path from 'node:path';
import { chromium } from 'playwright';

const missing = (e: unknown): boolean => /Executable doesn't exist/i.test((e as Error).message);

/** Playwright prints an alarming warning when its script path is in the npx cache, so it is started under a neutral name. */
const RUN_AS_BYDOR = "const cli = process.argv[1]; process.argv = [process.argv[0], 'bydor', 'install', 'chromium']; require(cli);";

/** Downloads Chromium with Bydor's own Playwright, so the version always matches. Output goes to stderr: stdout is the report. */
export function install(cli = path.join(path.dirname(require.resolve('playwright/package.json')), 'cli.js'), stdio: StdioOptions = ['ignore', 2, 2]): void {
  const run = spawnSync(process.execPath, ['-e', RUN_AS_BYDOR, cli], { stdio });
  if (run.status !== 0) throw new Error('Chromium could not be downloaded. Check the connection and try again.');
}

/** A first `npx` run has no browser yet. Any other launch failure is left for the scan to report. */
export async function ensureBrowser(
  log: (m: string) => void,
  launch: () => Promise<{ close(): Promise<void> }> = () => chromium.launch({ headless: true }),
  download: () => void = install,
): Promise<void> {
  try {
    await (await launch()).close();
  } catch (e) {
    if (!missing(e)) return;
    log('Chromium is not installed yet. Downloading it once (a few hundred MB)...');
    download();
  }
}
