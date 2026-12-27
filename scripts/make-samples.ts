/**
 * npx tsx scripts/make-samples.ts
 *
 * Rebuilds the sample report and screenshot in examples/ from the demo site with planted problems.
 * Run `npm run build` first: the samples come from the built command.
 */
import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.join(__dirname, '..');
const OUT = path.join(ROOT, 'examples');
const PORT = 3000;
const out = (name: string) => path.join(OUT, name);

async function main(): Promise<void> {
  const site = spawn(process.execPath, [path.join(ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs'), path.join(ROOT, 'test-fixture', 'server.ts')], {
    env: { ...process.env, PORT: String(PORT), FIXTURE_EXTRA: '1' },
  });
  try {
    await new Promise<void>((resolve, reject) => {
      site.stdout.on('data', (d) => { if (String(d).includes('listening')) resolve(); });
      site.on('exit', () => reject(new Error(`The demo site did not start. Is port ${PORT} in use?`)));
    });
    const scan = spawnSync(process.execPath, [path.join(ROOT, 'dist', 'cli.js'), `http://localhost:${PORT}`, '--framework', 'web',
      '--output', out('sample-report.md'), '--html', out('sample-report.html'), '--pdf', out('sample-certificate.pdf')], { stdio: ['ignore', 'ignore', 'inherit'] });
    // The demo site has critical problems on purpose, so a failed gate (1) is the expected result.
    if (scan.status !== 1) throw new Error(`Expected the demo site to fail the gate, got exit code ${scan.status}.`);
    const browser = await chromium.launch();
    try {
      const page = await browser.newPage({ viewport: { width: 1200, height: 900 }, colorScheme: 'light' });
      await page.goto(pathToFileURL(out('sample-report.html')).href);
      await page.screenshot({ path: out('sample-report.png') });
    } finally {
      await browser.close();
    }
  } finally {
    site.kill();
  }
  for (const f of fs.readdirSync(OUT)) console.log(`examples/${f}  ${fs.statSync(out(f)).size} bytes`);
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
