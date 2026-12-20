/**
 * npm run verify:fast
 *
 * The quick check to run while you work: the core, Salesforce, Fiori and AI suites in parallel, in --fast mode (desktop
 * viewport only, a 5 second ceiling on every wait for a stalled request or spinner, the scenarios that exist only to wait
 * out a stall skipped). No unit tests, no mutation sweep. Usually 1-2 minutes.
 *
 * It proves the detectors still fire; it is not the release check. `npm run verify:all` is, and runs everything.
 *   --only core,ai     run only these suites
 *   --with-unit        also run `npm test`
 */
import { spawn } from 'node:child_process';
import * as path from 'node:path';
import { main } from './lib';

const ROOT = path.join(__dirname, '..', '..');
const TSX = path.join(ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');

function run(name: string, args: string[], shell = false): Promise<{ name: string; ok: boolean; seconds: number; line: string; failures: string[] }> {
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn(shell ? 'npm.cmd' : process.execPath, shell ? args : [TSX, ...args], { cwd: ROOT, shell });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.on('close', (code) => {
      const lines = out.split('\n');
      const line = lines.find((l) => /assertions passed/.test(l)) ?? lines.find((l) => /^ℹ pass/.test(l)) ?? '';
      resolve({ name, ok: code === 0, seconds: Math.round((Date.now() - started) / 1000), line: line.replace(/^verify:\w+: /, '').trim(), failures: lines.filter((l) => /^\s+✖|^✖/.test(l)).slice(0, 12) });
    });
  });
}

async function main_(): Promise<number> {
  const argv = process.argv.slice(2);
  const onlyIdx = argv.indexOf('--only');
  const only = onlyIdx >= 0 ? argv[onlyIdx + 1].split(',') : ['core', 'salesforce', 'fiori', 'ai'];
  const started = Date.now();
  console.log(`verify:fast — ${only.join(', ')} in parallel (desktop only, 5s stall ceiling)`);
  const jobs = only.map((m) => run(`verify:${m}`, [path.join(__dirname, `${m}.ts`), '--quiet', '--fast']));
  if (argv.includes('--with-unit')) jobs.push(run('unit tests', ['test', '--silent'], true));
  const rows = await Promise.all(jobs);
  const w = Math.max(...rows.map((r) => r.name.length));
  console.log('\n' + '─'.repeat(w + 52));
  for (const r of rows) console.log(`${r.name.padEnd(w)}  ${(r.ok ? 'PASS' : 'FAIL').padEnd(5)} ${r.line.padEnd(40)} ${r.seconds}s`);
  console.log('─'.repeat(w + 52));
  for (const r of rows.filter((x) => !x.ok)) console.log(`\n--- ${r.name} ---\n${r.failures.join('\n') || '(no assertion output: the suite crashed)'}`);
  const ok = rows.every((r) => r.ok);
  console.log(`\nverify:fast: ${ok ? 'ALL PASSED' : 'FAILED'} in ${Math.round((Date.now() - started) / 1000)}s. This is the quick check; run npm run verify:all before you release.`);
  return ok ? 0 : 1;
}

main(main_);
