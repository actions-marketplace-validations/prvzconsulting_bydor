/**
 * npm run verify:all
 *
 * Runs everything, one step after another, and prints one summary table:
 * unit tests, verify:core, verify:salesforce, verify:fiori, verify:ai, verify:coverage and verify:mutations.
 *
 *   --skip-mutations   leave out the mutation sweep (the slowest step)
 *   --skip-unit        leave out `npm test`
 *   --fail-fast        stop at the first failing step
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { main } from './lib';

const ROOT = path.join(__dirname, '..', '..');
const TSX = path.join(ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const RESULTS = path.join(__dirname, '.results');

interface Step { name: string; cmd: string[]; json?: string; count: (out: string, json: unknown) => string }
const fromJson = (j: unknown, out: string) => {
  const r = j as { assertions?: { ok: boolean }[]; total?: number; caught?: number } | undefined;
  if (r?.total !== undefined && r.caught !== undefined) return `${r.caught}/${r.total} mutants`;
  if (r?.assertions) return `${r.assertions.filter((a) => a.ok).length}/${r.assertions.length} assertions`;
  return /(\d+)\/(\d+) (?:assertions passed|mutants caught)/.exec(out)?.slice(1, 3).join('/') ?? '';
};

const tsx = (script: string, ...args: string[]) => [process.execPath, TSX, path.join(__dirname, script), ...args];

function runStep(step: Step): Promise<{ ok: boolean; seconds: number; detail: string; tail: string }> {
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn(step.cmd[0], step.cmd.slice(1), { cwd: ROOT, shell: step.cmd[0] === 'npm' || step.cmd[0].endsWith('.cmd') });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.on('error', (e) => { out += String(e); });
    child.on('close', (code) => {
      let json: unknown;
      if (step.json) try { json = JSON.parse(fs.readFileSync(step.json, 'utf8')); } catch { /* the step died before writing */ }
      resolve({ ok: code === 0, seconds: Math.round((Date.now() - started) / 1000), detail: step.count(out, json), tail: out.split('\n').filter((l) => l.trim()).slice(-12).join('\n') });
    });
  });
}

async function run(): Promise<number> {
  const argv = process.argv.slice(2);
  fs.mkdirSync(RESULTS, { recursive: true });
  const res = (n: string) => path.join(RESULTS, `${n}.json`);
  const steps: Step[] = [];
  if (!argv.includes('--skip-unit')) steps.push({ name: 'unit tests', cmd: [process.platform === 'win32' ? 'npm.cmd' : 'npm', 'test', '--silent'], count: (o) => { const m = /ℹ pass (\d+)/.exec(o); const f = /ℹ fail (\d+)/.exec(o); return m ? `${m[1]} passed, ${f?.[1] ?? 0} failed` : ''; } });
  for (const mod of ['core', 'salesforce', 'fiori', 'ai']) steps.push({ name: `verify:${mod}`, cmd: tsx(`${mod}.ts`, '--quiet', '--json', res(mod)), json: res(mod), count: (o, j) => fromJson(j, o) });
  steps.push({ name: 'verify:coverage', cmd: tsx('coverage.ts'), count: (o) => /proven by a passing assertion: (\d+\/\d+)/.exec(o)?.[1] ?? '' });
  if (!argv.includes('--skip-mutations')) steps.push({ name: 'verify:mutations', cmd: tsx('mutations.ts', '--jobs', '3', '--json', res('mutations')), json: res('mutations'), count: (o, j) => fromJson(j, o) });

  const rows: { name: string; ok: boolean; seconds: number; detail: string }[] = [];
  const failures: string[] = [];
  for (const s of steps) {
    process.stdout.write(`… ${s.name}\n`);
    const r = await runStep(s);
    rows.push({ name: s.name, ...r });
    console.log(`${r.ok ? '✔' : '✖'} ${s.name} ${r.detail} (${r.seconds}s)`);
    if (!r.ok) { failures.push(`--- ${s.name} ---\n${r.tail}`); if (argv.includes('--fail-fast')) break; }
  }

  const w = Math.max(...rows.map((r) => r.name.length));
  console.log('\n' + '─'.repeat(w + 44));
  console.log(`${'step'.padEnd(w)}  result  ${'checked'.padEnd(22)} time`);
  for (const r of rows) console.log(`${r.name.padEnd(w)}  ${(r.ok ? 'PASS' : 'FAIL').padEnd(6)}  ${r.detail.padEnd(22)} ${r.seconds}s`);
  console.log('─'.repeat(w + 44));
  if (argv.includes('--skip-mutations')) console.log('(mutation sweep skipped)');
  if (failures.length) console.log('\n' + failures.join('\n\n'));
  const ok = rows.every((r) => r.ok);
  console.log(`\nverify:all: ${ok ? 'ALL PASSED' : `${rows.filter((r) => !r.ok).length} FAILED`}`);
  return ok ? 0 : 1;
}

main(run);
