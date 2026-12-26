/**
 * Shared runner for the standalone verification suites (`npm run verify:*`).
 *
 * A suite is a list of scenarios. Each scenario boots a local harness (no internet, no Claude, no cloud accounts), runs the
 * real Bydor scanner or CLI, and asserts. Every passing assertion can name the finding IDs and features it proves, so
 * `verify:coverage` can show which features are actually exercised rather than just listed.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn } from 'node:child_process';
import type { Finding, Framework, ScanResult } from '../../src/types';
import { runScan, type ScanOptions } from '../../src/scanner';
import { config, scanRoutes as scanRoutesBase, serve, type Handler, type ScanOpts } from '../../test/helpers';

export { config, serve };

/** Quick mode (`--fast`): desktop viewport only, a 5s ceiling on stalled waits, scenarios marked `slow` skipped. Mobile-only assertions are skipped. */
export const FAST = process.argv.includes('--fast') || process.env.BYDOR_VERIFY_FAST === '1';
/** The frameworks the running suite names when a scan does not say. Each suite calls `suiteFrameworks` once. */
let named: Framework[] = ['web'];
export const suiteFrameworks = (...names: Framework[]) => { named = names; };
export const scanRoutes = (routes: Record<string, Handler>, path: string, opts: ScanOpts = {}) => scanRoutesBase(routes, path, { ...(FAST ? { fast: true } : {}), framework: named, ...opts });
export type { Handler };

export interface Assertion { module: string; scenario: string; name: string; ok: boolean; detail?: string; covers: string[] }
export interface Scenario { name: string; describe: string; /** Skipped by `--fast`: it exists to wait out a stall or covers only the mobile viewport. */ slow?: boolean; run(r: Recorder): Promise<void> }

export const RESULTS_DIR = path.join(__dirname, '.results');

const show = (v: unknown) => { const s = typeof v === 'string' ? v : JSON.stringify(v); return s.length > 240 ? `${s.slice(0, 240)}…` : s; };

export class Recorder {
  readonly assertions: Assertion[] = [];
  /** True under `--fast`: only the desktop viewport was scanned. */
  readonly fast = FAST;
  constructor(readonly module: string, public scenario = '') {}

  /** Records one assertion. `covers` names the finding IDs or features this assertion proves when it passes. */
  check(name: string, ok: boolean, detail?: string, covers: string[] = []): boolean {
    this.assertions.push({ module: this.module, scenario: this.scenario, name, ok, detail: ok ? undefined : detail, covers: ok ? covers : [] });
    return ok;
  }
  equal(name: string, actual: unknown, expected: unknown, covers: string[] = []): boolean {
    return this.check(name, JSON.stringify(actual) === JSON.stringify(expected), `expected ${show(expected)}, got ${show(actual)}`, covers);
  }
  match(name: string, text: string, re: RegExp, covers: string[] = []): boolean {
    return this.check(name, re.test(text), `expected ${re} in ${show(text)}`, covers);
  }
  excludes(name: string, text: string, forbidden: string | RegExp, covers: string[] = []): boolean {
    const bad = typeof forbidden === 'string' ? text.includes(forbidden) : forbidden.test(text);
    return this.check(name, !bad, `found forbidden ${show(String(forbidden))} in output`, covers);
  }

  /** The finding exists (optionally with this severity). Covers its ID. */
  has(result: Pick<ScanResult, 'findings'> | Finding[], id: string, severity?: Finding['severity'], note = ''): Finding | undefined {
    if (FAST && /-mobile$/.test(id)) return undefined; // --fast scans the desktop viewport only
    const list = Array.isArray(result) ? result : result.findings;
    const found = list.filter((f) => f.id === id);
    const hit = severity ? found.find((f) => f.severity === severity) : found[0];
    this.check(`${id}${severity ? ` (${severity})` : ''}${note ? ` ${note}` : ''}`, !!hit, found.length ? `${id} present as ${found.map((f) => f.severity).join('/')}, wanted ${severity}` : `${id} not reported; got ${[...new Set(list.map((f) => f.id))].slice(0, 12).join(', ')}`, hit ? [id] : []);
    return hit;
  }
  /** The finding does not exist. */
  lacks(result: Pick<ScanResult, 'findings'> | Finding[], id: string, note = ''): boolean {
    const list = Array.isArray(result) ? result : result.findings;
    return this.check(`no ${id}${note ? ` ${note}` : ''}`, !list.some((f) => f.id === id), `${id} was reported but should not be`);
  }
}

/** Runs one scan through the real scanner, always returning a result (never throwing for a check error). */
export async function scan(targetUrl: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return runScan({ targetUrl, extraHeaders: {}, config, ...(FAST ? { fast: true } : {}), frameworks: named, ...options });
}

/** Runs `tsx src/cli.ts` as a real process. Resolves with the exit code and output. Never leaves the process running. */
export function runCli(args: string[], env: NodeJS.ProcessEnv = {}, timeoutMs = 240_000): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(__dirname, '..', '..', 'node_modules', 'tsx', 'dist', 'cli.mjs'), path.join(__dirname, '..', '..', 'src', 'cli.ts'), ...args],
      { env: { ...process.env, ...env }, cwd: path.join(__dirname, '..', '..'), windowsHide: true });
    let stdout = ''; let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => child.kill(), timeoutMs);
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

export function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(require('node:os').tmpdir(), `bydor-verify-${prefix}-`));
}

function arg(argv: string[], name: string): string | undefined {
  const i = argv.indexOf(name);
  if (i >= 0) return argv[i + 1];
  return argv.find((a) => a.startsWith(`${name}=`))?.slice(name.length + 1);
}

/**
 * Runs a suite from the command line. `--scenario a,b` runs only those (the mutation sweep uses this), `--json <file>`
 * writes machine-readable results, `--list` prints scenario names. Exit code is 0 only if every assertion passed.
 */
export async function runSuite(module: string, scenarios: Scenario[], argv = process.argv.slice(2)): Promise<number> {
  if (argv.includes('--list')) { for (const s of scenarios) console.log(`${s.name}\t${s.describe}`); return 0; }
  const only = arg(argv, '--scenario')?.split(',').filter(Boolean);
  const selected = (only ? scenarios.filter((s) => only.includes(s.name)) : scenarios).filter((s) => !(FAST && s.slow && !only));
  if (only && selected.length !== only.length) { console.error(`Unknown scenario in: ${only.join(', ')}`); return 2; }
  const quiet = argv.includes('--quiet');
  const all: Assertion[] = [];
  const started = Date.now();
  console.log(`\n== verify:${module} (${selected.length} scenario${selected.length === 1 ? '' : 's'}) ==`);
  for (const s of selected) {
    const rec = new Recorder(module, s.name);
    const t0 = Date.now();
    try { await s.run(rec); } catch (e) { rec.check('scenario ran to completion', false, (e as Error).stack?.split('\n').slice(0, 3).join(' | ') ?? String(e)); }
    const failed = rec.assertions.filter((a) => !a.ok);
    console.log(`${failed.length ? '✖' : '✔'} ${s.name} — ${s.describe} (${rec.assertions.length - failed.length}/${rec.assertions.length}, ${((Date.now() - t0) / 1000).toFixed(1)}s)`);
    for (const a of failed) console.log(`    ✖ ${a.name}: ${a.detail ?? ''}`);
    if (!quiet) for (const a of rec.assertions.filter((x) => x.ok)) console.log(`    ✔ ${a.name}`);
    all.push(...rec.assertions);
  }
  const bad = all.filter((a) => !a.ok).length;
  console.log(`\nverify:${module}: ${all.length - bad}/${all.length} assertions passed in ${((Date.now() - started) / 1000).toFixed(0)}s${bad ? ` — ${bad} FAILED` : ''}`);
  const json = arg(argv, '--json');
  if (json) {
    fs.mkdirSync(path.dirname(json), { recursive: true });
    fs.writeFileSync(json, JSON.stringify({ module, ok: bad === 0 && all.length > 0, scenarios: selected.map((s) => s.name), assertions: all }, null, 2));
  }
  return bad === 0 && all.length > 0 ? 0 : 1;
}

/** Wraps `main` so an unexpected error still ends the process with a clear code. */
export function main(fn: () => Promise<number>): void {
  fn().then((code) => process.exit(code), (e) => { console.error(e); process.exit(2); });
}

/** Serves a path -> handler map (like `scanRoutes`) and returns the fixture, for scenarios that scan it more than once. */
export function serveRoutes(routes: Record<string, Handler>) {
  return serve((req, res, body) => {
    const route = routes[(req.url ?? '/').split('?')[0]];
    if (route) route(req, res, body);
    else { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found'); }
  });
}
