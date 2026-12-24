/**
 * npm run verify:coverage
 *
 * Reads the JSON results the verify:* suites wrote (run them first, or use `npm run verify:all`) and answers one question:
 * is every finding ID and feature Bydor has proven by at least one passing assertion? It also fails if src/ emits a finding
 * ID the registry does not list, so a new detector cannot be added without being added to the verification suite.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ADD_PREFIX, EXEMPT, FEATURES, FINDING_IDS, NOT_FINDINGS } from './registry';
import { hasSpecificGuidance } from '../../src/guidance';
import { main } from './lib';

const ROOT = path.join(__dirname, '..', '..');
const RESULTS = path.join(__dirname, '.results');
const CATEGORIES = 'secrets|headers|cors|dom|api|layout|pci|hipaa|gdpr|a11y|fiori|salesforce|ai|payment|scan';

function walk(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name)) : e.name.endsWith('.ts') ? [path.join(dir, e.name)] : []);
}

/** Every finding ID literally written in src/, with `layout/…-${v.name}` style templates expanded. */
export function idsInSource(): Set<string> {
  const found = new Set<string>();
  const literal = new RegExp(`['\`"](${CATEGORIES})/([a-z0-9][a-z0-9-]*)['\`"]`, 'g');
  for (const file of walk(path.join(ROOT, 'src'))) {
    const rel = path.relative(ROOT, file).replace(/\\/g, '/');
    // The executive wording only renames findings that already exist, keyed without their -desktop / -mobile ending.

    if (file.endsWith('executive-wording.ts')) continue;

    const text = fs.readFileSync(file, 'utf8');
    for (const m of text.matchAll(literal)) if (!NOT_FINDINGS.has(`${m[1]}/${m[2]}`)) found.add(`${m[1]}/${m[2]}`);
    for (const m of text.matchAll(/id: `layout\/([a-z0-9-]+)-\$\{v\.name\}`/g)) for (const v of ['desktop', 'mobile']) found.add(`layout/${m[1]}-${v}`);
    const prefix = ADD_PREFIX[rel];
    if (prefix) for (const m of text.matchAll(/\badd\('([a-z0-9][a-z0-9-]*)'/g)) found.add(`${prefix}/${m[1]}`);
    if (rel === 'src/checks/secrets.ts') for (const m of text.matchAll(/\{ id: '([a-z0-9-]+)', title:/g)) found.add(`secrets/${m[1]}`);
    if (rel === 'src/checks/secrets.ts') for (const m of text.matchAll(/^\s+id: '([a-z0-9-]+)',$/gm)) found.add(`secrets/${m[1]}`);
    if (rel === 'src/checks/secrets.ts') for (const m of text.matchAll(/ruleId: '([a-z0-9-]+)'/g)) found.add(`secrets/${m[1]}`);
    if (rel === 'src/checks/headers.ts') for (const m of text.matchAll(/id: '(exposed-[a-z]+)'/g)) found.add(`headers/${m[1]}`);
    if (rel === 'src/checks/cors.ts') for (const m of text.matchAll(/\bbad\('([a-z-]+)'/g)) found.add(`cors/${m[1]}`);
    if (rel === 'src/checks/dom-security.ts') for (const m of text.matchAll(/^  '([a-z-]+)': \{$/gm)) found.add(`dom/${m[1]}`);
  }
  for (const id of NOT_FINDINGS) found.delete(id);
  return found;
}

export function loadCovered(): { covered: Set<string>; failed: string[]; modules: string[] } {
  const covered = new Set<string>(); const failed: string[] = []; const modules: string[] = [];
  if (!fs.existsSync(RESULTS)) return { covered, failed, modules };
  for (const f of fs.readdirSync(RESULTS).filter((x) => /^(core|salesforce|fiori|ai)\.json$/.test(x))) {
    const j = JSON.parse(fs.readFileSync(path.join(RESULTS, f), 'utf8')) as { module: string; ok: boolean; assertions: { ok: boolean; covers: string[]; name: string }[] };
    modules.push(j.module);
    for (const a of j.assertions) { if (a.ok) a.covers.forEach((c) => covered.add(c)); else failed.push(`${j.module}: ${a.name}`); }
  }
  return { covered, failed, modules };
}

main(async () => {
  const registry = new Set(FINDING_IDS);
  const emitted = idsInSource();
  const unregistered = [...emitted].filter((id) => !registry.has(id)).sort();
  const { covered, failed, modules } = loadCovered();
  const wanted = [...FINDING_IDS, ...FEATURES];
  const missing = wanted.filter((id) => !covered.has(id) && !(id in EXEMPT));
  const noGuidance = FINDING_IDS.filter((id) => !hasSpecificGuidance(id));
  const stale = FINDING_IDS.filter((id) => !emitted.has(id) && !/^layout\//.test(id)).sort();

  console.log('\n== verify:coverage ==');
  console.log(`modules with results: ${modules.join(', ') || '(none; run the verify:* suites first)'}`);
  console.log(`finding IDs in the registry: ${FINDING_IDS.length}; features: ${FEATURES.length}; proven by a passing assertion: ${wanted.length - missing.length}/${wanted.length}`);
  if (unregistered.length) console.log(`✖ emitted by src/ but missing from the registry: ${unregistered.join(', ')}`);
  if (stale.length) console.log(`✖ in the registry but not found in src/ (renamed or removed?): ${stale.join(', ')}`);
  if (missing.length) console.log(`✖ not proven by any passing assertion (${missing.length}):\n    ${missing.join('\n    ')}`);
  if (noGuidance.length) console.log(`✖ no plain-language guidance (plainSummary, howToFix, fixSnippet) in src/guidance.ts for: ${noGuidance.join(', ')}`);
  if (failed.length) console.log(`✖ failing assertions in the results files: ${failed.length}`);
  const ok = !unregistered.length && !stale.length && !missing.length && !failed.length && !noGuidance.length && modules.length === 4;
  console.log(ok ? '✔ every finding ID and feature is proven' : '✖ coverage is incomplete');
  return ok ? 0 : 1;
});
