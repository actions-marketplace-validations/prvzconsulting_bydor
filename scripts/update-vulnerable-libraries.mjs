// Refreshes data/vulnerable-libraries.json from the Retire.js repository (Apache-2.0, https://github.com/RetireJS/retire.js).
// Run before a release: node scripts/update-vulnerable-libraries.mjs
import { writeFileSync } from 'node:fs';

const SOURCE = 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json';
const res = await fetch(SOURCE);
if (!res.ok) throw new Error(`Download failed: HTTP ${res.status}`);
const all = await res.json();

const libraries = {};
for (const [name, lib] of Object.entries(all)) {
  if (name === 'retire-example' || !lib.vulnerabilities?.length) continue;
  const { filename = [], uri = [], filecontent = [] } = lib.extractors ?? {};
  if (!filename.length && !uri.length && !filecontent.length) continue;
  libraries[name] = {
    filename, uri, filecontent,
    vulnerabilities: lib.vulnerabilities.map((v) => ({
      atOrAbove: v.atOrAbove, below: v.below, severity: v.severity,
      id: v.identifiers?.CVE?.[0] ?? v.identifiers?.githubID ?? v.identifiers?.summary?.slice(0, 80),
    })),
  };
}
writeFileSync(new URL('../data/vulnerable-libraries.json', import.meta.url), JSON.stringify({ source: SOURCE, fetched: new Date().toISOString().slice(0, 10), libraries }) + '\n');
console.log(`${Object.keys(libraries).length} libraries written`);
