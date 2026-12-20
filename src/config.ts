import * as fs from 'node:fs';
import * as path from 'node:path';
import type { BydorConfig, Finding } from './types';

export function loadConfig(configPath: string): BydorConfig {
  const abs = path.resolve(configPath);
  if (!fs.existsSync(abs)) return { ignoreRules: [], ignorePatterns: [] };
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (e) {
    throw new Error(`Could not parse ${configPath}: ${(e as Error).message}`);
  }
  const o = (raw ?? {}) as Record<string, unknown>;
  const arr = (k: string): string[] => {
    const v = o[k];
    if (v === undefined) return [];
    if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) {
      throw new Error(`${configPath}: "${k}" must be an array of strings.`);
    }
    return v as string[];
  };
  return { ignoreRules: arr('ignoreRules'), ignorePatterns: arr('ignorePatterns') };
}

function globToRegex(g: string): RegExp {
  return new RegExp('^' + g.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
}

function patternMatches(pattern: string, text: string): boolean {
  try {
    return new RegExp(pattern, 'i').test(text);
  } catch {
    return text.toLowerCase().includes(pattern.toLowerCase());
  }
}

/** ignoreRules match finding ids exactly or with `*` globs; ignorePatterns (regex, or substring if invalid) match location/title/detail. */
export function applyConfig(findings: Finding[], cfg: BydorConfig): { kept: Finding[]; ignored: number } {
  const ruleRes = cfg.ignoreRules.map(globToRegex);
  const kept = findings.filter((f) => {
    if (f.severity === 'pass') return true;
    if (ruleRes.some((r) => r.test(f.id))) return false;
    const hay = `${f.location ?? ''}\n${f.title}\n${f.detail}\n${(f.routes ?? []).join('\n')}`;
    if (cfg.ignorePatterns.some((p) => patternMatches(p, hay))) return false;
    return true;
  });
  return { kept, ignored: findings.length - kept.length };
}
