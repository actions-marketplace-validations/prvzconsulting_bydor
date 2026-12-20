"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadConfig = loadConfig;
exports.applyConfig = applyConfig;
const fs = __importStar(require("node:fs"));
const path = __importStar(require("node:path"));
function loadConfig(configPath) {
    const abs = path.resolve(configPath);
    if (!fs.existsSync(abs))
        return { ignoreRules: [], ignorePatterns: [] };
    let raw;
    try {
        raw = JSON.parse(fs.readFileSync(abs, 'utf8'));
    }
    catch (e) {
        throw new Error(`Could not parse ${configPath}: ${e.message}`);
    }
    const o = (raw ?? {});
    const arr = (k) => {
        const v = o[k];
        if (v === undefined)
            return [];
        if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) {
            throw new Error(`${configPath}: "${k}" must be an array of strings.`);
        }
        return v;
    };
    return { ignoreRules: arr('ignoreRules'), ignorePatterns: arr('ignorePatterns') };
}
function globToRegex(g) {
    return new RegExp('^' + g.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
}
function patternMatches(pattern, text) {
    try {
        return new RegExp(pattern, 'i').test(text);
    }
    catch {
        return text.toLowerCase().includes(pattern.toLowerCase());
    }
}
/** ignoreRules match finding ids exactly or with `*` globs; ignorePatterns (regex, or substring if invalid) match location/title/detail. */
function applyConfig(findings, cfg) {
    const ruleRes = cfg.ignoreRules.map(globToRegex);
    const kept = findings.filter((f) => {
        if (f.severity === 'pass')
            return true;
        if (ruleRes.some((r) => r.test(f.id)))
            return false;
        const hay = `${f.location ?? ''}\n${f.title}\n${f.detail}\n${(f.routes ?? []).join('\n')}`;
        if (cfg.ignorePatterns.some((p) => patternMatches(p, hay)))
            return false;
        return true;
    });
    return { kept, ignored: findings.length - kept.length };
}
