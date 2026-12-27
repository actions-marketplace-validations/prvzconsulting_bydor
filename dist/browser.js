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
exports.install = install;
exports.ensureBrowser = ensureBrowser;
const node_child_process_1 = require("node:child_process");
const path = __importStar(require("node:path"));
const playwright_1 = require("playwright");
const missing = (e) => /Executable doesn't exist/i.test(e.message);
/** Playwright prints an alarming warning when its script path is in the npx cache, so it is started under a neutral name. */
const RUN_AS_BYDOR = "const cli = process.argv[1]; process.argv = [process.argv[0], 'bydor', 'install', 'chromium']; require(cli);";
/** Downloads Chromium with Bydor's own Playwright, so the version always matches. Output goes to stderr: stdout is the report. */
function install(cli = path.join(path.dirname(require.resolve('playwright/package.json')), 'cli.js'), stdio = ['ignore', 2, 2]) {
    const run = (0, node_child_process_1.spawnSync)(process.execPath, ['-e', RUN_AS_BYDOR, cli], { stdio });
    if (run.status !== 0)
        throw new Error('Chromium could not be downloaded. Check the connection and try again.');
}
/** A first `npx` run has no browser yet. Any other launch failure is left for the scan to report. */
async function ensureBrowser(log, launch = () => playwright_1.chromium.launch({ headless: true }), download = install) {
    try {
        await (await launch()).close();
    }
    catch (e) {
        if (!missing(e))
            return;
        log('Chromium is not installed yet. Downloading it once (a few hundred MB)...');
        download();
    }
}
