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
exports.actionBaseline = actionBaseline;
/**
 * Where the Action reads the baseline. On a pull request it comes from the target branch, so the pull request cannot add
 * its own new problem to the file and pass.
 */
const path = __importStar(require("node:path"));
const baseline_1 = require("./baseline");
async function actionBaseline(file, event, read, workspace = process.env.GITHUB_WORKSPACE ?? process.cwd()) {
    const ref = event.payload.pull_request?.base?.ref ?? event.payload.merge_group?.base_sha;
    if (!ref)
        return { ...(0, baseline_1.loadBaseline)(file), from: 'the checked-out files' };
    const from = `the target branch (${ref})`;
    const repoPath = path.relative(workspace, path.resolve(workspace, file)).replace(/\\/g, '/');
    try {
        return { baseline: (0, baseline_1.parseBaseline)(await read(repoPath, ref)), from };
    }
    catch (e) {
        const reason = e.status === 404 ? 'it is not on the target branch yet' : e.message;
        // The pull request's own copy is deliberately not used instead.
        return { warning: `The baseline ${repoPath} was not used: ${reason}. Every finding counts.`, from };
    }
}
