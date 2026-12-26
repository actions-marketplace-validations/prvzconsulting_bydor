/**
 * Where the Action reads the baseline. On a pull request it comes from the target branch, so the pull request cannot add
 * its own new problem to the file and pass.
 */
import * as path from 'node:path';
import { loadBaseline, parseBaseline, type Baseline } from './baseline';

export interface EventContext {
  payload: { pull_request?: { [key: string]: any }; merge_group?: { base_sha?: string } };
}

export async function actionBaseline(
  file: string,
  event: EventContext,
  read: (repoPath: string, ref: string) => Promise<string>,
  workspace = process.env.GITHUB_WORKSPACE ?? process.cwd(),
): Promise<{ baseline?: Baseline; warning?: string; from: string }> {
  const ref = event.payload.pull_request?.base?.ref ?? event.payload.merge_group?.base_sha;
  if (!ref) return { ...loadBaseline(file), from: 'the checked-out files' };
  const from = `the target branch (${ref})`;
  const repoPath = path.relative(workspace, path.resolve(workspace, file)).replace(/\\/g, '/');
  try {
    return { baseline: parseBaseline(await read(repoPath, ref)), from };
  } catch (e) {
    const reason = (e as { status?: number }).status === 404 ? 'it is not on the target branch yet' : (e as Error).message;
    // The pull request's own copy is deliberately not used instead.
    return { warning: `The baseline ${repoPath} was not used: ${reason}. Every finding counts.`, from };
  }
}
