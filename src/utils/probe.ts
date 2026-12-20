/** Same-origin HTTP probes, memoized so that no identical request is sent twice in a scan. */
import type { ProbeOptions, ProbeResult } from '../types';

const MAX_PROBE_BYTES = 10 * 1024 * 1024 + 1; // one past the OpenAPI document limit
const PROBE_TIMEOUT_MS = 10_000;
/** Header names that look like they carry a credential. */
export const CREDENTIAL_HEADER = /^(?:authorization|cookie)$|api[-_]?key|access[-_]?key|secret|token|session|jwt|^x-auth/i;

export interface ProberConfig {
  /** The only origin that extra headers and Basic auth are ever sent to. */
  targetOrigin: string;
  extraHeaders: Record<string, string>;
  authHeader: Record<string, string>;
  signal?: AbortSignal;
  fetch?: typeof fetch;
}

export type Probe = (pathOrUrl: string, headers?: Record<string, string>, options?: ProbeOptions) => Promise<ProbeResult | null>;

/** Reads at most `max` bytes, so an endless response cannot fill memory. */
async function readCapped(res: Response, max: number): Promise<string> {
  if (!res.body) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = res.body.getReader();
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.length;
  }
  if (size >= max) await reader.cancel();
  return Buffer.concat(chunks).subarray(0, max).toString('utf8');
}

/** Returns a factory: `forOrigin(origin)` probes that origin, sharing one cache. */
export function createProber(config: ProberConfig): (origin: string) => Probe {
  const cache = new Map<string, Promise<ProbeResult | null>>();
  const withoutCredentials = Object.fromEntries(Object.entries(config.extraHeaders).filter(([k]) => !CREDENTIAL_HEADER.test(k)));
  const send = config.fetch ?? fetch;

  return (origin) => (pathOrUrl, headers = {}, options = {}) => {
    const url = new URL(pathOrUrl, origin);
    if (url.origin !== origin) return Promise.reject(new Error('probe() is restricted to the scanned origin'));
    const trusted = origin === config.targetOrigin;
    const method = options.graphqlQuery ? 'POST' : 'GET';
    const body = options.graphqlQuery ? JSON.stringify({ query: options.graphqlQuery }) : undefined;
    const sent: Record<string, string> = {
      ...(trusted ? (options.anonymous ? withoutCredentials : config.extraHeaders) : {}),
      ...(trusted && !(options.anonymous && options.dropBasic) ? config.authHeader : {}),
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...headers,
    };
    const key = JSON.stringify([method, url.toString(), body, Object.entries(sent).map(([k, v]) => [k.toLowerCase(), v]).sort()]);
    let result = cache.get(key);
    if (!result) {
      const timeout = AbortSignal.timeout(PROBE_TIMEOUT_MS);
      result = (async () => {
        const res = await send(url, { method, body, redirect: 'manual', headers: sent, signal: config.signal ? AbortSignal.any([config.signal, timeout]) : timeout });
        const resHeaders: Record<string, string> = {};
        res.headers.forEach((v, k) => (resHeaders[k] = v));
        return { url: url.toString(), status: res.status, headers: resHeaders, body: await readCapped(res, MAX_PROBE_BYTES) };
      })().catch(() => null);
      cache.set(key, result);
    }
    return result;
  };
}
