/** Shared fixtures for the compliance and Fiori tests: a local HTTP server and fake scan contexts. */
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { runScan } from '../src/scanner';
import type { ComplianceSelection, Finding, Framework, ScanContext, ScanResult, Visit } from '../src/types';

export const config = { ignoreRules: [], ignorePatterns: [] };

export interface Hit { method: string; url: string; headers: http.IncomingHttpHeaders; body: string }
export interface Fixture { origin: string; hits: Hit[]; close(): Promise<void> }
export type Handler = (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void;

/** Starts a local server. Every request is recorded in `hits`, so tests can prove what was (not) requested. */
export async function serve(handler: Handler): Promise<Fixture> {
  const hits: Hit[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      hits.push({ method: req.method ?? 'GET', url: req.url ?? '/', headers: req.headers, body });
      handler(req, res, body);
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    hits,
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
  };
}

export const html = (res: http.ServerResponse, body: string, headers: http.OutgoingHttpHeaders = {}, status = 200) => {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers });
  res.end(body);
};

export interface ScanOpts { framework?: Framework | Framework[]; disabledChecks?: string[]; log?: (m: string) => void; maxPages?: number; fast?: boolean; blockPrivateNetworks?: boolean }

/** Serves `routes` (path -> handler) and scans `path`. Always closes the server. */
export async function scanRoutes(routes: Record<string, Handler>, path: string, opts: ScanOpts = {}): Promise<{ result: ScanResult; fixture: Fixture }> {
  const { framework, ...rest } = opts;
  const fixture = await serve((req, res, body) => {
    const key = (req.url ?? '/').split('?')[0];
    const route = routes[key];
    if (route) route(req, res, body);
    else { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found'); }
  });
  try {
    const result = await runScan({ targetUrl: `${fixture.origin}${path}`, extraHeaders: {}, config, ...rest, frameworks: framework === undefined ? undefined : [framework].flat() });
    return { result, fixture };
  } finally {
    await fixture.close();
  }
}

export const ids = (findings: Finding[], category?: string) =>
  findings.filter((f) => f.severity !== 'pass' && (!category || f.category === category)).map((f) => `${f.id}:${f.severity}`).sort();
export const ofCategory = (r: ScanResult, category: string) => r.findings.filter((f) => f.category === category);
/** No check crashed while scanning. */
export const noCheckErrors = (r: ScanResult) => r.findings.filter((f) => /check-error/.test(f.id)).map((f) => `${f.id}: ${f.detail}`);

export const request = (url: string, resourceType = 'script', method = 'GET') => ({ url, method, resourceType, isTarget: false, responded: true });

/** A scan context around a fake page, so tracker and payment hosts are never contacted. */
export function fakeContext(url: string, visit: Partial<Visit> = {}, options: {
  authenticated?: boolean; dom?: object; compliance?: ComplianceSelection; framework?: Framework; probe?: ScanContext['probe']; evaluate?: () => unknown;
} = {}): ScanContext {
  const emptyDom = { inputs: [], paymentForm: false, insecure: [], scripts: [], metaCsp: [] };
  const full = {
    url, route: url, name: 'desktop', mainStatus: 200, mainHeaders: {}, mainSetCookies: [], requests: [], resources: [], consoleMessages: [], cookies: [],
    page: { evaluate: async () => (options.evaluate ? options.evaluate() : { ...emptyDom, ...options.dom }) }, ...visit,
  } as unknown as Visit;
  return {
    targetUrl: url, origin: new URL(url).origin, visits: [full], resources: () => full.resources,
    authenticated: !!options.authenticated, hasCredentials: false, probe: options.probe ?? (async () => null),
    compliance: options.compliance, frameworks: options.framework ? [options.framework] : [],
  };
}
