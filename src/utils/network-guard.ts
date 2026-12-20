/**
 * SSRF guard for scans started on behalf of someone else (a web UI). With `blockPrivateNetworks`, the scan target and
 * every request the browser makes must resolve to a public address: no loopback, private, link-local (cloud metadata
 * services live there), carrier-grade NAT or reserved ranges. Off by default, because local fixtures and staging servers
 * on a private network are what the CLI is usually pointed at.
 *
 * Limit: a name is resolved when it is checked and again by the browser. A server that answers the first lookup with a
 * public address and the next with a private one (DNS rebinding) can slip through; run the scanner in a network
 * without a route to your internal ranges if you accept scan targets from strangers.
 */
import * as dns from 'node:dns/promises';
import * as net from 'node:net';
import type { BrowserContext } from 'playwright';

/** True for any address that is not a routable public unicast address. */
export function isPrivateAddress(ip: string): boolean {
  const addr = ip.replace(/^\[|\]$/g, '').replace(/%.+$/, '');
  if (net.isIPv4(addr)) {
    const [a, b, c] = addr.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0 && c === 0)
      || (a === 192 && b === 0 && c === 2) || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100)
      || (a === 203 && b === 0 && c === 113) || a >= 224;
  }
  if (net.isIPv6(addr)) {
    const lower = addr.toLowerCase();
    const mapped = /^(?:::ffff:|::)(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
    if (mapped) return isPrivateAddress(mapped[1]);
    const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
    if (hexMapped) { const hi = parseInt(hexMapped[1], 16); const lo = parseInt(hexMapped[2], 16); return isPrivateAddress(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`); }
    return lower === '::' || lower === '::1' || /^f[cd]/.test(lower) || /^fe[89ab]/.test(lower) || /^ff/.test(lower) || /^2001:db8/.test(lower) || /^64:ff9b:/.test(lower);
  }
  return true; // not an address at all: refuse
}

export type Resolver = (host: string) => Promise<string[]>;
const systemResolver: Resolver = async (host) => (await dns.lookup(host, { all: true })).map((a) => a.address);

/** Throws unless every address behind the URL's host is public. */
export async function assertPublicUrl(url: string, resolve: Resolver = systemResolver): Promise<void> {
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  const addrs = net.isIP(host) ? [host] : await resolve(host).catch(() => { throw new Error(`Refusing to scan ${host}: the name could not be resolved.`); });
  if (!addrs.length || addrs.some(isPrivateAddress)) {
    throw new Error(`Refusing to scan ${host}: it resolves to a private, loopback or link-local address (blockPrivateNetworks is on).`);
  }
}

/** Aborts every browser request, redirects included, that would reach a non-public address. */
export async function installNetworkGuard(context: BrowserContext, resolve: Resolver = systemResolver): Promise<{ blocked: string[] }> {
  const verdicts = new Map<string, Promise<boolean>>();
  const blocked: string[] = [];
  await context.route('**/*', async (route) => {
    const url = route.request().url();
    let host: string;
    try { host = new URL(url).hostname; } catch { return void route.fallback(); }
    if (!/^https?:|^wss?:/i.test(url)) return void route.fallback();
    let ok = verdicts.get(host);
    if (!ok) { ok = assertPublicUrl(url, resolve).then(() => true, () => false); verdicts.set(host, ok); }
    if (await ok) return void route.fallback();
    if (blocked.length < 50) blocked.push(host);
    await route.abort('blockedbyclient').catch(() => {});
  });
  return { blocked };
}
