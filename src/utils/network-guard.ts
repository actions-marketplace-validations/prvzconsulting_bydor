/**
 * SSRF guard for scans started on behalf of someone else (a web UI). With `blockPrivateNetworks`, the scan target and every
 * connection made during the scan must go to a public address: no loopback, private, link-local (cloud metadata services
 * live there), carrier-grade NAT or reserved ranges. Off by default, because local fixtures and staging servers on a private
 * network are what the CLI is usually pointed at.
 *
 * The check is made where the connection is made. The browser is sent through a local proxy, which sees every redirect hop
 * and WebSocket, and Bydor's own GETs use `guardedFetch`. Both connect to the very address that was checked, so a name that
 * answers differently the second time (DNS rebinding) gains nothing. WebRTC is kept off UDP by `GUARD_BROWSER_ARGS`.
 */
import * as dns from 'node:dns/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import type { Duplex } from 'node:stream';
import * as zlib from 'node:zlib';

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
    // Only global unicast (2000::/3) is public, less documentation, Teredo and 6to4, which can carry a private IPv4.
    return !/^[23][0-9a-f]{3}:/.test(lower) || /^2001:(?:db8|0{0,4}):/.test(lower) || /^2002:/.test(lower);
  }
  return true; // not an address at all: refuse
}

export type Resolver = (host: string) => Promise<string[]>;
const systemResolver: Resolver = async (host) => (await dns.lookup(host, { all: true })).map((a) => a.address);

export interface GuardOptions {
  resolve?: Resolver;
  /** Tests only: where to connect for an address that has already passed the check. */
  dial?: (address: string) => string;
}

const bare = (host: string): string => host.replace(/^\[|\]$/g, '');

/** The addresses behind a host, or a refusal if any of them is not public. */
async function publicAddresses(hostname: string, resolve: Resolver): Promise<string[]> {
  const host = bare(hostname);
  const addrs = net.isIP(host) ? [host] : await resolve(host).catch(() => { throw new Error(`Refusing to scan ${host}: the name could not be resolved.`); });
  if (!addrs.length || addrs.some(isPrivateAddress)) {
    throw new Error(`Refusing to scan ${host}: it resolves to a private, loopback or link-local address (blockPrivateNetworks is on).`);
  }
  return addrs;
}

/** Throws unless every address behind the URL's host is public. */
export async function assertPublicUrl(url: string, resolve: Resolver = systemResolver): Promise<void> {
  await publicAddresses(new URL(url).hostname, resolve);
}

/** Checks a host and returns how to connect to it: by the address that was checked, never by a second DNS answer. */
async function checkedTarget(hostname: string, { resolve = systemResolver, dial = (a: string) => a }: GuardOptions): Promise<{ host: string; lookup: net.LookupFunction }> {
  const addresses = (await publicAddresses(hostname, resolve)).map(dial).map((address) => ({ address, family: net.isIP(address) }));
  const literal = net.isIP(bare(hostname));
  return {
    // A literal address is connected to without a lookup, so it has to be dialled here.
    host: literal ? addresses[0].address : bare(hostname),
    lookup: (_host, options, callback) => {
      if (options.all) callback(null, addresses);
      else callback(null, addresses[0].address, addresses[0].family);
    },
  };
}

/** Chromium flags that stop WebRTC from opening UDP connections around the proxy. */
export const GUARD_BROWSER_ARGS = ['--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--webrtc-ip-handling-policy=disable_non_proxied_udp'];

export interface NetworkGuard {
  /** Proxy address to give the browser context. */
  server: string;
  /** Hosts that were refused. */
  blocked: string[];
  close(): Promise<void>;
}

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'transfer-encoding', 'upgrade']);

/** Raw header list without the headers that belong to one connection only, keeping order, case and repeats. */
function endToEnd(raw: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < raw.length; i += 2) if (!HOP_BY_HOP.has(raw[i].toLowerCase())) out.push(raw[i], raw[i + 1]);
  return out;
}

/**
 * Starts a proxy on the loopback interface that forwards only to public addresses. HTTPS and WebSockets arrive as CONNECT
 * tunnels and are passed through untouched; plain HTTP is forwarded. A refused or failed connection is closed without an
 * answer, so the browser records a failed request rather than a page.
 */
export async function startNetworkGuard(options: GuardOptions = {}): Promise<NetworkGuard> {
  const blocked: string[] = [];
  const sockets = new Set<Duplex>();
  const track = (s: Duplex): void => {
    sockets.add(s);
    s.on('error', () => s.destroy());
    s.once('close', () => sockets.delete(s));
  };
  const target = (hostname: string) => checkedTarget(hostname, options).catch((e: Error) => {
    if (blocked.length < 50 && !blocked.includes(bare(hostname))) blocked.push(bare(hostname));
    throw e;
  });

  const server = http.createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '');
      if (url.protocol !== 'http:') throw new Error('unsupported');
      const { host, lookup } = await target(url.hostname);
      const upstream = http.request(
        { host, lookup, port: url.port || 80, method: req.method, path: url.pathname + url.search, headers: endToEnd(req.rawHeaders) as unknown as http.OutgoingHttpHeaders, agent: false },
        (up) => {
          res.writeHead(up.statusCode ?? 502, up.statusMessage, endToEnd(up.rawHeaders) as unknown as http.OutgoingHttpHeaders);
          up.on('error', () => res.destroy());
          up.pipe(res);
        });
      upstream.on('socket', track);
      upstream.on('error', () => res.destroy());
      res.on('close', () => upstream.destroy());
      req.pipe(upstream);
    })().catch(() => req.socket.destroy());
  });

  server.on('connect', (req: http.IncomingMessage, client: Duplex, head: Buffer) => {
    track(client);
    void (async () => {
      const url = new URL(`http://${req.url}`);
      const { host, lookup } = await target(url.hostname);
      if (client.destroyed) return;
      const upstream = net.connect({ host, lookup, port: Number(url.port || 80) }, () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      });
      track(upstream);
      upstream.once('close', () => client.destroy());
      client.once('close', () => upstream.destroy());
    })().catch(() => client.destroy());
  });
  // Chromium tunnels WebSockets through CONNECT; anything else asking to upgrade is dropped.
  server.on('upgrade', (_req, socket: Duplex) => socket.destroy());
  server.on('connection', track);

  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  return {
    server: `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`,
    blocked,
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); for (const s of sockets) s.destroy(); }),
  };
}

const DECODERS: Record<string, () => NodeJS.ReadWriteStream> = { gzip: zlib.createGunzip, deflate: zlib.createInflate, br: zlib.createBrotliDecompress };

/** `fetch` for GET/POST that checks the address of every connection, redirects included. */
export function guardedFetch(options: GuardOptions = {}): typeof fetch {
  const send = async (url: URL, init: RequestInit, hops: number): Promise<Response> => {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('Only http and https can be fetched.');
    const { host, lookup } = await checkedTarget(url.hostname, options);
    const headers: Record<string, string> = { accept: '*/*', 'accept-encoding': 'identity', 'user-agent': 'node', host: url.host };
    new Headers(init.headers).forEach((value, name) => { headers[name] = value; });
    const res = await new Promise<http.IncomingMessage>((resolve, reject) => {
      const lib = url.protocol === 'https:' ? https : http;
      const req = lib.request({
        host, lookup, port: url.port || (url.protocol === 'https:' ? 443 : 80), path: url.pathname + url.search,
        method: init.method ?? 'GET', headers, agent: false, signal: init.signal ?? undefined,
        // The certificate is checked against the name, also when a literal or test address was dialled.
        ...(url.protocol === 'https:' && !net.isIP(bare(url.hostname)) ? { servername: url.hostname } : {}),
      }, resolve);
      req.on('error', reject);
      req.end(typeof init.body === 'string' ? init.body : undefined);
    });
    const status = res.statusCode ?? 0;
    if (init.redirect !== 'manual' && status >= 300 && status < 400 && res.headers.location) {
      res.destroy();
      if (hops >= 5) throw new Error('Too many redirects.');
      return send(new URL(res.headers.location, url), init, hops + 1);
    }
    const out = new Headers();
    for (let i = 0; i < res.rawHeaders.length; i += 2) out.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
    const decode = DECODERS[res.headers['content-encoding'] ?? '']?.();
    if (decode) res.on('error', () => res.destroy()).pipe(decode);
    const source = (decode ?? res) as AsyncIterable<Buffer>;
    let body: ReadableStream<Uint8Array> | null = null;
    if (status === 204 || status === 205 || status === 304) res.destroy();
    else {
      const chunks = source[Symbol.asyncIterator]();
      body = new ReadableStream<Uint8Array>({
        async pull(controller) {
          const { done, value } = await chunks.next();
          if (done) controller.close();
          else controller.enqueue(value);
        },
        cancel() { res.destroy(); },
      });
    }
    return new Response(body, { status, headers: out });
  };
  return ((input: string | URL, init: RequestInit = {}) => send(new URL(input), init, 0)) as typeof fetch;
}
