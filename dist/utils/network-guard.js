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
exports.isPrivateAddress = isPrivateAddress;
exports.assertPublicUrl = assertPublicUrl;
exports.installNetworkGuard = installNetworkGuard;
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
const dns = __importStar(require("node:dns/promises"));
const net = __importStar(require("node:net"));
/** True for any address that is not a routable public unicast address. */
function isPrivateAddress(ip) {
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
        if (mapped)
            return isPrivateAddress(mapped[1]);
        const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
        if (hexMapped) {
            const hi = parseInt(hexMapped[1], 16);
            const lo = parseInt(hexMapped[2], 16);
            return isPrivateAddress(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
        }
        return lower === '::' || lower === '::1' || /^f[cd]/.test(lower) || /^fe[89ab]/.test(lower) || /^ff/.test(lower) || /^2001:db8/.test(lower) || /^64:ff9b:/.test(lower);
    }
    return true; // not an address at all: refuse
}
const systemResolver = async (host) => (await dns.lookup(host, { all: true })).map((a) => a.address);
/** Throws unless every address behind the URL's host is public. */
async function assertPublicUrl(url, resolve = systemResolver) {
    const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
    const addrs = net.isIP(host) ? [host] : await resolve(host).catch(() => { throw new Error(`Refusing to scan ${host}: the name could not be resolved.`); });
    if (!addrs.length || addrs.some(isPrivateAddress)) {
        throw new Error(`Refusing to scan ${host}: it resolves to a private, loopback or link-local address (blockPrivateNetworks is on).`);
    }
}
/** Aborts every browser request, redirects included, that would reach a non-public address. */
async function installNetworkGuard(context, resolve = systemResolver) {
    const verdicts = new Map();
    const blocked = [];
    await context.route('**/*', async (route) => {
        const url = route.request().url();
        let host;
        try {
            host = new URL(url).hostname;
        }
        catch {
            return void route.fallback();
        }
        if (!/^https?:|^wss?:/i.test(url))
            return void route.fallback();
        let ok = verdicts.get(host);
        if (!ok) {
            ok = assertPublicUrl(url, resolve).then(() => true, () => false);
            verdicts.set(host, ok);
        }
        if (await ok)
            return void route.fallback();
        if (blocked.length < 50)
            blocked.push(host);
        await route.abort('blockedbyclient').catch(() => { });
    });
    return { blocked };
}
