/** Same-origin route discovery for multi-page scans. Only plain GET navigations are ever made. */
import type { Page } from 'playwright';
import { withTimeout } from './utils/async';

const DOWNLOAD = /\.(?:pdf|zip|tar|gz|tgz|rar|7z|exe|msi|dmg|apk|iso|png|jpe?g|gif|webp|avif|svg|ico|bmp|mp[34]|webm|mov|avi|wav|woff2?|ttf|eot|csv|xlsx?|docx?|pptx?|txt|xml|json|rss|ics)$/i;
// Following these links could end the session or change data.
const UNSAFE_SEGMENT = /^(?:(?:log|sign)[-_]?(?:out|off)|delete|remove|unsubscribe)(?:\.\w+)?$/i;
const UNSAFE_QUERY = /(?:^|[?&])(?:action|do|cmd)=(?:(?:log|sign)[-_]?(?:out|off)|delete|remove|unsubscribe)(?:&|$)/i;

// GET routes that change a cart or start a checkout.
const UNSAFE_PATH = /\/(?:cart\/(?:add|change|update|clear)|checkout\/create)(?:\.\w+)?(?:\/|$)/i;
const TRACKING_PARAM = /^(?:utm_\w+|fbclid|gclid)$/i;
const unsafePath = (path: string) => UNSAFE_PATH.test(path) || path.split('/').some((s) => UNSAFE_SEGMENT.test(s));

/** Logout, delete and similar URLs that a read-only scan must not request. */
export const isUnsafeUrl = (u: URL): boolean => unsafePath(u.pathname) || UNSAFE_QUERY.test(u.search);

/**
 * Identity of a route: hash, trailing slash, tracking parameters and page numbers are ignored,
 * query order does not matter. A non-numeric `page` is kept, because some sites route on it.
 */
export function routeKey(url: string): string {
  const u = new URL(url);
  const path = u.pathname.replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1');
  for (const [name, value] of [...u.searchParams]) {
    if (TRACKING_PARAM.test(name) || (name.toLowerCase() === 'page' && /^\d+$/.test(value))) u.searchParams.delete(name);
  }
  u.searchParams.sort();
  const query = u.searchParams.toString();
  return `${u.origin}${path}${query ? `?${query}` : ''}`;
}

/** Returns the URL to visit (hash removed), or null if the link must not be crawled. */
export function crawlableLink(href: string, origin: string, base = origin): string | null {
  let u: URL;
  try { u = new URL(href.trim(), base); } catch { return null; }
  if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.origin !== origin || u.username || u.password) return null;
  let path = u.pathname;
  try { path = decodeURIComponent(path); } catch { /* keep the encoded form */ }
  if (DOWNLOAD.test(path) || unsafePath(path) || isUnsafeUrl(u)) return null;
  u.hash = '';
  return u.toString();
}

/** True when two URLs belong to the same site, allowing http->https and apex<->www redirects. */
export function sameSite(a: string, b: string): boolean {
  const host = (s: string) => { const u = new URL(s); return `${u.hostname.replace(/^www\./, '')}:${u.port}`; };
  return host(a) === host(b);
}

/** Breadth-first queue of routes, each offered once. */
export class Frontier {
  private readonly seen = new Set<string>();
  private readonly queue: string[] = [];

  constructor(entry: string) {
    this.seen.add(routeKey(entry));
    this.queue.push(entry);
  }

  add(hrefs: string[], origin: string): void {
    for (const href of hrefs) {
      const url = crawlableLink(href, origin);
      if (!url || this.seen.has(routeKey(url))) continue;
      this.seen.add(routeKey(url));
      this.queue.push(url);
    }
  }

  next(): string | undefined { return this.queue.shift(); }

  /** Records where a navigation actually ended up; false if that route was already covered. */
  claim(requested: string, final: string): boolean {
    const key = routeKey(final);
    if (key === routeKey(requested)) return true;
    if (this.seen.has(key)) {
      const i = this.queue.findIndex((q) => routeKey(q) === key);
      if (i < 0) return false;
      this.queue.splice(i, 1); // the redirect target is being scanned now
    }
    this.seen.add(key);
    return true;
  }
}

export async function extractLinks(page: Page): Promise<string[]> {
  return withTimeout(page.evaluate(() =>
    Array.from(document.querySelectorAll<HTMLAnchorElement>('a[href]:not([download])'))
      .map((a) => a.href)
      .filter((h) => typeof h === 'string')), 10_000);
}
