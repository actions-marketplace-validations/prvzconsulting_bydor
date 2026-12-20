/** Exact scheme + host + port comparison. `origin` is a `URL.origin` value. */
export function isSameOrigin(url: string, origin: string): boolean {
  try {
    return new URL(url).origin === origin;
  } catch {
    return false;
  }
}

/** The site's own hosts: the hostname (ignoring `www.`) and its subdomains. */
export function isFirstParty(url: string, siteUrl: string): boolean {
  try {
    const host = (u: string) => new URL(u).hostname.replace(/^www\./, '');
    const site = host(siteUrl);
    return host(url) === site || host(url).endsWith(`.${site}`);
  } catch {
    return false;
  }
}

/** The URL's host is one of `domains` or a subdomain of one. */
export function onDomain(url: string, domains: readonly string[]): boolean {
  try {
    const host = new URL(url).hostname;
    return domains.some((d) => host === d || host.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

/** localhost and loopback addresses, where plain HTTP is expected. */
export function isLoopback(url: string): boolean {
  try {
    return /^(?:(?:.+\.)?localhost|127(?:\.\d+){3}|\[::1\])$/.test(new URL(url).hostname);
  } catch {
    return false;
  }
}
