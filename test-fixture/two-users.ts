// A demo app with two ordinary users, for the two-account check. Intentionally leaky. DO NOT deploy.
// Leaks:  /api/orders/:id (no owner check), /api/notes/:id (no owner check, nothing personal), /profile/:id (server-rendered).
// Safe:   /api/invoices/:id (owner checked), /api/products/:id (shared: both users' pages ask), /api/articles/:id and /api/shops/:id (public).
import * as http from 'node:http';

export interface TwoUsersOptions {
  /** Every record address checks its owner. */
  fixed?: boolean;
  /** The pages sign their API calls with a bearer token instead of the cookie. */
  bearer?: boolean;
}

const PEOPLE: Record<string, { id: number; email: string; orders: number; invoice: number; note: number }> = {
  'session-alice-0001': { id: 11, email: 'alice@example.test', orders: 101, invoice: 301, note: 401 },
  'session-bob-0002': { id: 22, email: 'bob@example.test', orders: 202, invoice: 302, note: 402 },
};
const byId = (key: 'id' | 'orders' | 'invoice' | 'note', value: number) => Object.values(PEOPLE).find((p) => p[key] === value);

export function twoUsersServer(options: TwoUsersOptions = {}): http.Server {
  return http.createServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0];
    const bearer = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1];
    const cookie = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    const me = PEOPLE[(options.bearer ? bearer : cookie) ?? ''];
    const pageUser = PEOPLE[cookie ?? ''];
    const send = (status: number, type: string, body: string) => { res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
    const json = (status: number, body: unknown) => send(status, 'application/json', JSON.stringify(body));
    const id = Number(/\/(\d+)$/.exec(path)?.[1]);

    if (path === '/api/articles/7') return json(200, { id: 7, title: 'Public article about our opening hours' });
    // Public, and each user's page asks only for their own, so only the signed-out retry tells it apart from a leak.
    if (path.startsWith('/api/shops/')) return json(200, { id, name: 'A public shop front', contact: `shop${id}@example.test` });
    if (path.startsWith('/api/')) {
      if (!me) return json(401, { error: 'sign in' });
      if (path === '/api/me') return json(200, { id: me.id, email: me.email });
      const owned = (key: 'orders' | 'invoice' | 'note', check: boolean, body: (p: typeof me) => unknown) => {
        const owner = byId(key, id);
        if (!owner) return json(404, {});
        return check && owner !== me ? json(403, { error: 'not yours' }) : json(200, body(owner));
      };
      if (path.startsWith('/api/orders/')) return owned('orders', !!options.fixed, (p) => ({ id, total: p.orders * 3, email: p.email }));
      if (path.startsWith('/api/notes/')) return owned('note', !!options.fixed, (p) => ({ id, text: `Private reminder number ${p.note * 7}` }));
      if (path.startsWith('/api/invoices/')) return owned('invoice', true, (p) => ({ id, email: p.email, due: p.invoice }));
      if (path === '/api/products/55') return json(200, { id: 55, name: 'Shared catalogue product', stock: 4 });
      return json(404, {});
    }
    if (path.startsWith('/profile/')) {
      const owner = byId('id', id);
      if (!pageUser) return send(401, 'text/html', '<p>Sign in</p>');
      if (!owner || (options.fixed && owner !== pageUser)) return send(403, 'text/html', '<p>Not yours</p>');
      return send(200, 'text/html', `<!doctype html><title>Profile</title><h1>Profile</h1><p>${owner.email}</p>`);
    }
    if (path !== '/') return send(404, 'text/plain', 'Not found');
    if (!pageUser) return send(200, 'text/html', '<!doctype html><title>Demo</title><p>Welcome, please sign in.</p>');
    const calls = ['/api/me', `/api/orders/${pageUser.orders}`, `/api/invoices/${pageUser.invoice}`, `/api/notes/${pageUser.note}`, '/api/products/55', '/api/articles/7', `/api/shops/${pageUser.id}`];
    const headers = options.bearer ? "{ authorization: 'Bearer ' + localStorage.getItem('token') }" : '{}';
    send(200, 'text/html', `<!doctype html><html lang="en"><title>Demo</title><h1>My account</h1><a href="/profile/${pageUser.id}">My profile</a>
<script>${JSON.stringify(calls)}.forEach((u) => fetch(u, { headers: ${headers} }).then((r) => r.json()));</script></html>`);
  });
}

/** A saved session for one of the two users, as Playwright writes it. */
export function session(who: 'alice' | 'bob', origin: string) {
  const token = who === 'alice' ? 'session-alice-0001' : 'session-bob-0002';
  return {
    cookies: [{ name: 'sid', value: token, domain: new URL(origin).hostname, path: '/', expires: -1, httpOnly: true, secure: false, sameSite: 'Lax' as const }],
    origins: [{ origin, localStorage: [{ name: 'token', value: token }] }],
  };
}
