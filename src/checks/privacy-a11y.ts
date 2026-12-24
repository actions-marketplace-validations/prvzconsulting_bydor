/**
 * GDPR / ePrivacy pre-consent tracking. A technical pre-merge check, not certification.
 * Passive by design: Bydor never clicks a consent banner, so everything it sees ran before consent.
 */
import type { Check, Finding, Visit } from '../types';
import { onDomain } from '../utils/origin';

export const AD_TRACKERS: { name: string; match: (url: string) => boolean }[] = [
  { name: 'Google Analytics', match: (u) => onDomain(u, ['google-analytics.com', 'analytics.google.com']) },
  { name: 'Meta Pixel', match: (u) => onDomain(u, ['connect.facebook.net']) || (onDomain(u, ['facebook.com']) && /^\/tr\/?$/.test(new URL(u).pathname)) },
  // Tracking hosts only: an embedded or linked tiktok.com page is not a pixel.
  { name: 'TikTok Pixel', match: (u) => onDomain(u, ['analytics.tiktok.com', 'analytics-sg.tiktok.com', 'business-api.tiktok.com', 'ads.tiktok.com']) },
  { name: 'DoubleClick / Google Ads', match: (u) => onDomain(u, ['doubleclick.net', 'googleadservices.com', 'googlesyndication.com']) || (onDomain(u, ['google.com']) && new URL(u).pathname.startsWith('/pagead/')) },
  { name: 'Microsoft Clarity', match: (u) => onDomain(u, ['clarity.ms']) },
  { name: 'Hotjar', match: (u) => onDomain(u, ['hotjar.com', 'hotjar.io']) },
];

/** Non-essential tracking cookies, by exact name or documented prefix. */
export const TRACKING_COOKIE = /^(?:_fbp|_fbc|_ttp|_tt_enable_cookie|_ga|_ga_\w+|_gid|_gat\w*|_gcl_\w+|_hj\w+|_clck|_clsk|IDE|hubspotutk|ajs_anonymous_id)$/;
/** Strictly necessary or functional cookies. Never flagged, even if a tracking pattern also matches. */
export const ESSENTIAL_COOKIE = /^(?:__Host-.*|csrf.*|session.*|next-auth.*|sb-.*|cf_clearance)$/i;

export const isTrackingCookie = (name: string): boolean => TRACKING_COOKIE.test(name) && !ESSENTIAL_COOKIE.test(name);

const cookieName = (setCookie: string): string => setCookie.split(';')[0].split('=')[0].trim();

/** Names of tracking cookies a visit set, from document.cookie (script-readable) and Set-Cookie headers (any flags). */
function trackingCookies(visit: Visit): string[] {
  const names = [
    ...visit.cookies.map((c) => c.name),
    ...(visit.mainSetCookies ?? []).map(cookieName),
    ...(visit.resources ?? []).flatMap((r) => (r.setCookies ?? []).map(cookieName)),
  ];
  return names.filter(isTrackingCookie);
}

export const checkPrivacyA11y: Check = async (ctx) => {
  const forcedRun = !!ctx.compliance && !ctx.compliance.auto;
  const trackers = new Set<string>();
  const cookies = new Set<string>();

  // A signed-in scan sees the consent a user already gave, so only a forced run looks at it.
  if (!ctx.authenticated || forcedRun) {
    for (const visit of ctx.visits) {
      for (const r of visit.requests) for (const t of AD_TRACKERS) if (t.match(r.url)) trackers.add(t.name);
      for (const name of trackingCookies(visit)) cookies.add(name);
    }
  }

  const out: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], title: string, detail: string, remediation: string) =>
    out.push({ id, category: 'gdpr', severity, title, detail, remediation, location: ctx.targetUrl });

  const gpc = ctx.visits.find((v) => v.gpcTrackers)?.gpcTrackers;
  if (trackers.size || cookies.size) {
    add('gdpr/pre-consent-tracker', 'warning', 'Ad or analytics tracking runs before consent',
      [
        trackers.size ? `Requests to: ${[...trackers].sort().join(', ')}` : '',
        cookies.size ? `Cookies set: ${[...cookies].sort().join(', ')}` : '',
      ].filter(Boolean).join('; ') + '. Bydor never clicks a consent banner, so all of this happened before any consent.',
      'Load these only after the visitor opts in (consent manager or tag-manager consent triggers) and set no analytics or advertising cookies until then.');
    if (gpc?.length) {
      add('gdpr/tracker-despite-gpc', 'info', 'US privacy: trackers still ran with the opt-out signal on',
        `With Global Privacy Control ("do not sell or share my data") switched on, the page still requested: ${[...gpc].sort().join(', ')}. This is not proof that a law was broken: the signal covers selling and sharing data, and a tracker may run in a restricted mode that Bydor cannot see.`,
        'If you serve California or other US states that require it, check with whoever handles privacy that these tools stop selling or sharing data when the signal is present.');
    }
  } else if (!ctx.authenticated || forcedRun) {
    add('gdpr/ok', 'pass', 'No known trackers before consent',
      'No known ad or analytics request or tracking cookie was seen before any consent interaction. Essential cookies (session, CSRF, auth, __Host-) are not flagged.', '—');
  }
  return out;
};
