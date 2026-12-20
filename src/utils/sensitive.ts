/** The one definition of which JSON fields count as secret or personal data. Names are reported, never values. */

// Keys are compared lower-cased with `_` and `-` removed.
const SECRET_KEY = /^(?:password|passwd|pwd|passwordhash|secret|clientsecret|privatekey|resettoken|ssn|apikey)$/;
/** Normal in a response to a signed-in caller, so only a leak when handed to anyone. */
const TOKEN_KEY = /^(?:accesstoken|refreshtoken)$/;
const PII_KEY = /^(?:email|phone|phonenumber|ssn|dob|dateofbirth|address|creditcard|cardnumber)$/;
/** Tokens that guest and search features hand to every visitor by design... */
const GUEST_KEY = /^(?:accesstoken|apikey)$/;
/** ...when the route says that is what it is. */
const GUEST_PATH = /(?:^|[/_-])(?:guest|anonymous|anon|public|search|storefront|autocomplete)(?:[/_.-]|$)/i;
// Masked values, and values that are public by design (same allowances as the secrets check).
const HARMLESS_VALUE = /^(?:[*•x.\-_\s#]+|\[?(?:redacted|hidden|filtered|masked)\]?|AIza[\w-]+|pk_(?:live|test)_\w+|pk\.eyJ[\w.-]+|(?:pi|seti)_\w+_secret_\w+)$/i;

const normalizeKey = (k: string) => k.replace(/[_-]/g, '').toLowerCase();

/** Visits every key/value pair, however deeply nested (bounded for hostile input). */
function walk(value: unknown, visit: (key: string, value: unknown) => void, depth = 0, budget = { n: 20_000 }): void {
  if (depth > 12 || budget.n <= 0 || !value || typeof value !== 'object') return;
  for (const [k, v] of Object.entries(value)) {
    budget.n--;
    if (!Array.isArray(value)) visit(k, v);
    walk(v, visit, depth + 1, budget);
  }
}

export interface SensitiveOptions {
  /** The response was served to a request without credentials. */
  anonymous?: boolean;
  /** URL path of the endpoint, used to recognise guest and search tokens. */
  path?: string;
}

/** Names of unmasked secret fields. */
export function sensitiveFields(json: unknown, options: SensitiveOptions = {}): string[] {
  const guest = !!options.anonymous && GUEST_PATH.test(options.path ?? '');
  const found = new Set<string>();
  walk(json, (key, v) => {
    const k = normalizeKey(key);
    if (!SECRET_KEY.test(k) && !(options.anonymous && TOKEN_KEY.test(k))) return;
    if (guest && GUEST_KEY.test(k)) return;
    if ((typeof v === 'string' && v.length > 0 && !HARMLESS_VALUE.test(v)) || (typeof v === 'number' && v !== 0)) found.add(key);
  });
  return [...found].sort();
}

/** Names of personal-data fields that hold a value. */
export function piiFields(json: unknown): string[] {
  const found = new Set<string>();
  walk(json, (key, v) => {
    if (PII_KEY.test(normalizeKey(key)) && ((typeof v === 'string' && v !== '') || typeof v === 'number')) found.add(key);
  });
  return [...found].sort();
}

// Clinical and patient identifiers. Their values must never appear in a report.
const PHI_KEY = /^(?:ssn|mrn|dob|dateofbirth|patientid|diagnosis|icd10|prescription|insuranceid)$/;
const PHI_PAIR = /((?:(?<![a-z0-9_])|(?<=%[0-9a-f]{2}))(?:ssn|mrn|dob|date[_-]?of[_-]?birth|patient[_-]?id|diagnosis|icd[_-]?10|prescription|insurance[_-]?id)\b(?:["']?\s*[:=]\s*["']?|%3D))(?!null\b|undefined\b|%26|\[REDACTED-PHI\])([^\s"'&,;{}()<>\]%]+(?:%(?!26)[0-9a-f]{2}[^\s"'&,;{}()<>\]%]*)*)/gi;

export const isPhiKey = (key: string): boolean => PHI_KEY.test(normalizeKey(key));

/** PHI key names that are followed by a value in free text, such as a console message. */
export const phiKeysInText = (text: string): string[] => [...new Set([...text.matchAll(PHI_PAIR)].map((m) => /^[a-z0-9_-]+/i.exec(m[1])![0]))];

/** Token that replaces a PHI value. One definition: reports, logs, PR comments and webhooks all use it. */
export const PHI_TOKEN = '[REDACTED-PHI]';

export const redactPhi = (text: string): string => text.replace(PHI_PAIR, `$1${PHI_TOKEN}`);

/** Masked evidence for PHI key/value pairs in text, such as `mrn=[REDACTED-PHI]`. Never includes the value or the text around it. */
export const phiEvidence = (text: string): string[] =>
  [...new Set([...text.matchAll(PHI_PAIR)].map((m) => `${/^[a-z0-9_-]+/i.exec(m[1])![0]}=${PHI_TOKEN}`))];
