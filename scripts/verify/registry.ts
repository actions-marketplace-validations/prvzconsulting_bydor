/**
 * Every finding ID Bydor can emit and every named feature, in one place. `verify:coverage` checks it two ways:
 *   1. src/ must not emit an ID missing here (so a new detector cannot ship without being listed), and
 *   2. every ID and feature here must be proven by at least one passing assertion in verify:core, :salesforce or :fiori.
 * Dynamic IDs (per viewport) are expanded. `EXEMPT` holds the few IDs that cannot be reproduced on a local harness, with why.
 */
const both = (prefix: string, names: string[]) => names.flatMap((n) => ['desktop', 'mobile'].map((v) => `${prefix}/${n}-${v}`));
const group = (prefix: string, names: string[]) => names.map((n) => `${prefix}/${n}`);

export const FINDING_IDS: string[] = [
  ...group('headers', ['csp-missing', 'hsts-missing', 'hsts-weak', 'xfo-missing', 'xcto-missing', 'referrer-policy-missing', 'cookie-flags', 'exposed-env', 'exposed-git', 'exposed-swagger', 'exposed-openapi', 'exposed-sourcemap', 'private-data-in-page', 'ok']),
  ...group('cors', ['wildcard-credentials', 'reflected-origin-credentials', 'unauth-secrets', 'unauth-pii', 'ok', 'none', 'unreachable']),
  ...group('dom', ['url-to-sink', 'untrusted-script-or-iframe', 'insecure-postmessage', 'javascript-href', 'vulnerable-library', 'ok', 'not-analyzed']),
  ...group('secrets', ['stripe-secret-key', 'aws-access-key', 'github-token', 'anthropic-key', 'openai-key', 'database-uri', 'private-key', 'supabase-service-role', 'huggingface-token', 'replicate-token', 'groq-key', 'xai-key', 'slack-token', 'slack-webhook', 'sendgrid-key', 'gitlab-token', 'npm-token', 'shopify-token', 'supabase-secret-key', 'twilio-api-key', 'google-oauth-secret', 'mailgun-key', 'possible-secret', 'url-query-leak', 'console-leak', 'none']),
  ...group('access', ['other-user-data', 'ok', 'not-tested']),
  ...group('api', ['cache-or-nosniff', 'graphql-introspection', 'not-tested', 'ok', 'sensitive-field-leak', 'spec-mismatch', 'unauth-endpoint']),
  ...both('layout', ['overflow', 'obscured', 'broken-images', 'http-5xx', 'console-errors', 'ok', 'unmeasured']),
  ...group('layout', ['access-refused', 'main-status', 'broken-link', 'page-unreachable']),
  ...group('a11y', ['wcag-violation', 'not-analyzed', 'ok']),
  ...group('payment', ['insecure-checkout', 'raw-card-input', 'checkout-csp-or-sri', 'not-analyzed', 'ok']),
  ...group('hipaa', ['phi-in-url-or-console', 'third-party-tracker', 'cacheable-portal-page', 'ok']),
  ...group('gdpr', ['pre-consent-tracker', 'tracker-despite-gpc', 'ok']),
  'scan/failed', 'scan/framework-not-named', 'scan/checks-off', 'scan/performance-only',
  ...group('perf', ['compression', 'caching', 'images', 'scripts', 'repeated-calls', 'dev-build', 'ok']),
  ...group('ai', ['endpoint-inventory', 'key-in-request', 'key-in-storage', 'key-in-bundle', 'open-proxy', 'prompt-or-tools-exposed', 'verbose-provider-error', 'unsafe-html-render', 'not-settled', 'ok']),
  ...group('fiori', ['unsafe-html-control', 'odata-csrf-or-exposure', 'odata-batch-error', 'odata-anonymous-data', 'odata-verbose-error', 'csrf-weak', 'debug-mode', 'outdated-ui5',
    'session-cache-hygiene', 'session-cookie-flags', 'icon-button-no-label', 'table-no-label', 'stuck-blocklayer', 'not-settled', 'ok']),
  ...group('salesforce', ['apex-controller-exposure', 'self-registration-link', 'public-record-surface', 'guest-record-payload', 'verbose-error', 'debug-mode', 'csp-weak',
    'session-cache-hygiene', 'id-leak-to-third-party', 'not-settled', 'ok']),
];

export const FEATURES: string[] = [
  'feature:read-only', 'feature:redaction', 'feature:phi-masking', 'feature:pan-masking', 'feature:public-key-allowlist',
  'feature:crawl', 'feature:compliance-flag', 'feature:framework-flag', 'feature:auth-login', 'feature:auth-login-error', 'feature:auth-state',
  'feature:stalled-request-guard', 'feature:ui5-detection', 'feature:ui5-readiness', 'feature:salesforce-settle',
  'feature:report-markdown', 'feature:report-html', 'feature:report-pdf', 'feature:report-json', 'feature:webhooks',
  'feature:cli', 'feature:cli-output', 'feature:cli-html', 'feature:cli-pdf', 'feature:cli-help', 'feature:cli-validation', 'feature:cli-headers', 'feature:cli-basic-auth',
  'feature:exit-code', 'feature:fail-on', 'feature:config-allowlist',
  'feature:ai-detection', 'feature:ai-stream-guard', 'feature:scan-report', 'feature:ssrf-guard', 'feature:fast-mode', 'feature:cli-report-json', 'feature:session-state-timeout', 'feature:performance-only', 'feature:baseline', 'feature:two-accounts', 'feature:not-clicked', 'feature:page-list',
];

/** IDs that need something a local harness cannot provide. Each is still unit-tested in `npm test`. */
export const EXEMPT: Record<string, string> = {};

/** Finding-ID-shaped strings in src/ that are not findings (e.g. file paths in comments). */
export const NOT_FINDINGS = new Set<string>(['text/html', 'text/plain', 'application/json', 'image/gif', 'text/javascript', 'salesforce/aura-dom', 'salesforce/aura-markup', 'salesforce/aura-traffic', 'salesforce/lightning-markup', 'salesforce/lwc-dom', 'salesforce/lwr-dom', 'salesforce/lwr-markup', 'salesforce/lwr-traffic']);

/** Maps a source file to the finding-ID prefix its bare `add('name', …)` calls use. */
export const ADD_PREFIX: Record<string, string> = {
  'src/checks/headers.ts': 'headers', 'src/checks/payment-hygiene.ts': 'payment', 'src/checks/hipaa-hygiene.ts': 'hipaa',
  'src/checks/fiori-hygiene.ts': 'fiori', 'src/checks/salesforce-hygiene.ts': 'salesforce', 'src/checks/ai-hygiene.ts': 'ai',
};
