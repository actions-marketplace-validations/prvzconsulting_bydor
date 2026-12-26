/** Finding ids the README must document. Kept next to the tests so a new id fails the docs test until it is written up. */
export const fiori = [
  'fiori/unsafe-html-control', 'fiori/odata-csrf-or-exposure', 'fiori/odata-batch-error', 'fiori/session-cache-hygiene', 'fiori/not-settled',
  'fiori/odata-anonymous-data', 'fiori/odata-verbose-error', 'fiori/csrf-weak', 'fiori/debug-mode', 'fiori/outdated-ui5',
  'fiori/session-cookie-flags', 'fiori/icon-button-no-label', 'fiori/table-no-label', 'fiori/stuck-blocklayer',
];
export const ai = [
  'ai/endpoint-inventory', 'ai/key-in-request', 'ai/key-in-storage', 'ai/key-in-bundle', 'ai/open-proxy', 'ai/prompt-or-tools-exposed',
  'ai/verbose-provider-error', 'ai/unsafe-html-render', 'ai/not-settled', 'ai/ok',
];
export const others = [
  'scan/framework-not-named', 'scan/checks-off',
  'secrets/slack-token', 'secrets/slack-webhook', 'secrets/sendgrid-key', 'secrets/gitlab-token', 'secrets/npm-token', 'secrets/shopify-token', 'secrets/supabase-secret-key', 'secrets/twilio-api-key', 'secrets/google-oauth-secret', 'secrets/mailgun-key', 'secrets/possible-secret',
  'headers/exposed-sourcemap', 'headers/private-data-in-page', 'dom/vulnerable-library', 'gdpr/tracker-despite-gpc',
  'a11y/wcag-violation',
  'payment/insecure-checkout', 'payment/raw-card-input', 'payment/checkout-csp-or-sri',
  'hipaa/third-party-tracker', 'hipaa/phi-in-url-or-console', 'hipaa/cacheable-portal-page',
  'gdpr/pre-consent-tracker',
];

export const salesforce = [
  'salesforce/apex-controller-exposure', 'salesforce/self-registration-link', 'salesforce/public-record-surface', 'salesforce/guest-record-payload',
  'salesforce/verbose-error', 'salesforce/debug-mode', 'salesforce/csp-weak', 'salesforce/session-cache-hygiene', 'salesforce/id-leak-to-third-party',
  'salesforce/not-settled',
];
