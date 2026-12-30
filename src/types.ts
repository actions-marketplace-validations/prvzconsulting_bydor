import type { Page } from 'playwright';

export type Severity = 'critical' | 'warning' | 'info' | 'pass';
export type FailOn = 'critical' | 'warning' | 'none';
/** Every finding category. Adding one here is all the reporters need. */
export const CATEGORIES = {
  secrets: { group: 'Security', label: 'Secrets', summary: 'Secrets' },
  headers: { group: 'Security', label: 'Headers & exposure', summary: 'Headers/Exposure' },
  cors: { group: 'Security', label: 'CORS & API data', summary: 'CORS/API' },
  dom: { group: 'Security', label: 'DOM & XSS', summary: 'DOM/XSS' },
  api: { group: 'Security', label: 'API QA', summary: 'API QA' },
  access: { group: 'Security', label: "Other users' data", summary: 'Access' },
  layout: { group: 'QA', label: 'Layout & runtime', summary: 'Layout/Runtime' },
  pci: { group: 'Compliance', label: 'PCI-DSS checkout hygiene', summary: 'PCI-DSS' },
  hipaa: { group: 'Compliance', label: 'HIPAA portal hygiene', summary: 'HIPAA' },
  gdpr: { group: 'Compliance', label: 'GDPR & US opt-out hygiene', summary: 'GDPR' },
  a11y: { group: 'Compliance', label: 'WCAG 2.1/2.2 accessibility', summary: 'WCAG' },
  fiori: { group: 'Framework', label: 'SAP Fiori / SAPUI5 hygiene', summary: 'Fiori/UI5' },
  salesforce: { group: 'Framework', label: 'Salesforce Experience Cloud / LWC hygiene', summary: 'Salesforce' },
  ai: { group: 'Framework', label: 'AI / LLM integration hygiene', summary: 'AI/LLM' },
  performance: { group: 'Performance', label: 'Delivery & build', summary: 'Delivery' },
} as const;
export type Category = keyof typeof CATEGORIES;

/** Compliance modules that can be switched on or off with --compliance. */
export const COMPLIANCE_MODULES = ['pci', 'hipaa', 'gdpr', 'a11y'] as const;
export type ComplianceModule = (typeof COMPLIANCE_MODULES)[number];
export interface ComplianceSelection {
  /** true: every module runs and decides from the page whether it applies. false: only `modules` run, forced active. */
  auto: boolean;
  modules: readonly ComplianceModule[];
}
/** What the site is built with. Named by the user: nothing is run on the strength of detection. */
/** The performance checks, each of which can be named alone as `perf-<name>`. */
export const PERF_CHECKS = ['compression', 'caching', 'images', 'scripts', 'repeated-calls', 'dev-build'] as const;
export type PerfCheck = (typeof PERF_CHECKS)[number];
export type Framework = 'web' | 'salesforce' | 'fiori' | 'ai' | 'hipaa' | 'pci' | 'gdpr' | 'wcag' | 'performance' | `perf-${PerfCheck}`;
export const FRAMEWORKS: readonly Framework[] = ['web', 'salesforce', 'fiori', 'ai', 'hipaa', 'pci', 'gdpr', 'wcag', 'performance', ...PERF_CHECKS.map((c): Framework => `perf-${c}`)];
/** The names that switch a single check off. */
export const CHECK_NAMES = ['secrets', 'dom-security', 'source-maps', 'libraries', 'page-data', 'payment-hygiene', 'hipaa-hygiene', 'privacy-a11y',
  'fiori-hygiene', 'salesforce-hygiene', 'ai-hygiene', 'wcag', 'layout', 'headers', 'cors', 'api-qa', 'access', 'performance'] as const;

/** What the scanner learned about LLM / AI traffic on a page. */
export interface AiState {
  detected: boolean;
  /** Independent signals: a known endpoint, a provider host, an SSE or WebSocket stream, a key in storage. */
  signals: string[];
  /** No AI request was still unanswered when the wait ended. */
  settled: boolean;
  waitedMs: number;
  /** Storage entries that hold a provider-shaped key or token: where and what kind, never the value. */
  storage?: { store: 'localStorage' | 'sessionStorage'; name: string; kind: string }[];
  /** First-party containers that show AI output and already contain script, onerror/onload handlers or javascript: links. */
  unsafeContainers?: number;
}

/** What the scanner learned about SAPUI5 on a page. Absent when the framework check never looked. */
export interface Ui5State {
  detected: boolean;
  version?: string;
  /** The busy indicators cleared (or UI5 was not busy) within the time limit. */
  settled: boolean;
  waitedMs: number;
  /** Which independent signals identified UI5, such as `sap.ui.getCore()` or `data-sap-ui-*`. */
  signals?: string[];
  /** `sap.ushell.Container` is present: this is a Fiori Launchpad shell. */
  shell?: boolean;
  /** OData requests still unanswered when the wait ended. */
  pendingOData?: number;
  /** Absolute URL of the sap-ui-core.js bootstrap script, if the page has one. */
  coreSrc?: string;
  /** Why UI5 is running in debug mode, in words (empty or absent: not in debug mode). */
  debug?: string[];
  /** Component preload is switched off (`sap-ui-xx-componentPreload=off`). */
  preloadOff?: boolean;
}

/** What the scanner learned about Salesforce Experience Cloud / Lightning on a page. */
export interface SalesforceState {
  detected: boolean;
  /** aura: Aura-based site; lwr: Lightning Web Runtime site; lightning: Lightning Experience app. */
  surface?: 'aura' | 'lwr' | 'lightning';
  /** Site path prefix such as `/support` (no trailing slash), or empty. */
  prefix: string;
  /** Spinners cleared (or none were showing) within the time limit. */
  settled: boolean;
  waitedMs: number;
}

/** One place a problem was seen: an element, a request, a message. */
export interface FindingItem {
  what: string;
  /** Page URLs it was seen on. A check leaves this out; merging fills it from the finding's routes. */
  pages?: string[];
}

export type BaselineState = 'still-present' | 'not-found' | 'not-rechecked';

/** What a comparison with a baseline found. */
export interface BaselineSummary {
  savedAt: string;
  /** Bydor version that saved the file, and this one when it differs. */
  bydor: string;
  currentBydor?: string;
  /** Critical and warning findings. */
  new: number;
  known: number;
  /** Set when this run and the baseline did not load the same pages: how many are only in one of them. */
  pagesDiffer?: { added: number; missing: number };
  /** What became of the places the baseline lists. */
  entries: { rule: string; severity: 'critical' | 'warning'; state: BaselineState; places: number; pages: string[] }[];
  /** A person's statement that they fixed things. Printed only against places Bydor did not recheck. */
  confirmed?: { by: string; date: string };
}

export interface Finding {
  /** Name of the check that produced it. */
  check?: string;
  /** Set when a baseline was compared: known findings do not fail the gate. */
  baseline?: 'new' | 'known';
  /** The places that made a finding new. */
  newPlaces?: string[];
  /** The places behind `detail`, one by one, when there can be several. */
  items?: FindingItem[];
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
  /** URL / viewport the finding relates to; used by ignorePatterns. */
  location?: string;
  /** Page URL(s) the finding occurred on. */
  routes?: string[];
}

export interface BydorConfig {
  ignoreRules: string[];
  ignorePatterns: string[];
}

export interface CapturedResponse {
  url: string;
  method: string;
  status: number;
  resourceType: string;
  contentType: string;
  /** lower-cased header name -> value */
  headers: Record<string, string>;
  setCookies: string[];
  /** Body size as sent over the network, compressed if it was. Absent when the browser could not say. */
  transferBytes?: number;
  requestHeaders: Record<string, string>;
  body?: string;
  /** The request's own body (truncated), kept only for POST/PUT/PATCH to JSON-ish endpoints. */
  requestBody?: string;
  viewport: string;
}

export interface CapturedRequest {
  url: string;
  method: string;
  resourceType: string;
  /** true for the top-level navigation to the URL the operator asked us to scan. */
  isTarget: boolean;
  responded: boolean;
  failure?: string;
}

export interface Visit {
  /** Page URL this visit loaded (redacted). */
  route: string;
  /** Where the navigation ended up. Not redacted: never put it in a finding as is. */
  url: string;
  /** False for pages reached by crawling. */
  isEntry: boolean;
  name: 'desktop' | 'mobile';
  width: number;
  height: number;
  page: Page;
  mainStatus: number;
  mainHeaders: Record<string, string>;
  mainSetCookies: string[];
  resources: CapturedResponse[];
  requests: CapturedRequest[];
  consoleMessages: { type: string; text: string; fromBrowser?: boolean }[];
  /** Script-readable (non-HttpOnly) cookies present after load; used to spot cookie dumps. */
  cookies: { name: string; value: string }[];
  consoleErrors: string[];
  pageErrors: string[];
  /** Set by the scanner after load, before any check runs. */
  ui5?: Ui5State;
  salesforce?: SalesforceState;
  ai?: AiState;
  /** Ad and analytics trackers seen when the entry page was loaded again with Global Privacy Control. Absent: not tried. */
  gpcTrackers?: string[];
  /** WebSocket URLs the page opened. */
  webSockets?: string[];
}

export interface ProbeResult {
  url: string;
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface ProbeOptions {
  /** Drop credential headers. Basic auth is kept (it often guards a whole staging site) unless dropBasic. */
  anonymous?: boolean;
  dropBasic?: boolean;
  /** Sends this query as a GraphQL POST. The only non-GET request a probe can make. */
  graphqlQuery?: string;
}

export interface ScanContext {
  targetUrl: string;
  origin: string;
  visits: Visit[];
  /** All captured responses across viewports, de-duplicated by method+url. */
  resources(): CapturedResponse[];
  /** Same-origin only GET probe (sends extra headers/auth). Returns null on network error. */
  probe(pathOrUrl: string, headers?: Record<string, string>, options?: ProbeOptions): Promise<ProbeResult | null>;
  /** True when extra headers or basic auth carry credentials worth probing with. */
  hasCredentials: boolean;
  /** The browser was signed in with --auth-state or form login. */
  authenticated: boolean;
  /** --compliance selection. Absent means auto. */
  compliance?: ComplianceSelection;
  /** --framework selection. */
  frameworks: Framework[];
  /** Parsed --openapi document, if one was supplied. */
  openapi?: import('./checks/api-qa').ApiSpec;
}

export type Check = (ctx: ScanContext) => Promise<Finding[]>;

/** Buttons and forms one page showed, which were not clicked or sent. */
export interface UntestedPage { page: string; buttons: string[]; forms: string[] }

export interface ScanResult {
  notClicked?: UntestedPage[];
  /** How a crawl chose its pages, printed in the reports. */
  pageSelection?: string;
  /** The browser was signed in (saved session or form login). Printed in the reports. */
  signedIn?: boolean;
  /** Only performance was asked for: no security, layout or compliance check ran. */
  performanceOnly?: boolean;
  /** Which performance checks ran, in words. Printed in the reports. */
  performanceChecked?: string;
  targetUrl: string;
  /** Page URLs that were scanned, entry first. */
  pages: string[];
  findings: Finding[];
  ignoredCount: number;
  durationMs: number;
  /** Names of the checks that ran to the end. */
  checksRun?: string[];
  /** Findings hidden by the allowlist, so a baseline comparison never calls them gone. */
  suppressed?: Finding[];
  baseline?: BaselineSummary;
  /** Screen sizes scanned. Absent means both. */
  screens?: ('desktop' | 'mobile')[];
}
