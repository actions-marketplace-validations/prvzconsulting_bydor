"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CHECK_NAMES = exports.FRAMEWORKS = exports.PERF_CHECKS = exports.COMPLIANCE_MODULES = exports.CATEGORIES = void 0;
/** Every finding category. Adding one here is all the reporters need. */
exports.CATEGORIES = {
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
};
/** Compliance modules that can be switched on or off with --compliance. */
exports.COMPLIANCE_MODULES = ['pci', 'hipaa', 'gdpr', 'a11y'];
/** What the site is built with. Named by the user: nothing is run on the strength of detection. */
/** The performance checks, each of which can be named alone as `perf-<name>`. */
exports.PERF_CHECKS = ['compression', 'caching', 'images', 'scripts', 'repeated-calls', 'dev-build'];
exports.FRAMEWORKS = ['web', 'salesforce', 'fiori', 'ai', 'hipaa', 'pci', 'gdpr', 'wcag', 'performance', ...exports.PERF_CHECKS.map((c) => `perf-${c}`)];
/** The names that switch a single check off. */
exports.CHECK_NAMES = ['secrets', 'dom-security', 'source-maps', 'libraries', 'page-data', 'payment-hygiene', 'hipaa-hygiene', 'privacy-a11y',
    'fiori-hygiene', 'salesforce-hygiene', 'ai-hygiene', 'wcag', 'layout', 'headers', 'cors', 'api-qa', 'access', 'performance'];
