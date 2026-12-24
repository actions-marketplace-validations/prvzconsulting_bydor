/**
 * AI / LLM integration hygiene. Provider-agnostic and strictly passive: it reads the traffic, storage and markup the page
 * produced on its own. It never sends a prompt, never asks a model to reveal anything and never tests whether a key is live.
 *
 * Dormant unless the page talks to an LLM (a known endpoint or provider host, an SSE or WebSocket token stream) or holds a
 * provider-shaped key in browser storage, or `--framework ai` forces it. Keys, prompts and document text are never repeated:
 * findings name the kind of thing found and where.
 *
 * Provider keys in scripts and responses (OpenAI, Anthropic, Hugging Face, Replicate, Groq, xAI) are reported by the
 * `secrets/*` rules; this module adds the Gemini browser key (AIza…), keys in storage and in outgoing requests, and the rest.
 */
import type { CapturedResponse, Check, Finding, Framework, Visit } from '../types';
import { withTimeout } from '../utils/async';
import { isFirstParty } from '../utils/origin';
import { redactUrl } from './secrets';

export const AI_SETTLE_TIMEOUT_MS = 10_000;

// ── Provider and endpoint recognition ────────────────────────────────────────────────────────────────────────

const PROVIDER_HOSTS: [RegExp, string][] = [
  [/(?:^|\.)api\.openai\.com$/i, 'OpenAI'],
  [/(?:^|\.)api\.anthropic\.com$/i, 'Anthropic'],
  [/(?:^|\.)generativelanguage\.googleapis\.com$/i, 'Google Gemini'],
  [/(?:^|\.)aiplatform\.googleapis\.com$/i, 'Google Vertex AI'],
  [/\.openai\.azure\.com$|\.cognitiveservices\.azure\.com$|\.services\.ai\.azure\.com$/i, 'Azure OpenAI'],
  [/(?:^|\.)api\.groq\.com$/i, 'Groq'],
  [/(?:^|\.)(?:api-inference|router)\.huggingface\.co$/i, 'Hugging Face'],
  [/(?:^|\.)api\.replicate\.com$/i, 'Replicate'],
  [/(?:^|\.)api\.x\.ai$/i, 'xAI'],
  [/(?:^|\.)api\.mistral\.ai$/i, 'Mistral'],
  [/(?:^|\.)api\.cohere\.(?:com|ai)$/i, 'Cohere'],
  [/(?:^|\.)openrouter\.ai$/i, 'OpenRouter'],
  [/(?:^|\.)api\.together\.(?:xyz|ai)$/i, 'Together'],
  [/(?:^|\.)api\.deepseek\.com$/i, 'DeepSeek'],
  [/(?:^|\.)api\.perplexity\.ai$/i, 'Perplexity'],
];

const STRONG_PATHS: [RegExp, string][] = [
  [/\/openai\/deployments\/[^/]+\/(?:chat\/)?(?:completions|embeddings)/i, 'Azure OpenAI'],
  [/\/(?:v\d+\/)?chat\/completions\/?$|\/v\d+\/(?:completions|responses|embeddings)\/?$/i, 'OpenAI-compatible'],
  [/\/v1\/messages\/?$/i, 'Anthropic-compatible'],
  [/:(?:stream)?generateContent\b|:streamGenerateContent\b|:embedContent\b/i, 'Google Gemini'],
];
/** Paths that only count when the request or response also looks like an LLM exchange. */
const GENERIC_PATHS = /\/(?:api\/)?(?:chat|generate|completions?|ask|assistant|llm|ai|prompt|inference|stream)(?:\/[\w-]+)?\/?$|\/api\/(?:chat|generate)\b/i;

export interface Endpoint {
  provider: string;
  /** Redacted URL (query removed). */
  url: string;
  method: string;
  status: number;
  streaming: boolean;
  firstParty: boolean;
  /** Request carried a cookie, Authorization, API key or similar. */
  credentialed: boolean;
}

const pathOf = (url: string): string => { try { return new URL(url).pathname; } catch { return ''; } };
const hostOf = (url: string): string => { try { return new URL(url).hostname; } catch { return ''; } };

/** The provider behind a host or path, from the URL alone. */
export function providerFromUrl(url: string): string | undefined {
  const host = hostOf(url);
  for (const [re, name] of PROVIDER_HOSTS) if (re.test(host)) return name;
  const p = pathOf(url);
  for (const [re, name] of STRONG_PATHS) if (re.test(p)) return name;
  return undefined;
}

const parse = (text: string | undefined): unknown => { if (!text) return undefined; try { return JSON.parse(text); } catch { return undefined; } };

/** True when a JSON request or response body has the shape of an LLM exchange, whichever vendor's. */
export function aiShape(body: string | undefined): boolean {
  const j = parse(body) as Record<string, unknown> | undefined;
  if (!j || typeof j !== 'object') return /^\s*(?:data:|event:)[\s\S]*(?:delta|choices|content_block|candidates)/.test(body ?? '');
  const arr = (k: string) => Array.isArray(j[k]);
  if (arr('messages') && (j.messages as unknown[]).some((m) => m && typeof m === 'object' && 'role' in (m as object))) return true;
  if (arr('contents') || arr('candidates') || arr('choices') || arr('output')) return true;
  if (typeof j.prompt === 'string' && ('model' in j || 'max_tokens' in j || 'temperature' in j)) return true;
  if (typeof j.model === 'string' && ('usage' in j || 'done' in j || 'response' in j)) return true;
  if (arr('content') && (j.content as unknown[]).some((c) => c && typeof c === 'object' && 'type' in (c as object))) return true;
  const usage = j.usage as Record<string, unknown> | undefined;
  return !!usage && ('prompt_tokens' in usage || 'input_tokens' in usage || 'completion_tokens' in usage);
}

const CREDENTIAL_HEADERS = ['authorization', 'x-api-key', 'api-key', 'x-goog-api-key', 'cookie'];
const hasCredential = (r: Pick<CapturedResponse, 'requestHeaders'>): boolean => CREDENTIAL_HEADERS.some((h) => !!r.requestHeaders[h]);

/** Classifies one captured exchange, or returns null when it is not an LLM call. */
export function classify(r: CapturedResponse, origin: string): Endpoint | null {
  const sse = /event-stream/i.test(r.contentType);
  let provider = providerFromUrl(r.url);
  if (!provider && /\/api\/(?:chat|generate)\/?$/.test(pathOf(r.url)) && (aiShape(r.requestBody) || aiShape(r.body))) provider = 'Ollama-style';
  if (!provider && GENERIC_PATHS.test(pathOf(r.url)) && (aiShape(r.requestBody) || aiShape(r.body) || (sse && /POST|GET/.test(r.method)))) provider = 'unidentified LLM service';
  if (!provider) return null;
  return {
    provider, url: redactUrl(r.url).split('?')[0], method: r.method, status: r.status, streaming: sse,
    firstParty: isFirstParty(r.url, origin), credentialed: hasCredential(r),
  };
}

// ── Browser-side reads ───────────────────────────────────────────────────────────────────────────────────────

interface PageReads { storage: { store: 'localStorage' | 'sessionStorage'; name: string; kind: string }[]; unsafe: number }

/** Runs in the page. Reads storage and AI-output containers; returns kinds and counts, never a value. */
function readAiPage(): PageReads {
  const kinds: [RegExp, string][] = [
    [/^sk-ant-[\w-]{20,}$/, 'Anthropic key'], [/^sk-(?:proj-|svcacct-|admin-)?[\w-]{20,}$/, 'OpenAI-style key'], [/^AIza[\w-]{35}$/, 'Google API key'],
    [/^hf_[A-Za-z0-9]{30,}$/, 'Hugging Face token'], [/^r8_[A-Za-z0-9]{30,}$/, 'Replicate token'], [/^gsk_[A-Za-z0-9]{40,}$/, 'Groq key'], [/^xai-[A-Za-z0-9]{40,}$/, 'xAI key'],
  ];
  const keyName = /(?:api[_-]?key|apikey|openai|anthropic|gemini|bearer|auth[_-]?token|access[_-]?token|llm[_-]?key|secret)/i;
  const kindOf = (name: string, value: string, depth = 0): string => {
    const v = value.trim().replace(/^bearer\s+/i, '');
    for (const [re, label] of kinds) if (re.test(v)) return label;
    if (keyName.test(name) && /^[A-Za-z0-9._~+/=-]{24,}$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v)) return 'credential-like value';
    if (depth < 2 && /^\s*[{[]/.test(value)) {
      try {
        const walk = (o: unknown, n: string, d: number): string => {
          if (typeof o === 'string') return kindOf(n, o, d + 1);
          if (o && typeof o === 'object' && d < 3) for (const [k, x] of Object.entries(o as object)) { const hit = walk(x, k, d + 1); if (hit) return hit; }
          return '';
        };
        return walk(JSON.parse(value), name, depth);
      } catch { /* not JSON */ }
    }
    return '';
  };
  const storage: PageReads['storage'] = [];
  for (const store of ['localStorage', 'sessionStorage'] as const) {
    try {
      const s = window[store];
      for (let i = 0; i < Math.min(s.length, 200); i++) {
        const name = s.key(i) ?? '';
        const kind = kindOf(name, s.getItem(name) ?? '');
        if (kind) storage.push({ store, name: kinds.some(([re]) => re.test(name)) ? '[key-shaped name]' : name.slice(0, 60), kind });
      }
    } catch { /* storage blocked */ }
  }
  const containers = Array.from(document.querySelectorAll('[class*="message" i],[class*="chat" i],[class*="assistant" i],[class*="completion" i],[class*="response" i],[data-role="assistant" i],[role="log"]')).slice(0, 200);
  // onclick and onmouseover are left out: a chat widget's own buttons and menus use them.
  const unsafe = containers.filter((e) => !!e.querySelector('script,[onerror],[onload],a[href^="javascript:" i],iframe[srcdoc]')).length;
  return { storage, unsafe };
}

const AI_PATH_HINT = /chat|completion|generate|assistant|llm|inference|stream|realtime|\/ai\b|prompt|messages/i;

/** Waits (bounded) for AI requests the page started, and records whether the page uses an LLM at all. */
export async function prepareAi(visit: Visit, framework: Framework, timeoutMs = AI_SETTLE_TIMEOUT_MS): Promise<void> {
  const forced = framework === 'ai';
  const signals = new Set<string>();
  const strong = (url: string) => providerFromUrl(url);
  for (const r of visit.requests) { const p = strong(r.url); if (p) signals.add(`endpoint: ${p}`); }
  for (const r of visit.resources) {
    const origin = (() => { try { return new URL(visit.url).origin; } catch { return ''; } })();
    const e = classify(r, origin);
    if (e) signals.add(`endpoint: ${e.provider}`);
    if (/event-stream/i.test(r.contentType) && AI_PATH_HINT.test(pathOf(r.url))) signals.add('server-sent events');
  }
  for (const ws of visit.webSockets ?? []) if (AI_PATH_HINT.test(pathOf(ws)) || providerFromUrl(ws)) signals.add('websocket stream');
  const read = await withTimeout(visit.page.evaluate(readAiPage), 3_000).catch(() => undefined);
  if (read?.storage.length) signals.add('key in browser storage');
  if (!forced && !signals.size) { visit.ai = { detected: false, signals: [], settled: true, waitedMs: 0 }; return; }

  const started = Date.now();
  const pending = () => visit.requests.filter((r) => !r.responded && !r.failure && (!!strong(r.url) || (AI_PATH_HINT.test(pathOf(r.url)) && r.method !== 'GET'))).length;
  while (pending() > 0 && Date.now() - started < timeoutMs) await new Promise<void>((r) => setTimeout(r, 200));
  visit.ai = {
    detected: true, signals: [...signals], settled: pending() === 0, waitedMs: Date.now() - started,
    storage: read?.storage, unsafeContainers: read?.unsafe,
  };
}

// ── Body analysis (kinds only, never values) ─────────────────────────────────────────────────────────────────

type Json = unknown;
function* walk(o: Json, depth = 0, key = ''): Generator<[string, Json]> {
  if (depth > 6) return;
  yield [key, o];
  if (Array.isArray(o)) for (const x of o.slice(0, 50)) yield* walk(x, depth + 1, key);
  else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o as object).slice(0, 80)) yield* walk(v, depth + 1, k);
}
const longText = (v: Json, min = 20): boolean => typeof v === 'string' && v.trim().length >= min;

/** What a request body hands the model that the visitor can read: system instructions and tool definitions. */
export function requestExposure(body: string | undefined): string[] {
  const j = parse(body);
  if (!j) return [];
  const kinds = new Set<string>();
  for (const [k, v] of walk(j)) {
    if (/^(?:system|systemInstruction|system_instruction|instructions|system_prompt|systemPrompt)$/.test(k) && (longText(v) || (v && typeof v === 'object' && [...walk(v)].some(([, x]) => longText(x))))) kinds.add('system instructions');
    if (k === 'messages' && Array.isArray(v) && v.some((m) => m && typeof m === 'object' && /^(?:system|developer)$/.test(String((m as { role?: unknown }).role)) && longText((m as { content?: unknown }).content ?? JSON.stringify((m as { content?: unknown }).content ?? '')))) kinds.add('system instructions');
    if (/^(?:tools|functions|function_declarations|functionDeclarations)$/.test(k) && Array.isArray(v) && v.length) kinds.add('tool or function definitions');
    if (/^(?:vector_store_ids?|file_ids)$/.test(k) && v) kinds.add('vector store or file IDs');
  }
  return [...kinds];
}

/** What a response body gives away: system text, tool definitions, retrieved document chunks, vector store IDs. */
export function responseExposure(body: string | undefined): { kinds: string[]; systemPrompt: boolean } {
  const j = parse(body);
  const kinds = new Set<string>();
  let systemPrompt = false;
  if (j) {
    for (const [k, v] of walk(j)) {
      if (/^(?:system_prompt|systemPrompt|system_instruction|systemInstruction|instructions)$/.test(k) && longText(v)) { kinds.add('system instructions'); systemPrompt = true; }
      if (Array.isArray(v) && k.match(/^(?:messages|history|conversation)$/) && v.some((m) => m && typeof m === 'object' && /^(?:system|developer)$/.test(String((m as { role?: unknown }).role)) && longText((m as { content?: unknown }).content))) { kinds.add('system instructions'); systemPrompt = true; }
      if (/^(?:tools|function_declarations|functionDeclarations|tool_definitions|available_tools)$/.test(k) && Array.isArray(v) && v.length) kinds.add('tool or function definitions');
      if (/^(?:retrieved_documents|source_documents|context_chunks|retrieved_chunks|chunks|page_content|retrieved_context)$/.test(k) && (Array.isArray(v) ? v.length : longText(v, 30))) kinds.add('retrieved document chunks');
      if (/^(?:vector_store_ids?|vectorStoreId|index_name|collection_name)$/.test(k) && v) kinds.add('vector store or index names');
      if (typeof v === 'string' && /^vs_[A-Za-z0-9]{12,}$/.test(v)) kinds.add('vector store or index names');
    }
  } else if (body) {
    if (/"role"\s*:\s*"system"/.test(body) && /"content"\s*:\s*"[^"]{20,}/.test(body)) { kinds.add('system instructions'); systemPrompt = true; }
    if (/\bvs_[A-Za-z0-9]{12,}\b/.test(body)) kinds.add('vector store or index names');
  }
  return { kinds: [...kinds], systemPrompt };
}

const ERROR_MARKERS: [RegExp, string][] = [
  [/insufficient_quota|exceeded your current quota|billing_hard_limit/i, 'an exhausted-quota or billing error'],
  [/RESOURCE_EXHAUSTED/, 'a Google RESOURCE_EXHAUSTED error'],
  [/invalid_api_key|incorrect api key provided|authentication_error|API key not valid/i, 'an invalid-key message from the provider'],
  [/model_not_found|does not exist or you do not have access|DeploymentNotFound|The API deployment for this resource does not exist/i, 'a model or deployment name'],
  [/overloaded_error|rate_limit_exceeded|rate limit reached/i, 'an upstream rate-limit or overload error'],
  [/api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|\.openai\.azure\.com|api\.groq\.com/i, 'the upstream provider URL'],
  [/\bat\s+[\w.<>$]+\s+\([^)]*:\d+:\d+\)|Traceback \(most recent call last\)|node_modules[\\/]/, 'a stack trace'],
  [/\breq_[A-Za-z0-9]{16,}\b|\bchatcmpl-[A-Za-z0-9]{10,}\b/, 'upstream request IDs'],
];

export function providerErrorKinds(body: string | undefined): string[] {
  if (!body) return [];
  const text = body.slice(0, 20_000);
  return ERROR_MARKERS.filter(([re]) => re.test(text)).map(([, label]) => label);
}

const HTML_SINK = /\.innerHTML\s*\+?=|dangerouslySetInnerHTML|insertAdjacentHTML\s*\(|\bv-html\b|\.html\s*\(|document\.write(?:ln)?\s*\(/g;
const AI_SOURCE = /choices\b|\.delta\b|completion|assistant|candidates|generateContent|message\.content|\banswer\b|\breply\b|aiResponse|llm/i;
const SANITIZER = /DOMPurify|sanitize|escapeHtml|escape\(|textContent|createTextNode|xss\(/i;

/** First-party code that writes model output into the page as HTML with no sanitiser nearby. */
export function unsafeRenderSinks(code: string): number {
  let count = 0;
  for (const m of code.slice(0, 2_000_000).matchAll(HTML_SINK)) {
    const window = code.slice(Math.max(0, m.index! - 300), m.index! + 300);
    if (AI_SOURCE.test(window) && !SANITIZER.test(window)) count++;
    if (count >= 20) break;
  }
  return count;
}

const RATE_LIMIT_HEADER = /^(?:x-)?ratelimit|^retry-after$|^x-rate-limit/i;
const list = (xs: string[]): string => (xs.length <= 1 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);

// ── The check ────────────────────────────────────────────────────────────────────────────────────────────────

export const checkAiHygiene: Check = async (ctx) => {
  const forced = ctx.framework === 'ai';
  const visits = ctx.visits.filter((v) => v.ai?.detected);
  if (!visits.length && !forced) return [];
  const out: Finding[] = [];
  const add = (id: string, severity: Finding['severity'], title: string, detail: string, remediation: string) =>
    out.push({ id: `ai/${id}`, category: 'ai', severity, title, detail, remediation, location: ctx.targetUrl });

  const resources = ctx.resources();
  const endpoints = new Map<string, { e: Endpoint; r: CapturedResponse }>();
  for (const r of resources) {
    const e = classify(r, ctx.origin);
    if (e && !endpoints.has(`${e.method} ${e.url}`)) endpoints.set(`${e.method} ${e.url}`, { e, r });
  }
  const anonymous = (r: CapturedResponse) => !ctx.authenticated && !ctx.hasCredentials && !hasCredential(r);
  const all = [...endpoints.values()];
  const mine = all.filter(({ e }) => e.firstParty);

  // 1. Inventory.
  if (all.length) {
    const rows = all.slice(0, 8).map(({ e, r }) => `${e.provider} ${e.method} ${new URL(e.url).pathname}${e.firstParty ? '' : ` on ${hostOf(e.url)}`} (${e.streaming ? 'streaming, ' : ''}${anonymous(r) ? 'no credentials sent' : 'credentials sent'})`);
    add('endpoint-inventory', 'info', `${all.length} AI / LLM endpoint${all.length === 1 ? '' : 's'} used by this page`, `${rows.join('; ')}${all.length > 8 ? ` (+${all.length - 8} more)` : ''}.`, 'Confirm each of these is meant to be reachable from a browser, and that each one is authenticated or rate limited.');
  }

  // 2. Provider credentials in the browser.
  const direct = all.filter(({ e }) => !e.firstParty && PROVIDER_HOSTS.some(([re]) => re.test(hostOf(e.url))));
  const sentKeys = direct.filter(({ r }) => {
    const auth = r.requestHeaders.authorization ?? '';
    const named = r.requestHeaders['x-api-key'] || r.requestHeaders['api-key'] || r.requestHeaders['x-goog-api-key'];
    const query = (() => { try { return /^(?:key|api[_-]?key)$/i.test([...new URL(r.url).searchParams.keys()].find((k) => /^(?:key|api[_-]?key)$/i.test(k)) ?? ''); } catch { return false; } })();
    return /^bearer\s+\S{16,}/i.test(auth) || !!named || query;
  });
  if (sentKeys.length) {
    add('key-in-request', 'critical', 'The browser sends a provider API key straight to an AI provider',
      `Requests to ${list([...new Set(sentKeys.map(({ e }) => `${e.provider} (${hostOf(e.url)})`))])} carry a credential from the page. Anyone who opens developer tools can copy it and spend your credits. The key is not shown here.`,
      'Call the provider from your own server and keep the key there. If users bring their own key (BYOK), say so clearly, keep it in memory only, and never store it.');
  }
  const storage = visits.flatMap((v) => v.ai?.storage ?? []);
  if (storage.length) {
    const seen = new Map<string, string>();
    for (const s of storage) seen.set(`${s.store}:${s.name}`, `${s.kind} in ${s.store} as "${s.name}"`);
    add('key-in-storage', 'warning', 'A provider key or token is kept in script-readable browser storage',
      `${[...seen.values()].slice(0, 4).join('; ')}${seen.size > 4 ? ` (+${seen.size - 4} more)` : ''}. Any script on the page, including a compromised dependency or an XSS, can read it. Values are not shown.`,
      'Do not persist keys in localStorage or sessionStorage. Keep a BYOK key in memory for the session, or send it once to your server and use an HttpOnly session cookie.');
  }
  const geminiContext = all.some(({ e }) => /Gemini|Vertex/.test(e.provider)) || resources.some((r) => r.body && /generativelanguage\.googleapis\.com|@google\/generative-ai|GoogleGenerativeAI/.test(r.body));
  if (geminiContext) {
    const places = new Set<string>();
    for (const r of resources) {
      if (!r.body || !['script', 'document', 'xhr', 'fetch'].includes(r.resourceType)) continue;
      if (/\bAIza[0-9A-Za-z_-]{35}\b/.test(r.body)) places.add(redactUrl(r.url).split('?')[0]);
    }
    if (places.size) {
      add('key-in-bundle', 'warning', 'A Google API key that can call Gemini is shipped to the browser',
        `A Google API key (AIza…) appears in ${list([...places].slice(0, 3))}${places.size > 3 ? ` (+${places.size - 3} more)` : ''}, on a page that uses Gemini. Google keys are often meant to be public, but one that can call Gemini lets anyone spend your quota unless it is restricted. The key is not shown here.`,
        'Restrict the key to the Generative Language API and your HTTP referrers in Google Cloud Console, or call Gemini from your server and remove the key from the page.');
    }
  }

  // 3. Open proxy: a first-party AI endpoint anyone can call.
  const open = mine.filter(({ e, r }) => e.status >= 200 && e.status < 300 && anonymous(r));
  const wide = open.filter(({ r }) => r.headers['access-control-allow-origin'] === '*');
  if (wide.length) {
    add('open-proxy', 'critical', 'An AI endpoint answers anyone from any website',
      `${list(wide.map(({ e }) => `${e.method} ${new URL(e.url).pathname}`).slice(0, 3))} answered a request with no credentials and sends Access-Control-Allow-Origin: *. Any web page can call it from a visitor's browser, so it can be used to spend your provider credits. Bydor only saw the page's own request; it did not replay anything.`,
      'Require a session or API key on the endpoint, allow only your own origin in CORS, and add per-user and per-IP rate limits and a spending cap at the provider.');
  }
  const unthrottled = open.filter(({ r }) => !wide.some((w) => w.r === r) && !Object.keys(r.headers).some((h) => RATE_LIMIT_HEADER.test(h)));
  if (unthrottled.length) {
    add('open-proxy', 'info', 'An AI endpoint answered without credentials and showed no rate limit',
      `${list(unthrottled.map(({ e }) => `${e.method} ${new URL(e.url).pathname}`).slice(0, 3))} answered a request with no credentials, and the response had no RateLimit or Retry-After header. Public chat is often intended; what matters is that someone cannot run up your bill by calling it directly.`,
      'Confirm there is a per-IP or per-session rate limit and a spending cap at the provider, and consider a CAPTCHA or sign-in for heavy use.');
  }

  // 4. Prompts, tools and retrieved documents the visitor can read.
  const exposure = new Map<string, Set<string>>();
  let leakedPrompt = false;
  const note = (where: string, kinds: string[]) => { if (kinds.length) { const s = exposure.get(where) ?? new Set<string>(); kinds.forEach((k) => s.add(k)); exposure.set(where, s); } };
  for (const { e, r } of all) {
    note(`the request body of ${e.method} ${new URL(e.url).pathname}`, requestExposure(r.requestBody));
    if (e.firstParty && anonymous(r)) {
      const res = responseExposure(r.body);
      if (res.systemPrompt) leakedPrompt = true;
      note(`the response of ${e.method} ${new URL(e.url).pathname}`, res.kinds);
    }
  }
  if (exposure.size) {
    const rows = [...exposure].slice(0, 4).map(([where, kinds]) => `${list([...kinds])} in ${where}`);
    add('prompt-or-tools-exposed', leakedPrompt ? 'critical' : 'warning', leakedPrompt ? 'An AI response hands the system prompt to the visitor' : 'System prompts, tool definitions or retrieval details are visible to visitors',
      `${rows.join('; ')}. The text itself is not repeated here.`,
      'Build system prompts, tool schemas and retrieval settings on the server and send the browser only the user message. Never return retrieved chunks or vector store IDs to anonymous users.');
  }

  // 5. Raw upstream errors.
  const errors = new Map<string, Set<string>>();
  for (const { e, r } of mine) {
    const kinds = providerErrorKinds(r.body);
    if (kinds.length && (r.status >= 400 || /"error"/.test(r.body ?? ''))) errors.set(`${e.method} ${new URL(e.url).pathname} (HTTP ${r.status})`, new Set(kinds));
  }
  for (const r of resources) {
    if (r.status < 400 || !r.body || !isFirstParty(r.url, ctx.origin) || endpoints.has(`${r.method} ${redactUrl(r.url).split('?')[0]}`)) continue;
    if (!AI_PATH_HINT.test(pathOf(r.url))) continue;
    const kinds = providerErrorKinds(r.body);
    if (kinds.length) errors.set(`${r.method} ${pathOf(r.url)} (HTTP ${r.status})`, new Set(kinds));
  }
  if (errors.size) {
    add('verbose-provider-error', 'warning', 'Raw AI provider errors reach the browser',
      `${[...errors].slice(0, 4).map(([where, kinds]) => `${where} shows ${list([...kinds])}`).join('; ')}. Values are not repeated here.`,
      'Catch upstream errors on the server, log them there, and return a short generic message. Do not forward provider error bodies, model or deployment names, request IDs or stack traces.');
  }

  // 6. Model output rendered as HTML.
  const sinks = resources.filter((r) => r.body && r.resourceType === 'script' && isFirstParty(r.url, ctx.origin)).reduce((n, r) => n + unsafeRenderSinks(r.body!), 0)
    + resources.filter((r) => r.body && r.resourceType === 'document' && isFirstParty(r.url, ctx.origin)).reduce((n, r) => n + unsafeRenderSinks(r.body!), 0);
  const live = Math.max(0, ...visits.map((v) => v.ai?.unsafeContainers ?? 0));
  if (live || sinks) {
    add('unsafe-html-render', live ? 'critical' : 'warning', 'AI output is rendered as raw HTML',
      `${live ? `${live} chat or response container${live === 1 ? '' : 's'} on the page already contain script, onerror or onload handlers, or javascript: links. ` : ''}${sinks ? `First-party code writes model output into the page with innerHTML-style calls in ${sinks} place${sinks === 1 ? '' : 's'} with no sanitiser nearby. ` : ''}A model can be steered, by a user or by a document it reads, into producing script, which then runs in your visitor's session.`,
      'Render model output as text (textContent), or as Markdown run through a sanitiser such as DOMPurify with scripts, event handlers and javascript: URLs removed. Add a strict Content-Security-Policy.');
  }

  // 7. Gaps in what Bydor could see.
  const unsettled = visits.filter((v) => v.ai && !v.ai.settled);
  if (unsettled.length) {
    add('not-settled', 'info', 'An AI request had not answered when Bydor stopped waiting',
      `An AI request was still open on ${unsettled.map((v) => v.name).join(' and ')} after ${AI_SETTLE_TIMEOUT_MS / 1000}s, so findings for that exchange may be missing. A streaming reply that never ends is expected to stop here.`,
      'If the endpoint should answer faster, check the server; if it streams, no action is needed.');
  }

  if (!out.some((f) => f.severity === 'critical' || f.severity === 'warning')) {
    out.push({ id: 'ai/ok', category: 'ai', severity: 'pass', title: 'AI integration checks passed', detail: `${all.length ? `${all.length} AI endpoint${all.length === 1 ? '' : 's'} inspected.` : 'No AI request needed attention (a WebSocket or stream, if any, is not read).'} No exposed keys, prompts, tools or raw provider errors, and no open proxy.`, remediation: '', location: ctx.targetUrl });
  }
  return out;
};
