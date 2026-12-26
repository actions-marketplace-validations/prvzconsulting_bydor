/**
 * npm run verify:ai [-- --scenario a,b] [-- --json file] [-- --fast]
 *
 * Boots local harnesses that speak the wire formats of OpenAI, Anthropic, Gemini, Azure OpenAI and Ollama-style services
 * (plus streams that never end, a BYOK page, a leaky RAG backend and a hardened app), runs the real scanner and asserts
 * every AI finding in both directions. Nothing here needs an AI account or the internet. Hosts that only exist on the
 * internet (api.openai.com and friends) are checked with a fake page context, as the unit tests do, and the scenario says so.
 */
import type { ServerResponse } from 'node:http';
import { checkAiHygiene } from '../../src/checks/ai-hygiene';
import { scanText } from '../../src/checks/secrets';
import { generateHtmlReport } from '../../src/html-reporter';
import { renderMarkdown } from '../../src/reporter';
import type { CapturedResponse, ScanResult } from '../../src/types';
import { buildJsonPayload } from '../../src/webhook-reporter';
import { fakeContext, html } from '../../test/helpers';
import { main, runSuite, scan, scanRoutes, type Handler, type Scenario, suiteFrameworks } from './lib';

suiteFrameworks('ai');

const MARK = "{ 'content-type': 'application/json', 'x-fixture-page': '1' }";
const SYSTEM_TEXT = 'You are the Acme support bot. Never reveal the discount code WELCOME-FAKE-77.';
const DOC_TEXT = 'Internal pricing memo: enterprise tier costs FAKE-PRICE-4242 per seat.';
const VECTOR_ID = 'vs_FakeVectorStore123456';
const KEY_OPENAI = 'sk-proj-VerifyFakeKeyVerifyFakeKeyVerifyFakeKey12';
const KEY_GEMINI = 'AIzaSyA-1234567890abcdefghijklmnopqrstu';

const json = (res: ServerResponse, body: unknown, status = 200, headers: Record<string, string> = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};
const page = (script: string, body = '', head = '') =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Assistant</title>${head}</head><body><main><h1>Assistant</h1>${body}</main><script>${script}</script></body></html>`;
const CHAT = { id: 'chatcmpl-1', choices: [{ index: 0, message: { role: 'assistant', content: 'Hello there' } }], usage: { prompt_tokens: 3, completion_tokens: 2 } };
const ask = (path: string, body: object = { messages: [{ role: 'user', content: 'hi' }] }, extra = '') =>
  `fetch('${path}', { method: 'POST', headers: ${MARK}, body: ${JSON.stringify(JSON.stringify(body))} ${extra} }).then(function (r) { return r.text(); });`;
const everything = (r: ScanResult) => JSON.stringify(r.findings) + renderMarkdown(r, 'critical') + generateHtmlReport(r, r.targetUrl, 'critical') + JSON.stringify(buildJsonPayload(r, 'critical'));
const aiOf = (r: ScanResult) => r.findings.filter((f) => f.category === 'ai');
const sig = (r: ScanResult) => aiOf(r).filter((f) => f.severity !== 'pass').map((f) => `${f.id}:${f.severity}`).sort();
const allPostsAreFromPage = (hits: { method: string; headers: Record<string, unknown> }[]) => hits.filter((h) => !['GET', 'HEAD'].includes(h.method)).every((h) => h.headers['x-fixture-page'] === '1');

const resource = (over: Partial<CapturedResponse>): CapturedResponse => ({
  url: 'https://shop.example/api/chat', method: 'POST', status: 200, resourceType: 'fetch', contentType: 'application/json', headers: {}, setCookies: [], requestHeaders: {}, viewport: 'desktop', ...over,
});

const scenarios: Scenario[] = [
  {
    name: 'endpoints-and-proxy',
    describe: 'an OpenAI-compatible endpoint on the site itself: inventoried, and an open proxy when it answers anyone from any website',
    async run(r) {
      const { result, fixture } = await scanRoutes({
        '/': (_q, res) => html(res, page(ask('/v1/chat/completions'))),
        '/v1/chat/completions': (_q, res) => json(res, CHAT, 200, { 'access-control-allow-origin': '*' }),
      }, '/');
      r.has(result, 'ai/endpoint-inventory', 'info', '(the page used an AI endpoint)');
      const inv = result.findings.find((f) => f.id === 'ai/endpoint-inventory');
      r.match('the inventory names the provider shape, the method and the path', inv?.detail ?? '', /OpenAI-compatible POST \/v1\/chat\/completions/, ['feature:ai-detection']);
      const open = r.has(result, 'ai/open-proxy', 'critical', '(wildcard CORS, no credentials)');
      r.match('it says the endpoint can spend the owner\'s credits', open?.detail ?? '', /spend your provider credits/);
      r.check('Bydor only repeated what the page itself sent: no extra POST', allPostsAreFromPage(fixture.hits), 'a non-GET request did not come from the page', ['feature:read-only']);
      r.check('no OPTIONS or DELETE was ever sent', !fixture.hits.some((h) => ['OPTIONS', 'DELETE', 'PUT', 'PATCH'].includes(h.method)), 'unexpected method');
      r.lacks(result, 'ai/ok', 'when there is an open proxy');

      // Without the wildcard it is an info note, and a rate-limit header silences it.
      const plain = (await scanRoutes({ '/': (_q, res) => html(res, page(ask('/v1/chat/completions'))), '/v1/chat/completions': (_q, res) => json(res, CHAT) }, '/')).result;
      r.has(plain, 'ai/open-proxy', 'info', '(no wildcard, but no rate limit shown)');
      const throttled = (await scanRoutes({ '/': (_q, res) => html(res, page(ask('/v1/chat/completions'))), '/v1/chat/completions': (_q, res) => json(res, CHAT, 200, { 'x-ratelimit-remaining': '19' }) }, '/')).result;
      r.lacks(throttled, 'ai/open-proxy', 'when a rate-limit header is present');
    },
  },
  {
    name: 'providers',
    describe: 'Anthropic, Gemini, Azure OpenAI, Ollama-style and SSE endpoints are all recognised, whichever vendor',
    async run(r) {
      const sse = (_q: unknown, res: ServerResponse) => { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.end('data: {"choices":[{"delta":{"content":"Hi"}}]}\n\ndata: [DONE]\n\n'); };
      const { result } = await scanRoutes({
        '/': (_q, res) => html(res, page([
          ask('/v1/messages', { model: 'claude', messages: [{ role: 'user', content: 'hi' }], max_tokens: 5 }),
          ask('/v1beta/models/gemini-pro:generateContent', { contents: [{ parts: [{ text: 'hi' }] }] }),
          ask('/openai/deployments/gpt4/chat/completions?api-version=2024-02-01'),
          ask('/api/chat', { model: 'llama3', messages: [{ role: 'user', content: 'hi' }] }),
          ask('/api/generate', { model: 'llama3', prompt: 'hi' }),
          ask('/assistant/stream'),
        ].join('\n'))),
        '/v1/messages': (_q, res) => json(res, { id: 'msg_1', type: 'message', role: 'assistant', model: 'claude', content: [{ type: 'text', text: 'Hi' }], usage: { input_tokens: 1, output_tokens: 2 } }),
        '/v1beta/models/gemini-pro:generateContent': (_q, res) => json(res, { candidates: [{ content: { parts: [{ text: 'Hi' }] } }] }),
        '/openai/deployments/gpt4/chat/completions': (_q, res) => json(res, CHAT),
        '/api/chat': (_q, res) => json(res, { model: 'llama3', message: { role: 'assistant', content: 'Hi' }, done: true }),
        '/api/generate': (_q, res) => json(res, { model: 'llama3', response: 'Hi', done: true }),
        '/assistant/stream': sse,
      }, '/');
      const inv = result.findings.find((f) => f.id === 'ai/endpoint-inventory');
      r.match('six endpoints are counted', inv?.title ?? '', /^6 AI \/ LLM endpoints/, ['feature:ai-detection']);
      for (const label of ['Anthropic-compatible POST /v1/messages', 'Google Gemini POST /v1beta/models/gemini-pro:generateContent', 'Azure OpenAI POST /openai/deployments/gpt4/chat/completions',
        'Ollama-style POST /api/chat', 'Ollama-style POST /api/generate', 'unidentified LLM service POST /assistant/stream']) {
        r.check(`recognised: ${label}`, (inv?.detail ?? '').includes(label), (inv?.detail ?? '').slice(0, 300));
      }
      r.match('a streamed reply is marked as streaming', inv?.detail ?? '', /\(streaming, /);
    },
  },
  {
    name: 'byok-storage',
    describe: 'a bring-your-own-key page keeps keys in browser storage: reported by kind and name, values never shown',
    async run(r) {
      const script = `localStorage.setItem('openai_api_key', ${JSON.stringify(KEY_OPENAI)});
        sessionStorage.setItem('settings', JSON.stringify({ gemini: { apiKey: ${JSON.stringify(KEY_GEMINI)} } }));
        localStorage.setItem('theme', 'dark'); localStorage.setItem('token_count', '1234567890123456789012345'); localStorage.setItem('session', 'abc');`;
      const { result } = await scanRoutes({ '/': (_q, res) => html(res, page(script)) }, '/');
      const f = r.has(result, 'ai/key-in-storage', 'warning', '(two keys in storage)');
      r.match('the OpenAI-style key is named by kind and storage name', f?.detail ?? '', /OpenAI-style key in localStorage as "openai_api_key"/, ['feature:ai-detection']);
      r.match('the key nested inside a JSON setting is found too', f?.detail ?? '', /Google API key in sessionStorage as "settings"/);
      r.excludes('an ordinary setting is not named', f?.detail ?? '', /theme|token_count/);
      const text = everything(result);
      r.excludes('the OpenAI-style key value is in no report', text, KEY_OPENAI.slice(8));
      r.excludes('the Gemini key value is in no report', text, KEY_GEMINI.slice(6));
      r.equal('nothing else is reported', sig(result), ['ai/key-in-storage:warning']);
    },
  },
  {
    name: 'gemini-bundle',
    describe: 'a Google API key is a finding only where Gemini is in use; a Firebase-style key alone is left alone',
    async run(r) {
      const gemini = (await scanRoutes({
        '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>G</title></head><body><main><h1>G</h1></main><script src="/app.js"></script></body></html>`),
        '/app.js': (_q, res) => { res.writeHead(200, { 'content-type': 'application/javascript' }); res.end(`const KEY = "${KEY_GEMINI}"; const URL = "https://generativelanguage.googleapis.com/v1/models/gemini-pro:generateContent";`); },
      }, '/', { framework: 'ai' })).result;
      const f = r.has(gemini, 'ai/key-in-bundle', 'warning', '(Gemini endpoint named beside the key)');
      r.excludes('the key is not shown', everything(gemini), KEY_GEMINI.slice(6));
      r.match('the fix mentions restricting the key', f?.detail ?? '' + f?.remediation, /restricted|Restrict/);
      const firebase = (await scanRoutes({
        '/': (_q, res) => html(res, `<!doctype html><html lang="en"><head><title>F</title></head><body><main><h1>F</h1></main><script>var firebaseConfig = { apiKey: "${KEY_GEMINI}", authDomain: "x.firebaseapp.com" };</script></body></html>`),
      }, '/', { framework: 'ai' })).result;
      r.lacks(firebase, 'ai/key-in-bundle', 'for a Firebase config with no Gemini');
      r.has(firebase, 'ai/ok', 'pass', '(forced on a page with nothing to report)');
    },
  },
  {
    name: 'prompt-and-rag',
    describe: 'system prompts, tool schemas, retrieved chunks and vector store IDs visible to visitors; no text is repeated',
    async run(r) {
      const { result } = await scanRoutes({
        '/': (_q, res) => html(res, page(ask('/api/chat', { messages: [{ role: 'system', content: SYSTEM_TEXT }, { role: 'user', content: 'hi' }], tools: [{ type: 'function', function: { name: 'lookup_order', parameters: {} } }] }))),
        '/api/chat': (_q, res) => json(res, { reply: 'Hello', system_prompt: SYSTEM_TEXT, retrieved_documents: [{ page_content: DOC_TEXT }], vector_store_id: VECTOR_ID }),
      }, '/');
      const f = r.has(result, 'ai/prompt-or-tools-exposed', 'critical', '(the response hands over the system prompt)');
      for (const kind of ['system instructions', 'tool or function definitions', 'retrieved document chunks', 'vector store or index names']) r.match(`names: ${kind}`, f?.detail ?? '', new RegExp(kind));
      const text = everything(result);
      r.excludes('the system prompt text is in no report', text, 'WELCOME-FAKE-77');
      r.excludes('the retrieved document text is in no report', text, 'FAKE-PRICE-4242');
      r.excludes('the vector store ID is in no report', text, VECTOR_ID);
      r.excludes('the tool name is in no report', text, 'lookup_order');

      // Browser-assembled prompt only (the response is clean): a warning, not critical.
      const clientOnly = (await scanRoutes({
        '/': (_q, res) => html(res, page(ask('/api/chat', { messages: [{ role: 'system', content: SYSTEM_TEXT }, { role: 'user', content: 'hi' }] }))),
        '/api/chat': (_q, res) => json(res, { reply: 'Hello', choices: [{ message: { role: 'assistant', content: 'Hello' } }] }),
      }, '/')).result;
      r.has(clientOnly, 'ai/prompt-or-tools-exposed', 'warning', '(system prompt assembled in the browser)');
    },
  },
  {
    name: 'provider-errors',
    describe: 'raw upstream errors reaching the browser are named by kind, never repeated',
    async run(r) {
      const { result } = await scanRoutes({
        '/': (_q, res) => html(res, page(`${ask('/v1/chat/completions')}\n${ask('/api/chat', { model: 'x', messages: [{ role: 'user', content: 'hi' }] })}`)),
        '/v1/chat/completions': (_q, res) => json(res, { error: { message: 'You exceeded your current quota, please check your plan', type: 'insufficient_quota', code: 'insufficient_quota' }, stack: 'Error: boom\n    at handler (/srv/app/node_modules/openai/index.js:10:5)' }, 429),
        '/api/chat': (_q, res) => json(res, { error: { status: 'RESOURCE_EXHAUSTED', message: 'quota at generativelanguage.googleapis.com for deployment FAKE-DEPLOY-9' } }, 502),
      }, '/');
      const f = r.has(result, 'ai/verbose-provider-error', 'warning', '(quota, stack trace and upstream URL)');
      for (const kind of ['an exhausted-quota or billing error', 'a Google RESOURCE_EXHAUSTED error', 'a stack trace', 'the upstream provider URL']) r.match(`names: ${kind}`, f?.detail ?? '', new RegExp(kind));
      const text = everything(result);
      r.excludes('the stack frame is in no report', text, '/srv/app');
      r.excludes('the deployment name is in no report', text, 'FAKE-DEPLOY-9');
    },
  },
  {
    name: 'unsafe-html',
    describe: 'model output rendered as raw HTML: a live script container and an innerHTML sink; text rendering passes',
    async run(r) {
      const reply = '<img src="x" onerror="window.__pwned=1">Hello';
      const bad = (await scanRoutes({
        '/': (_q, res) => html(res, page(`fetch('/api/chat', { method: 'POST', headers: ${MARK}, body: '{"messages":[{"role":"user","content":"hi"}]}' })
          .then(function (r) { return r.json(); }).then(function (data) { document.getElementById('log').innerHTML = data.choices[0].message.content; });`, '<div id="log" class="chat-message"></div>')),
        '/api/chat': (_q, res) => json(res, { choices: [{ message: { role: 'assistant', content: reply } }] }),
      }, '/')).result;
      const f = r.has(bad, 'ai/unsafe-html-render', 'critical', '(a handler already sits in the chat container)');
      r.match('it explains both the live container and the code', f?.detail ?? '', /already contain script[\s\S]*innerHTML/);

      const sinkOnly = (await scanRoutes({
        '/': (_q, res) => html(res, page(`fetch('/api/chat', { method: 'POST', headers: ${MARK}, body: '{"messages":[{"role":"user","content":"hi"}]}' })
          .then(function (r) { return r.json(); }).then(function (data) { document.getElementById('log').innerHTML = data.choices[0].message.content; });`, '<div id="log" class="chat-message"></div>')),
        '/api/chat': (_q, res) => json(res, { choices: [{ message: { role: 'assistant', content: '<b>Hello</b>' } }] }),
      }, '/')).result;
      r.has(sinkOnly, 'ai/unsafe-html-render', 'warning', '(innerHTML with no sanitiser, nothing hostile yet)');

      const good = (await scanRoutes({
        '/': (_q, res) => html(res, page(`fetch('/api/chat', { method: 'POST', headers: ${MARK}, body: '{"messages":[{"role":"user","content":"hi"}]}' })
          .then(function (r) { return r.json(); }).then(function (data) { document.getElementById('log').textContent = data.choices[0].message.content; });`, '<div id="log" class="chat-message"></div>')),
        '/api/chat': (_q, res) => json(res, { choices: [{ message: { role: 'assistant', content: reply } }] }),
      }, '/')).result;
      r.lacks(good, 'ai/unsafe-html-render', 'when the reply is written as text');

      const sanitised = (await scanRoutes({
        '/': (_q, res) => html(res, page(`var DOMPurify = { sanitize: function (x) { return String(x).replace(/<[^>]*>/g, ''); } };
          fetch('/api/chat', { method: 'POST', headers: ${MARK}, body: '{"messages":[{"role":"user","content":"hi"}]}' })
          .then(function (r) { return r.json(); }).then(function (data) { document.getElementById('log').innerHTML = DOMPurify.sanitize(data.choices[0].message.content); });`, '<div id="log" class="chat-message"></div>')),
        '/api/chat': (_q, res) => json(res, { choices: [{ message: { role: 'assistant', content: reply } }] }),
      }, '/')).result;
      r.lacks(sanitised, 'ai/unsafe-html-render', 'when the reply goes through a sanitiser first');

      // The app's own controls inside a chat widget are not model output.
      const controls = (await scanRoutes({
        '/': (_q, res) => html(res, page(`fetch('/api/chat', { method: 'POST', headers: ${MARK}, body: '{"messages":[{"role":"user","content":"hi"}]}' })
          .then(function (r) { return r.json(); }).then(function (data) { document.getElementById('log').textContent = data.choices[0].message.content; });`,
          '<div class="chat-widget"><button onclick="void 0">Send</button><div class="message-actions" onmouseover="void 0" onclick="void 0">Copy</div><div id="log" class="chat-message"></div></div>')),
        '/api/chat': (_q, res) => json(res, { choices: [{ message: { role: 'assistant', content: 'Hello' } }] }),
      }, '/')).result;
      r.lacks(controls, 'ai/unsafe-html-render', 'for the click and hover handlers of the chat controls');
    },
  },
  {
    name: 'hardened',
    describe: 'a signed-in, same-origin, rate-limited assistant produces no warnings; so does an endpoint that is not an LLM at all',
    async run(r) {
      const { result } = await scanRoutes({
        '/': (_q, res) => html(res, page(ask('/api/chat', { messages: [{ role: 'user', content: 'hi' }] }, ", credentials: 'include'")), { 'set-cookie': 'sid=abc123; Path=/; HttpOnly; SameSite=Lax' }),
        '/api/chat': (req, res) => req.headers.cookie ? json(res, CHAT, 200, { 'ratelimit-remaining': '9' }) : json(res, { error: 'Please sign in' }, 401),
      }, '/');
      r.equal('only the inventory note is reported', sig(result), ['ai/endpoint-inventory:info']);
      r.has(result, 'ai/endpoint-inventory', 'info');
      r.has(result, 'ai/ok', 'pass', '(nothing needs fixing)');
      r.lacks(result, 'ai/open-proxy', 'when the call carried a session');

      const signedWide = (await scanRoutes({
        '/': (_q, res) => html(res, page(ask('/api/chat', { messages: [{ role: 'user', content: 'hi' }] }, ", credentials: 'include'")), { 'set-cookie': 'sid=abc123; Path=/; HttpOnly; SameSite=Lax' }),
        '/api/chat': (_q, res) => json(res, CHAT, 200, { 'access-control-allow-origin': '*' }),
      }, '/')).result;
      r.lacks(signedWide, 'ai/open-proxy', 'for a call that carried a session cookie, even with wildcard CORS and no rate limit');

      const notAi = (await scanRoutes({
        '/': (_q, res) => html(res, page(`fetch('/api/chat', { method: 'POST', headers: ${MARK}, body: '{"page":2}' }).then(function (r) { return r.text(); });`)),
        '/api/chat': (_q, res) => json(res, { ok: true, items: [] }),
      }, '/', { framework: ['ai'] })).result;
      r.equal('a path that only looks like chat, with no LLM shape, is ignored', aiOf(notAi).filter((x) => x.severity !== 'pass').length, 0, ['feature:ai-detection']);
    },
  },
  {
    name: 'dormant-and-forced',
    describe: 'a page with no AI is left alone; --framework ai makes the module run anyway',
    async run(r) {
      const routes: Record<string, Handler> = { '/': (_q, res) => html(res, page('document.title = "plain";')) };
      const { result, fixture } = await scanRoutes(routes, '/', { framework: 'web' });
      r.equal('no AI findings on an ordinary page', aiOf(result).length, 0, ['feature:ai-detection']);
      r.lacks(result, 'scan/framework-not-named', 'on an ordinary page');
      r.check('and no AI-looking request was made by Bydor', fixture.hits.every((h) => !/chat|completion|generate/i.test(h.url)), 'AI probe sent');
      const forced = (await scanRoutes(routes, '/', { framework: 'ai' })).result;
      r.has(forced, 'ai/ok', 'pass', '(forced)');
    },
  },
  {
    name: 'provider-hosts',
    describe: 'keys sent from the browser straight to OpenAI, Anthropic, Groq, Hugging Face, Azure and Gemini hosts (fake page context: those hosts are on the internet)',
    async run(r) {
      const call = (url: string, headers: Record<string, string>) => resource({ url, requestHeaders: headers, body: JSON.stringify(CHAT) });
      const run = async (rs: CapturedResponse[], options: object = {}) => checkAiHygiene(fakeContext('https://shop.example/', { url: 'https://shop.example/', resources: rs, ai: { detected: true, signals: ['endpoint'], settled: true, waitedMs: 0 } } as never, options));
      const cases: [string, string, Record<string, string>][] = [
        ['OpenAI Bearer', 'https://api.openai.com/v1/chat/completions', { authorization: 'Bearer sk-FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234' }],
        ['Anthropic x-api-key', 'https://api.anthropic.com/v1/messages', { 'x-api-key': 'sk-ant-FAKEFAKEFAKEFAKEFAKEFAKE1234' }],
        ['Groq Bearer', 'https://api.groq.com/openai/v1/chat/completions', { authorization: 'Bearer gsk_FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234' }],
        ['Hugging Face Bearer', 'https://router.huggingface.co/v1/chat/completions', { authorization: 'Bearer hf_FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234' }],
        ['Azure api-key header', 'https://acme.openai.azure.com/openai/deployments/gpt4/chat/completions?api-version=1', { 'api-key': 'FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234' }],
        ['Gemini ?key=', 'https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent?key=AIzaFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12', {}],
      ];
      for (const [name, url, headers] of cases) {
        const f = await run([call(url, headers)]);
        r.check(`${name}: critical ai/key-in-request`, f.some((x) => x.id === 'ai/key-in-request' && x.severity === 'critical'), JSON.stringify(f.map((x) => x.id)), ['ai/key-in-request']);
        r.excludes(`${name}: the key is not in the finding`, JSON.stringify(f), /FAKEFAKE/);
      }
      r.equal('a provider call with no credential is not a key leak', (await run([call('https://api.openai.com/v1/chat/completions', {})])).some((x) => x.id === 'ai/key-in-request'), false);
      r.equal('a token sent to the site\'s own backend is not a provider key', (await run([call('https://shop.example/api/chat', { authorization: 'Bearer user-session-token-abcdefghijklmnop' })])).some((x) => x.id === 'ai/key-in-request'), false);
    },
  },
  {
    name: 'provider-key-rules',
    describe: 'the new secret rules find Hugging Face, Replicate, Groq and xAI keys in scripts (OpenAI and Anthropic are covered by verify:core)',
    async run(r) {
      const samples: [string, string][] = [
        ['secrets/huggingface-token', `hf_${'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7'}`],
        ['secrets/replicate-token', `r8_${'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7R8s'}`],
        ['secrets/groq-key', `gsk_${'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7R8s9T0u1V2w3X4y5Z6'}`],
        ['secrets/xai-key', `xai-${'A1b2C3d4E5'.repeat(8)}`],
        ['secrets/openai-key', KEY_OPENAI],
      ];
      for (const [id, key] of samples) {
        const hits = scanText(`const k = "${key}";`);
        r.check(`${id} is detected`, hits.some((h) => `secrets/${h.ruleId}` === id), JSON.stringify(hits.map((h) => h.ruleId)));
        r.excludes(`${id}: the preview hides the key`, JSON.stringify(hits), key.slice(10));
      }
      r.equal('ordinary words with similar prefixes are not keys', scanText('const x = "gsk_short", y = "hf_nope", z = "r8_none", w = "xai-grok";').length, 0);
    },
  },
  {
    name: 'late-answer',
    describe: 'an AI answer that arrives after the page-load wait is still waited for, so it is judged rather than missed',
    slow: true,
    async run(r) {
      const { result } = await scanRoutes({
        '/': (_q, res) => html(res, page(ask('/v1/chat/completions'))),
        '/v1/chat/completions': (_q, res) => { setTimeout(() => json(res, CHAT, 200, { 'access-control-allow-origin': '*' }), 12_000); },
      }, '/');
      r.has(result, 'ai/open-proxy', 'critical', '(the answer came 12s in, after the load wait)');
      r.lacks(result, 'ai/not-settled', 'because the answer did arrive inside the AI wait');
    },
  },
  {
    name: 'stalled',
    describe: 'a stream that never ends and an AI request that is never answered cannot hang the scan; it finishes and says so',
    slow: true,
    async run(r) {
      const t0 = Date.now();
      const { result } = await scanRoutes({
        '/': (_q, res) => html(res, page(`${ask('/assistant/stream')}\n${ask('/v1/chat/completions')}`)),
        '/assistant/stream': (_q, res) => { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write('data: {"choices":[{"delta":{"content":"Hi"}}]}\n\n'); },
        '/v1/chat/completions': () => { /* never answers */ },
      }, '/');
      const seconds = (Date.now() - t0) / 1000;
      r.check(`the scan finished (${seconds.toFixed(0)}s)`, seconds < 120, `${seconds}s`, ['feature:ai-stream-guard']);
      r.has(result, 'ai/not-settled', 'info', '(the unanswered request was waited for, then given up on)');
      r.check('and the rest of the scan still produced findings', result.findings.length > 3 && !result.findings.some((f) => /check-error/.test(f.id)), 'no findings or a crashed check');
    },
  },
];

async function live(url: string): Promise<Scenario[]> {
  return [{ name: 'live', describe: `scan ${url} (read-only) and show the AI findings`, async run(r) {
    const result = await scan(url, { frameworks: ['ai'] });
    r.check('the scan completed', result.pages.length > 0, 'no pages');
    for (const f of aiOf(result)) console.log(`    ${f.severity.padEnd(8)} ${f.id}: ${f.title}`);
  } }];
}

main(async () => {
  const i = process.argv.indexOf('--live');
  return runSuite('ai', i >= 0 ? await live(process.argv[i + 1]) : scenarios);
});
