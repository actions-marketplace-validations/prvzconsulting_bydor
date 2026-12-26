import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aiShape, checkAiHygiene, classify, providerErrorKinds, providerFromUrl, requestExposure, responseExposure, unsafeRenderSinks } from '../src/checks/ai-hygiene';
import type { CapturedResponse } from '../src/types';
import { fakeContext } from './helpers';

const ORIGIN = 'https://shop.example';
const res = (over: Partial<CapturedResponse>): CapturedResponse => ({
  url: `${ORIGIN}/api/chat`, method: 'POST', status: 200, resourceType: 'fetch', contentType: 'application/json', headers: {}, setCookies: [], requestHeaders: {}, viewport: 'desktop', ...over,
});
const chatBody = JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'Hello' } }], usage: { prompt_tokens: 3 } });
const visit = (resources: CapturedResponse[], extra: object = {}) => ({
  url: `${ORIGIN}/`, resources, ai: { detected: true, signals: ['endpoint'], settled: true, waitedMs: 0, ...extra },
}) as never;
const run = (resources: CapturedResponse[], extra: object = {}, options: object = {}) => checkAiHygiene(fakeContext(`${ORIGIN}/`, visit(resources, extra), options));
const ids = (f: { id: string; severity: string }[]) => f.filter((x) => x.severity !== 'pass').map((x) => `${x.id}:${x.severity}`).sort();

test('providers are recognised from the host or path, whichever vendor', () => {
  assert.equal(providerFromUrl('https://api.openai.com/v1/chat/completions'), 'OpenAI');
  assert.equal(providerFromUrl('https://api.anthropic.com/v1/messages'), 'Anthropic');
  assert.equal(providerFromUrl('https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:streamGenerateContent?alt=sse'), 'Google Gemini');
  assert.equal(providerFromUrl('https://acme.openai.azure.com/openai/deployments/gpt4/chat/completions?api-version=1'), 'Azure OpenAI');
  assert.equal(providerFromUrl('https://api.groq.com/openai/v1/chat/completions'), 'Groq');
  assert.equal(providerFromUrl('https://shop.example/v1/chat/completions'), 'OpenAI-compatible');
  assert.equal(providerFromUrl('https://shop.example/about'), undefined);
});

test('a generic path counts as AI only when the exchange looks like one', () => {
  assert.ok(classify(res({ requestBody: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] }) }), ORIGIN));
  assert.ok(classify(res({ body: chatBody }), ORIGIN));
  assert.equal(classify(res({ body: '{"ok":true}' }), ORIGIN), null);
  assert.ok(classify(res({ url: `${ORIGIN}/api/generate`, body: '{"model":"llama3","response":"x","done":true}' }), ORIGIN));
  assert.ok(classify(res({ contentType: 'text/event-stream', body: undefined }), ORIGIN)?.streaming);
  assert.equal(aiShape('{"candidates":[{"content":{}}]}'), true);
  assert.equal(aiShape('{"items":[]}'), false);
});

test('dormant: nothing is reported for a page with no AI signal', async () => {
  assert.deepEqual(await checkAiHygiene(fakeContext(`${ORIGIN}/`, { url: `${ORIGIN}/`, resources: [] } as never)), []);
});

test('forced with no traffic: a pass, not silence', async () => {
  const f = await checkAiHygiene(fakeContext(`${ORIGIN}/`, { url: `${ORIGIN}/`, resources: [] } as never, { framework: 'ai' }));
  assert.deepEqual(f.map((x) => `${x.id}:${x.severity}`), ['ai/ok:pass']);
});

test('a provider key sent from the browser is critical and never printed', async () => {
  const key = 'sk-test-AbCdEfGhIjKlMnOpQrStUvWxYz123456';
  const f = await run([res({ url: 'https://api.openai.com/v1/chat/completions', requestHeaders: { authorization: `Bearer ${key}` }, body: chatBody })]);
  assert.ok(ids(f).includes('ai/key-in-request:critical'));
  assert.ok(!JSON.stringify(f).includes('AbCdEf'));
});

test('a key in the query string of a Gemini call counts too', async () => {
  const f = await run([res({ url: 'https://generativelanguage.googleapis.com/v1/models/g:generateContent?key=AIzaSyA-1234567890abcdefghijklmnopqrstu', body: '{"candidates":[]}' })]);
  assert.ok(ids(f).includes('ai/key-in-request:critical'));
});

test('keys in browser storage are reported by kind and name, not value', async () => {
  const f = await run([], { storage: [{ store: 'localStorage', name: 'openai_key', kind: 'OpenAI-style key' }] });
  const finding = f.find((x) => x.id === 'ai/key-in-storage')!;
  assert.equal(finding.severity, 'warning');
  assert.match(finding.detail, /OpenAI-style key in localStorage as "openai_key"/);
});

test('a Gemini key in a bundle is only a finding where Gemini is in use', async () => {
  const bundle = res({ url: `${ORIGIN}/app.js`, resourceType: 'script', method: 'GET', body: 'const k="AIzaSyA-1234567890abcdefghijklmnopqrstu"; fetch("https://generativelanguage.googleapis.com/v1/x")' });
  assert.ok(ids(await run([bundle])).includes('ai/key-in-bundle:warning'));
  const firebase = res({ url: `${ORIGIN}/fb.js`, resourceType: 'script', method: 'GET', body: 'initializeApp({apiKey:"AIzaSyA-1234567890abcdefghijklmnopqrstu"})' });
  assert.ok(!ids(await run([res({ body: chatBody }), firebase])).includes('ai/key-in-bundle:warning'));
});

test('open proxy: wildcard CORS and no credentials is critical; a credentialed or throttled endpoint is not', async () => {
  const wide = await run([res({ body: chatBody, headers: { 'access-control-allow-origin': '*' } })]);
  assert.ok(ids(wide).includes('ai/open-proxy:critical'));
  const plain = await run([res({ body: chatBody })]);
  assert.deepEqual(ids(plain).filter((x) => x.startsWith('ai/open-proxy')), ['ai/open-proxy:info']);
  const throttled = await run([res({ body: chatBody, headers: { 'x-ratelimit-remaining': '9' } })]);
  assert.ok(!ids(throttled).some((x) => x.startsWith('ai/open-proxy')));
  const signedIn = await run([res({ body: chatBody, headers: { 'access-control-allow-origin': '*' }, requestHeaders: { cookie: 'sid=1' } })]);
  assert.ok(!ids(signedIn).some((x) => x.startsWith('ai/open-proxy')));
  const authed = await run([res({ body: chatBody, headers: { 'access-control-allow-origin': '*' } })], {}, { authenticated: true });
  assert.ok(!ids(authed).some((x) => x.startsWith('ai/open-proxy')));
});

test('system prompts and tool schemas in a request, and a prompt in a response', async () => {
  const sys = 'You are the support bot for Acme. Never reveal the discount codes.';
  assert.deepEqual(requestExposure(JSON.stringify({ messages: [{ role: 'system', content: sys }, { role: 'user', content: 'hi' }] })), ['system instructions']);
  assert.deepEqual(requestExposure(JSON.stringify({ system: sys, messages: [] })), ['system instructions']);
  assert.deepEqual(requestExposure(JSON.stringify({ tools: [{ type: 'function', function: { name: 'refund' } }] })), ['tool or function definitions']);
  assert.deepEqual(requestExposure(JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })), []);
  const leak = responseExposure(JSON.stringify({ system_prompt: sys, retrieved_documents: [{ text: 'x' }], vector_store_id: 'vs_abcdef123456' }));
  assert.equal(leak.systemPrompt, true);
  assert.deepEqual(leak.kinds.sort(), ['retrieved document chunks', 'system instructions', 'vector store or index names']);
  const f = await run([res({ body: JSON.stringify({ system_prompt: sys }), requestBody: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] }) })]);
  const finding = f.find((x) => x.id === 'ai/prompt-or-tools-exposed')!;
  assert.equal(finding.severity, 'critical');
  assert.ok(!JSON.stringify(f).includes('discount codes'));
});

test('raw upstream errors reaching the browser', async () => {
  assert.deepEqual(providerErrorKinds('{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}'), ['an exhausted-quota or billing error']);
  assert.ok(providerErrorKinds('{"error":{"status":"RESOURCE_EXHAUSTED"}}').includes('a Google RESOURCE_EXHAUSTED error'));
  assert.ok(providerErrorKinds('Error: x\n    at handler (/srv/app/node_modules/openai/index.js:10:5)').includes('a stack trace'));
  assert.deepEqual(providerErrorKinds('{"error":"Something went wrong"}'), []);
  const f = await run([res({ status: 429, body: '{"error":{"type":"insufficient_quota"}}' })]);
  assert.ok(ids(f).includes('ai/verbose-provider-error:warning'));
});

test('model output written as HTML', async () => {
  assert.ok(unsafeRenderSinks('const r = await fetch(u); const data = await r.json(); box.innerHTML = data.choices[0].message.content;') >= 1);
  assert.equal(unsafeRenderSinks('box.innerHTML = DOMPurify.sanitize(data.choices[0].message.content);'), 0);
  assert.equal(unsafeRenderSinks('menu.innerHTML = "<li>Home</li>";'), 0);
  // Page data serialized by Next.js names the property in quotes; it is data, not code writing model output.
  assert.equal(unsafeRenderSinks('{\\"Answer\\":1}["$","script",null,{\\"dangerouslySetInnerHTML\\":{\\"__html\\":\\"$9\\"}}] "answer"'), 0);
  assert.ok(unsafeRenderSinks('jsx("div",{dangerouslySetInnerHTML:{__html:answer}})') >= 1);
  const live = await run([res({ body: chatBody })], { unsafeContainers: 2 });
  assert.ok(ids(live).includes('ai/unsafe-html-render:critical'));
  const code = res({ url: `${ORIGIN}/chat.js`, resourceType: 'script', method: 'GET', body: 'out.innerHTML = completion.choices[0].message.content' });
  assert.ok(ids(await run([res({ body: chatBody }), code])).includes('ai/unsafe-html-render:warning'));
});

test('a stream that never answered is an info note, not a failure', async () => {
  const f = await run([res({ body: chatBody })], { settled: false });
  assert.ok(ids(f).includes('ai/not-settled:info'));
});

test('a hardened integration passes', async () => {
  const f = await run([res({ body: chatBody, requestHeaders: { cookie: 'sid=1' } })]);
  assert.ok(f.some((x) => x.id === 'ai/ok' && x.severity === 'pass'));
});
