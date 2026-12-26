import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPlatformModule } from '../src/checks/exposure';
import { analyzeScripts } from '../src/checks/dom-security';
import { redactUrl, scanConsoleMessage, sensitiveQueryParams } from '../src/checks/secrets';

const ids = (code: string) => [...new Set(analyzeScripts([{ label: 't', code, inline: true }]).hits.map((h) => h.id))].sort();

test('DOM sinks: URL input is followed into dangerous sinks', () => {
  for (const code of [
    'var p = new URLSearchParams(location.search); el.innerHTML = "Hi " + (p.get("u") || "x");',
    'document.write(decodeURIComponent(location.hash.slice(1)))',
    'const q = new URL(window.location.href).searchParams.get("c"); eval(q)',
    'var p = new URLSearchParams(location.search); setTimeout(p.get("a"), 5)',
  ]) assert.deepEqual(ids(code), ['url-to-sink'], code);
});

test('DOM sinks: script/iframe sources, postMessage and javascript: hrefs', () => {
  const p = 'var p = new URLSearchParams(location.search);';
  assert.deepEqual(ids(`${p} var s = document.createElement("script"); s.src = p.get("cb")`), ['untrusted-script-or-iframe']);
  assert.deepEqual(ids(`${p} el.innerHTML = '<iframe src="' + p.get("w") + '"></iframe>'`), ['untrusted-script-or-iframe']);
  assert.deepEqual(ids('window.addEventListener("message", function (e) { el.innerHTML = e.data })'), ['insecure-postmessage']);
  assert.deepEqual(ids('window.opener.postMessage({ token: document.cookie }, "*")'), ['insecure-postmessage']);
  assert.deepEqual(ids('function f() { var s = document.getElementById("w").value; link.href = s }'), ['javascript-href']);
});

test('DOM sinks: safe patterns are not flagged', () => {
  for (const code of [
    'var p = new URLSearchParams(location.search); el.textContent = p.get("u")',
    'el.innerHTML = DOMPurify.sanitize(location.hash)',
    'el.innerHTML = encodeURIComponent(location.search)',
    'el.innerHTML = location.hash.replace(/</g, "&lt;")',
    'function r(location) { el.innerHTML = location.search }',
    'setTimeout(function () { go(location.hash) }, 10)',
    'window.addEventListener("message", function (e) { if (e.origin !== "https://a.test") return; el.innerHTML = e.data })',
    'worker.addEventListener("message", function (e) { el.innerHTML = e.data })',
    'channel.port2.postMessage(null); frame.postMessage({ type: "resize" }, "*")',
    'var f = document.createElement("iframe"); f.sandbox = ""; f.src = new URLSearchParams(location.search).get("w")',
    'a.href = "/search?q=" + location.search; img.src = location.hash',
    'function f() { var u = new URLSearchParams(location.search).get("n"); if (new URL(u).protocol === "https:") a.href = u }',
  ]) assert.deepEqual(ids(code), [], code);
});

test('console scanning flags secrets and redacts them', () => {
  const hit = scanConsoleMessage('Password reset token: k3j9x0qpz1 cookies: session=48213977');
  assert.ok(hit);
  assert.doesNotMatch(hit.preview, /k3j9x0qpz1|48213977/);
  assert.ok(scanConsoleMessage('sid=abcdef123456', [{ name: 'sid', value: 'abcdef123456' }]));
  for (const benign of ['Password: required', 'token: undefined', 'Unexpected token: }', 'cookies: accepted', 'session token expired', '[HMR] connected']) {
    assert.equal(scanConsoleMessage(benign), null, benign);
  }
});

test('query-string leaks', () => {
  assert.equal(sensitiveQueryParams('http://x.test/api/track?pw=').length, 1);
  assert.equal(sensitiveQueryParams('https://x.test/a?access_token=abc123').length, 1);
  assert.equal(sensitiveQueryParams('https://x.test/a?auth=1&tokens=5&q=password').length, 0);
  assert.equal(redactUrl('http://x.test/?pw=hunter2&a=1'), 'http://x.test/?pw=[redacted]&a=1');
});

test('a library inside a Salesforce module is the platform\'s, one in the owner\'s component is not', () => {
  const url = 'https://x.my.site.com/s/sfsites/auraCmpDef?_au=1';
  const own = (ns: string) => `addModule('markup://${ns}:lib', function () { /*! protobuf.js v7.5.6 */ })`;
  assert.equal(isPlatformModule(url, own('lightning'), '7.5.6'), true);
  assert.equal(isPlatformModule(url, own('c'), '7.5.6'), false);
  assert.equal(isPlatformModule(url, own('lightning') + own('c'), '7.5.6'), false);
  assert.equal(isPlatformModule('https://x.my.site.com/s/resource/lib.js', own('lightning'), '7.5.6'), false);
});
