import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isPortalRoute } from '../src/checks/hipaa-hygiene';
import { mergeFindings } from '../src/merge';
import type { Finding } from '../src/types';

const site = 'https://shop.test';
const finding = (over: Partial<Finding>): Finding => ({ id: 'headers/csp-missing', category: 'headers', severity: 'warning', title: 't', detail: 'd', remediation: 'r', routes: [`${site}/`], ...over });

test('a message that quotes its own page is still one problem', () => {
  const on = (path: string) => finding({ id: 'layout/console-errors-desktop', category: 'layout', detail: `Mixed Content: the page at '${site}${path}' requested http://cdn.test/a.js`, routes: [site + path] });
  const out = mergeFindings([on('/'), on('/item/a'), on('/item/b')], 3);
  assert.equal(out.length, 1);
  assert.equal(out[0].detail, "Mixed Content: the page at 'this page' requested http://cdn.test/a.js");
  assert.equal(out[0].items?.[0].pages?.length, 3);
});

test('an everyday word deep in an address does not make a patient page', () => {
  assert.equal(isPortalRoute('https://x.test/catalogue/category/books/health_47/index.html'), false);
  assert.equal(isPortalRoute('https://x.test/health/records'), true);
  assert.equal(isPortalRoute('https://x.test/app/patient/home'), true);
});
