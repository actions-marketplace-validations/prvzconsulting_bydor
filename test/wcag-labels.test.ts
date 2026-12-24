import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { checkWcag, labelHasVisibleText } from '../src/checks/wcag';

test('symbols shown as icons are not words the label has to repeat', () => {
  assert.equal(labelHasVisibleText('▲ 1', 'Upvote Arcade Joystick (1 votes)'), true);
  assert.equal(labelHasVisibleText('★ Buy now', 'Buy now: keyboard'), true);
  assert.equal(labelHasVisibleText('ANIQLY since 2026', 'Aniqly home'), false);
  assert.equal(labelHasVisibleText('▲ 1', 'Upvote (12 votes)'), false);
  assert.equal(labelHasVisibleText('★', 'Favourite'), false);
});

test('a real label mismatch is still reported, a symbol-only one is not', async () => {
  const browser = await chromium.launch();
  try {
    const page = await (await browser.newContext()).newPage();
    const run = async (button: string) => {
      await page.setContent(`<!doctype html><html lang="en"><head><title>t</title></head><body><main>${button}</main></body></html>`);
      const out = await checkWcag({ targetUrl: 'https://x.test/', visits: [{ name: 'desktop', page }] } as never);
      return out.some((f) => f.detail.includes('label-content-name-mismatch'));
    };
    assert.equal(await run('<button aria-label="Upvote Joystick (1 votes)">▲ 1</button>'), false);
    assert.equal(await run('<button aria-label="Send message">Submit order</button>'), true);
  } finally { await browser.close(); }
});

test('evidence names the element by what is on screen, and quotes nothing on a signed-in scan', async () => {
  const browser = await chromium.launch();
  try {
    const page = await (await browser.newContext()).newPage();
    await page.setContent('<!doctype html><html lang="en"><head><title>t</title></head><body><header><a href="/" class="mr-1" aria-label="Shop home">ACME since 2026</a></header><main>x</main></body></html>');
    await page.evaluate('window.__name = (f) => f'); // the scanner defines this in every page it opens
    const detail = async (extra: object) => (await checkWcag({ targetUrl: 'https://x.test/', visits: [{ name: 'desktop', page }], ...extra } as never)).find((f) => f.id === 'a11y/wcag-violation')!.detail;
    assert.match(await detail({}), /^WCAG 2\.5\.3, rule `label-content-name-mismatch`.*\n• Header link shows “ACME since 2026” but is named “Shop home”\. Fix: Remove aria-label="Shop home".*$/s);
    assert.doesNotMatch(await detail({ authenticated: true }), /ACME|Shop home/);
  } finally { await browser.close(); }
});
