/**
 * Optional real-browser check: cross-origin postMessage delivery and popup close.
 *
 * This is excluded from `npm test` because it needs Playwright and a Chromium binary:
 *
 *   npm install --no-save playwright
 *   npx vitest run test/browser-popup.e2e.ts
 *
 * Set CHROME_PATH if Playwright's own browser download is not present. The test starts its
 * own loopback HTTP server as the opener origin, so it needs no external network.
 */

import { describe, expect, it } from 'vitest';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

/** Load Playwright's chromium launcher without making it a required dependency. */
async function loadChromium(): Promise<
  // Playwright is an optional dependency of this test only; its full types are not installed.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  { launch: (options: Record<string, unknown>) => Promise<any>; executablePath: () => string } | undefined
> {
  const specifier = 'playwright';
  try {
    const module = (await import(specifier)) as {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      chromium?: { launch: (options: Record<string, unknown>) => Promise<any>; executablePath: () => string };
    };
    return module.chromium;
  } catch {
    return undefined;
  }
}

describe('real browser: cross-origin postMessage', () => {
  it('opener receives the code and the popup closes after ACK', async () => {
    const chromium = await loadChromium();
    if (chromium === undefined) {
      console.warn('playwright is not installed; skipping browser test');
      return;
    }
    const executablePath = process.env['CHROME_PATH'] ?? chromium.executablePath();
    if (!existsSync(executablePath)) {
      console.warn(`chromium not found at ${executablePath}; skipping browser test`);
      return;
    }

    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;

    const browser = await chromium.launch({ headless: true, executablePath, args: ['--no-sandbox'] });
    try {
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(`${origin}/health`);

      await page.setContent(`
<html><body><button id="open">open</button><pre id="log"></pre>
<script>
window.__messages = [];
window.addEventListener('message', (e) => {
  window.__messages.push({ origin: e.origin, type: e.data && e.data.type });
  document.getElementById('log').textContent = JSON.stringify(window.__messages);
  if (e.data && e.data.type === 'liveshare-auth-code' && window.__popup) {
    window.__popup.postMessage({ type: 'liveshare-auth-ack', state: e.data.state }, '${origin}');
  }
});
document.getElementById('open').onclick = () => {
  window.__popup = window.open('', 'liveshare-owner-login', 'popup=yes,width=520,height=720');
};
</script></body></html>
`);

      const popupPromise = context.waitForEvent('page');
      await page.click('#open');
      const popup = await popupPromise;
      await popup.waitForLoadState();

      await popup.setContent(`
<html><body><h1>Authorized</h1>
<script>
(function () {
  var payload = { type: 'liveshare-auth-code', state: 'teststate', code: 'testcode' };
  var target = '${origin}';
  var openerOrigin = '${origin}';
  try { if (window.opener) window.opener.postMessage(payload, target); } catch (e) {}
  window.addEventListener('message', function (event) {
    if (event.origin !== openerOrigin) return;
    if (event.source !== window.opener) return;
    var data = event.data;
    if (!data || data.type !== 'liveshare-auth-ack' || data.state !== payload.state) return;
    setTimeout(function () { window.close(); }, 150);
  });
})();
</script></body></html>
`);

      let closed = false;
      for (let i = 0; i < 30; i += 1) {
        await new Promise((resolve) => setTimeout(resolve, 200));
        if (popup.isClosed()) {
          closed = true;
          break;
        }
      }

      const messages = (await page.evaluate(
        () => (globalThis as unknown as { __messages: unknown[] }).__messages,
      )) as { origin: string; type: string }[];
      expect(messages).toHaveLength(1);
      expect(messages[0]?.type).toBe('liveshare-auth-code');
      expect(messages[0]?.origin).toBe(origin);
      expect(closed).toBe(true);
    } finally {
      await browser.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 60_000);
});
