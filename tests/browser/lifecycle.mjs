// Drives the console's forms in a real browser: launch, stop, start, restart,
// snapshot, delete. The Go tests post forms with a Go client, which sends no
// Origin or Sec-Fetch-* headers; this check exists because that once hid that
// every browser post was refused (Referrer-Policy: no-referrer made browsers
// send "Origin: null").
//
// Not run in CI. It needs Node and Playwright with Chromium installed outside
// this repository (cloud sessions have both). Start the dev server, then run:
//
//   LXCUI_DEV_ADDR=127.0.0.1:8099 go test -run TestDevServer -timeout 0 ./internal/web &
//   node tests/browser/lifecycle.mjs http://127.0.0.1:8099 alice
//
// It exits non-zero on the first step the console refuses.
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const [base, project] = process.argv.slice(2);
if (!base || !project) {
  console.error('usage: node tests/browser/lifecycle.mjs <base URL> <project>');
  process.exit(2);
}
const name = `browser-${Date.now().toString(36)}`;
const here = `${base}/p/${project}/instances/${name}`;

const browser = await chromium.launch();
const page = await browser.newPage();
let failed = false;

// step submits a form by clicking `button` and reports the post the browser
// actually sent: its status and the two headers the console checks.
async function step(label, button) {
  const [resp] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === 'POST'),
    page.click(button),
  ]);
  await page.waitForLoadState();
  const h = await resp.request().allHeaders();
  const ok = resp.status() < 400;
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${label}: ${resp.status()} (Origin ${h.origin ?? '-'}, Sec-Fetch-Site ${h['sec-fetch-site'] ?? '-'})`);
  if (!ok) {
    failed = true;
    throw new Error(`${label} refused`);
  }
}

try {
  await page.goto(`${base}/p/${project}/instances/new`);
  await page.fill('input[name=name]', name);
  await step('launch', 'button[type=submit]:has-text("Launch instance")');

  await page.goto(here);
  if (await page.isVisible('button[value=stop]')) {
    await step('stop', 'button[value=stop]');
  }
  await step('start', 'button[value=start]');
  await step('restart', 'button[value=restart]');

  await page.goto(`${here}/snapshots`);
  await step('snapshot', 'button:has-text("Create snapshot")');

  await page.goto(here);
  await page.fill('input[name=confirm]', name);
  await step('delete', `button:has-text("Delete ${name}")`);
} catch (e) {
  failed = true;
  console.error(e.message);
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
