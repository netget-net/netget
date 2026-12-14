// puppeteer-core as a DevTools client: connect to a browser URL, use the page it finds, open a
// second one, and print one JSON object of what puppeteer itself returned.
//   node puppeteer_peer.mjs <node_modules parent> http://127.0.0.1:<port>
import { createRequire } from 'node:module';
import path from 'node:path';

const [root, browserURL] = process.argv.slice(2);
const puppeteer = createRequire(path.join(root, 'package.json'))('puppeteer-core');
const out = {};
const browser = await puppeteer.connect({ browserURL, protocolTimeout: 20000 });
out.version = await browser.version();
const pages = await browser.pages();
out.pages = pages.map((p) => p.url());
const page = pages[0];
const response = await page.goto('https://example.test/pptr', { waitUntil: 'load', timeout: 20000 });
out.status = response.status();
out.url = page.url();
out.title = await page.title();
out.sum = await page.evaluate('1 + 1');
const missing = await page.goto('https://example.test/missing', { timeout: 20000 });
out.missing_status = missing.status();
try {
  await page.goto('https://fail.test/', { timeout: 20000 });
  out.failed = null;
} catch (error) {
  out.failed = error.message;
}
try {
  await page.evaluate('boom()');
  out.thrown = null;
} catch (error) {
  out.thrown = error.message;
}
const second = await browser.newPage();
await second.goto('https://example.test/second', { timeout: 20000 });
out.second_title = await second.title();
out.page_count = (await browser.pages()).length;
await second.close();
out.after_close = (await browser.pages()).length;
await browser.disconnect();
console.log(JSON.stringify(out));
