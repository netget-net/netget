// chrome-remote-interface as a DevTools client, with its defaults: the protocol descriptor
// from /json/protocol and a connection to the first page's own WebSocket.
//   node cri_peer.mjs <node_modules parent> <port>
import { createRequire } from 'node:module';
import path from 'node:path';

const [root, port] = process.argv.slice(2);
const CDP = createRequire(path.join(root, 'package.json'))('chrome-remote-interface');
const out = {};
out.version = (await CDP.Version({ host: '127.0.0.1', port })).Browser;
out.targets = (await CDP.List({ host: '127.0.0.1', port })).map((t) => t.type);
const client = await CDP({ host: '127.0.0.1', port });
const { Page, Runtime, DOM } = client;
await Page.enable();
await Runtime.enable();
const loaded = Page.loadEventFired();
out.navigate = await Page.navigate({ url: 'https://example.test/cri' });
await loaded;
out.title = (await Runtime.evaluate({ expression: 'document.title', returnByValue: true })).result.value;
const document = await DOM.getDocument({ depth: -1 });
out.body = document.root.children[0].children[1].children[0].nodeValue;
try {
  await client.send('Page.captureScreenshot', {});
  out.screenshot = 'answered';
} catch (error) {
  out.screenshot = error.response ? error.response.message : String(error);
}
await client.close();
console.log(JSON.stringify(out));
