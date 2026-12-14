// Microsoft's vscode-languageserver-protocol (over vscode-jsonrpc) as an LSP client on TCP:
//   NODE_PATH=<node_modules> node client.cjs PORT URI
// It drives every feature through the library's typed requests, cancels one request with a
// CancellationToken while an earlier one is still being answered, and prints one JSON line.
const net = require("node:net");
const lsp = require("vscode-languageserver-protocol/node");

const [port, uri] = [Number(process.argv[2]), process.argv[3]];
const TEXT = [
  "def greet(name):",
  '    return "hello " + name  # TODO polish',
  "",
  'value = greet("x")',
  "slow = 1",
  "",
].join("\n");
const out = { diagnostics: [], messages: [] };

function waitFor(what, test) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      if (test()) {
        clearInterval(timer);
        resolve();
      } else if (Date.now() - started > 20000) {
        clearInterval(timer);
        reject(new Error("timed out waiting for " + what));
      }
    }, 10);
  });
}

async function main() {
  const socket = net.connect(port, "127.0.0.1");
  await new Promise((resolve, reject) => socket.once("connect", resolve).once("error", reject));
  const connection = lsp.createProtocolConnection(
    new lsp.StreamMessageReader(socket),
    new lsp.StreamMessageWriter(socket),
  );
  connection.onNotification(lsp.PublishDiagnosticsNotification.type, (p) => out.diagnostics.push(p));
  connection.onNotification(lsp.ShowMessageNotification.type, (p) => out.messages.push(p));
  connection.listen();

  // A request before initialize must be refused by the server, not answered.
  out.early = await connection
    .sendRequest(lsp.HoverRequest.type, { textDocument: { uri }, position: { line: 0, character: 5 } })
    .then(() => "answered", (e) => e.code);

  const initialized = await connection.sendRequest(lsp.InitializeRequest.type, {
    processId: process.pid,
    clientInfo: { name: "vscode-languageserver-protocol", version: "3.18.6" },
    rootUri: null,
    capabilities: {
      textDocument: {
        hover: { contentFormat: ["markdown", "plaintext"] },
        documentSymbol: { hierarchicalDocumentSymbolSupport: true },
        publishDiagnostics: { versionSupport: true },
      },
    },
  });
  out.capabilities = initialized.capabilities;
  out.server_info = initialized.serverInfo;
  await connection.sendNotification(lsp.InitializedNotification.type, {});

  await connection.sendNotification(lsp.DidOpenTextDocumentNotification.type, {
    textDocument: { uri, languageId: "python", version: 1, text: TEXT },
  });
  await waitFor("diagnostics for the opened document", () => out.diagnostics.length >= 1);

  const doc = { uri };
  const at = (line, character) => ({ line, character });
  out.hover = await connection.sendRequest(lsp.HoverRequest.type, { textDocument: doc, position: at(3, 9) });
  out.completion = await connection.sendRequest(lsp.CompletionRequest.type, {
    textDocument: doc,
    position: at(3, 11),
    context: { triggerKind: lsp.CompletionTriggerKind.Invoked },
  });
  out.definition = await connection.sendRequest(lsp.DefinitionRequest.type, { textDocument: doc, position: at(3, 9) });
  out.references = await connection.sendRequest(lsp.ReferencesRequest.type, {
    textDocument: doc,
    position: at(3, 9),
    context: { includeDeclaration: true },
  });
  out.symbols = await connection.sendRequest(lsp.DocumentSymbolRequest.type, { textDocument: doc });
  out.code_action = await connection.sendRequest(lsp.CodeActionRequest.type, {
    textDocument: doc,
    range: { start: at(1, 30), end: at(1, 34) },
    context: { diagnostics: out.diagnostics[0].diagnostics },
  });
  out.rename = await connection.sendRequest(lsp.RenameRequest.type, {
    textDocument: doc,
    position: at(3, 9),
    newName: "salute",
  });
  out.formatting = await connection.sendRequest(lsp.DocumentFormattingRequest.type, {
    textDocument: doc,
    options: { tabSize: 2, insertSpaces: true },
  });
  out.missing = await connection.sendRequest(lsp.HoverRequest.type, { textDocument: doc, position: at(2, 0) });
  out.unsupported = await connection
    .sendRequest("textDocument/semanticTokens/full", { textDocument: doc })
    .then(() => "answered", (e) => e.code);

  // The hover on `slow` takes the server a while. The request sent behind it is cancelled
  // before the server gets to it, so the library's $/cancelRequest is already waiting.
  const slow = connection.sendRequest(lsp.HoverRequest.type, { textDocument: doc, position: at(4, 1) });
  const source = new lsp.CancellationTokenSource();
  const doomed = connection
    .sendRequest(lsp.HoverRequest.type, { textDocument: doc, position: at(0, 5) }, source.token)
    .then(() => "answered", (e) => e.code);
  source.cancel();
  out.slow = await slow;
  out.cancelled = await doomed;

  // An incremental change: line 1 is replaced, and the diagnostics for version 2 follow.
  const before = out.diagnostics.length;
  await connection.sendNotification(lsp.DidChangeTextDocumentNotification.type, {
    textDocument: { uri, version: 2 },
    contentChanges: [{ range: { start: at(1, 0), end: at(1, 41) }, text: '    return "héllo 😀 " + name' }],
  });
  await waitFor("diagnostics after the change", () => out.diagnostics.length > before);
  out.hover_after_change = await connection.sendRequest(lsp.HoverRequest.type, {
    textDocument: doc,
    position: at(1, 25),
  });
  // Column 25 is the `n` of `name` only in UTF-16: the emoji before it is two code units.
  await connection.sendNotification(lsp.DidChangeTextDocumentNotification.type, {
    textDocument: { uri, version: 3 },
    contentChanges: [{ range: { start: at(1, 25), end: at(1, 25) }, text: "my_" }],
  });
  out.hover_after_insert = await connection.sendRequest(lsp.HoverRequest.type, {
    textDocument: doc,
    position: at(1, 26),
  });

  await connection.sendRequest(lsp.ShutdownRequest.type);
  out.after_shutdown = await connection
    .sendRequest(lsp.HoverRequest.type, { textDocument: doc, position: at(0, 5) })
    .then(() => "answered", (e) => e.code);
  await connection.sendNotification(lsp.ExitNotification.type);
  await new Promise((resolve) => socket.once("close", resolve));
  out.closed = true;
  connection.dispose();
}

// stdout to a pipe is asynchronous on macOS: exit only once the report is written.
let reported = false;
function report(code) {
  reported = true;
  process.stdout.write(JSON.stringify(out) + "\n", () => process.exit(code));
}
// A request still waiting when nothing else can happen: the peer closed the connection.
process.on("beforeExit", () => {
  if (!reported) {
    out.failed = "the event loop drained before the session finished: the connection closed while a request was waiting";
    report(1);
  }
});
main().then(
  () => report(0),
  (e) => {
    out.failed = String((e && e.stack) || e);
    report(1);
  },
);
