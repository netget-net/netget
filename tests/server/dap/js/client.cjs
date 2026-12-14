// Microsoft's @vscode/debugadapter-testsupport DebugClient against a debug adapter on TCP:
//   NODE_PATH=<node_modules> node client.cjs PORT PROGRAM
// hitBreakpoint runs the library's own initialize / launch / setBreakpoints /
// configurationDone sequence and checks where the program stopped; then the stack, scopes,
// variables, an evaluation, a refused evaluation, an unsupported request, a step, output and
// the end of the program. Prints one JSON line.
const { DebugClient } = require("@vscode/debugadapter-testsupport");

const [port, program] = [Number(process.argv[2]), process.argv[3]];
const out = {};

async function main() {
  const dc = new DebugClient("node", "unused", "netget");
  // Everything the adapter says is recorded, so the test can see the order.
  out.events = [];
  for (const name of ["initialized", "stopped", "continued", "output", "exited", "terminated"]) {
    dc.on(name, (event) => out.events.push(name === "output" ? `output:${event.body.output}` : name));
  }
  await dc.start(port);

  await dc.hitBreakpoint({ program, stopOnEntry: false }, { path: program, line: 3 });

  out.threads = (await dc.threadsRequest()).body.threads;
  const trace = await dc.stackTraceRequest({ threadId: out.threads[0].id, startFrame: 0, levels: 20 });
  out.frames = trace.body.stackFrames;
  out.total_frames = trace.body.totalFrames;
  out.scopes = (await dc.scopesRequest({ frameId: out.frames[0].id })).body.scopes;
  out.variables = (await dc.variablesRequest({ variablesReference: out.scopes[0].variablesReference })).body.variables;
  out.children = (await dc.variablesRequest({ variablesReference: out.variables[1].variablesReference })).body.variables;
  out.evaluate = (await dc.evaluateRequest({ expression: "a + b", frameId: out.frames[0].id, context: "repl" })).body;
  out.refused = await dc
    .evaluateRequest({ expression: "boom()", frameId: out.frames[0].id, context: "repl" })
    .then(() => "answered", (e) => e.message);
  out.unsupported = await dc.customRequest("restartFrame", { frameId: 1 }).then(() => "answered", (e) => e.message);

  // A step: the response, then the stop where it landed.
  const stepped = dc.waitForEvent("stopped");
  await dc.nextRequest({ threadId: out.threads[0].id });
  out.step_stop = (await stepped).body;
  out.after_step = (await dc.stackTraceRequest({ threadId: out.threads[0].id, startFrame: 0, levels: 1 })).body.stackFrames[0];

  // Continue to the end: the program's output, its exit and the end of the session.
  const ended = Promise.all([dc.assertOutput("stdout", "sum is 42"), dc.waitForEvent("exited"), dc.waitForEvent("terminated")]);
  await dc.continueRequest({ threadId: out.threads[0].id });
  const [, exited] = await ended;
  out.exit_code = exited.body.exitCode;

  // disconnect is answered and the adapter closes; stop() would send a second one.
  out.disconnected = (await dc.disconnectRequest({})).success;
  dc.stopAdapter();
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
