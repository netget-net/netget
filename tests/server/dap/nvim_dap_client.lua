-- nvim-dap, in headless Neovim, against a debug adapter on TCP:
--   nvim --headless --clean -l nvim_dap_client.lua PORT FILE REQUEST NVIM_DAP_DIR
-- REQUEST is launch or attach. It sets a breakpoint on line 3 of FILE through nvim-dap's own
-- breakpoint store, starts the session, and at the stop asks for the stack, scopes and
-- variables, evaluates an expression, steps once and continues to the end. One JSON line.
local port, file, request, plugin = tonumber(_G.arg[1]), _G.arg[2], _G.arg[3], _G.arg[4]
vim.opt.rtp:prepend(plugin)
local dap = require("dap")
local out = { stops = {}, output = {}, events = {} }

local function finish(failed)
  out.failed = failed
  io.stdout:write(vim.json.encode(out) .. "\n")
  os.exit(failed and 1 or 0)
end

dap.adapters.netget = { type = "server", host = "127.0.0.1", port = port }
for _, name in ipairs({ "initialized", "stopped", "continued", "terminated", "exited", "output" }) do
  dap.listeners.after["event_" .. name]["netget-test"] = function(_, body)
    table.insert(out.events, name)
    if name == "stopped" then table.insert(out.stops, body) end
    if name == "output" and body.category ~= "telemetry" then table.insert(out.output, body.output) end
    if name == "exited" then out.exit_code = body.exitCode end
    if name == "terminated" then out.terminated = true end
  end
end

local buf = vim.fn.bufadd(file)
vim.fn.bufload(buf)
vim.api.nvim_set_current_buf(buf)
require("dap.breakpoints").set({}, buf, 3)

dap.run({ type = "netget", request = request, name = "netget-test", program = file, justMyCode = true })

local function wait(what, test)
  if not vim.wait(30000, test, 20) then finish("timed out waiting for " .. what) end
end
local function session() return dap.session() end
local function call(command, arguments)
  local done, err, result = false, nil, nil
  session():request(command, arguments, function(e, r) done, err, result = true, e, r end)
  wait(command, function() return done end)
  if err then finish(command .. ": " .. vim.inspect(err)) end
  return result
end

wait("the first stop", function() return #out.stops >= 1 end)
local thread = out.stops[1].threadId
out.capabilities = session().capabilities
out.breakpoints = {}
for _, b in ipairs(require("dap.breakpoints").get()[buf] or {}) do
  table.insert(out.breakpoints, { line = b.line, verified = b.state and b.state.verified })
end
out.threads = call("threads", vim.empty_dict()).threads
local trace = call("stackTrace", { threadId = thread, startFrame = 0, levels = 20 })
out.frames = trace.stackFrames
local frame = trace.stackFrames[1]
out.scopes = call("scopes", { frameId = frame.id }).scopes
out.variables = call("variables", { variablesReference = out.scopes[1].variablesReference }).variables
out.evaluate = call("evaluate", { expression = "a + b", frameId = frame.id, context = "repl" })

-- A step through nvim-dap's own command, which waits for the next stop.
dap.step_over()
wait("the stop after the step", function() return #out.stops >= 2 end)
out.after_step = call("stackTrace", { threadId = thread, startFrame = 0, levels = 1 }).stackFrames[1]

dap.continue()
wait("the end of the program", function() return out.terminated end)
dap.terminate()
wait("the session to close", function() return dap.session() == nil end)
finish(nil)
