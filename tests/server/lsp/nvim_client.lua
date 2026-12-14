-- Neovim's built-in LSP client against a language server on TCP, headless:
--   nvim --headless --clean -l nvim_client.lua PORT FILE
-- It opens FILE's buffer with the document the test suite uses, lets vim.lsp attach to the
-- server at 127.0.0.1:PORT, drives every feature through Neovim's own client code (its
-- diagnostics store, its formatter, its workspace-edit applier) and prints one JSON line.
local port, file = tonumber(_G.arg[1]), _G.arg[2]
local out = { messages = {} }

local function fail(why)
  out.failed = why
  io.stdout:write(vim.json.encode(out) .. "\n")
  os.exit(1)
end

vim.lsp.handlers["window/showMessage"] = function(_, result)
  table.insert(out.messages, result)
end

local buf = vim.api.nvim_create_buf(true, false)
vim.api.nvim_buf_set_name(buf, file)
vim.api.nvim_buf_set_lines(buf, 0, -1, false, {
  "def greet(name):",
  '    return "hello " + name  # TODO polish',
  "",
  'value = greet("x")',
})
vim.bo[buf].filetype = "python"
vim.api.nvim_set_current_buf(buf)

local id = vim.lsp.start({
  name = "netget",
  cmd = vim.lsp.rpc.connect("127.0.0.1", port),
  root_dir = vim.fs.dirname(file),
}, { bufnr = buf })
if not id then fail("vim.lsp.start returned nothing") end
if not vim.wait(20000, function()
  local c = vim.lsp.get_client_by_id(id)
  return c ~= nil and c.initialized
end, 20) then fail("the client never initialized") end
local client = vim.lsp.get_client_by_id(id)
out.server_info = client.server_info
out.capabilities = client.server_capabilities

local uri = vim.uri_from_bufnr(buf)
local function request(method, params)
  params.textDocument = { uri = uri }
  local answer, err = client:request_sync(method, params, 20000, buf)
  if not answer then fail(method .. ": " .. tostring(err)) end
  return { result = answer.result, error = answer.err }
end
local function at(line, character) return { line = line, character = character } end

-- Diagnostics arrive through Neovim's own handler into vim.diagnostic.
local function diagnostics()
  local found = {}
  for _, d in ipairs(vim.diagnostic.get(buf)) do
    table.insert(found, {
      line = d.lnum, character = d.col, end_line = d.end_lnum, end_character = d.end_col,
      severity = d.severity, message = d.message, code = d.code, source = d.source,
    })
  end
  return found
end
if not vim.wait(20000, function() return #vim.diagnostic.get(buf) > 0 end, 20) then
  fail("no diagnostics for the opened document")
end
out.opened_diagnostics = diagnostics()

out.hover = request("textDocument/hover", { position = at(3, 9) })
out.completion = request("textDocument/completion", { position = at(3, 11), context = { triggerKind = 1 } })
out.definition = request("textDocument/definition", { position = at(3, 9) })
out.references = request("textDocument/references", { position = at(3, 9), context = { includeDeclaration = true } })
out.symbols = request("textDocument/documentSymbol", {})
out.code_action = request("textDocument/codeAction", {
  range = { start = at(1, 30), ["end"] = at(1, 34) },
  context = { diagnostics = vim.lsp.diagnostic.from(vim.diagnostic.get(buf)) },
})
out.missing = request("textDocument/hover", { position = at(2, 0) })

-- An edit made in the buffer reaches the server as an incremental didChange, and the
-- diagnostics that come back replace the old ones. The new text has a character outside
-- the BMP before the cursor column, so the column is only right in UTF-16.
vim.api.nvim_buf_set_lines(buf, 1, 2, false, { '    return "héllo 😀 " + name' })
if not vim.wait(20000, function() return #vim.diagnostic.get(buf) == 0 end, 20) then
  fail("the diagnostics were not replaced after the change")
end
out.changed_diagnostics = diagnostics()
out.hover_after_change = request("textDocument/hover", { position = at(1, 25) })
-- A second edit after the emoji: Neovim sends its start as a UTF-16 column (25), which is
-- the `n` of `name` only if the server counts the emoji as two units.
local changed = vim.api.nvim_buf_get_lines(buf, 1, 2, false)[1]
local column = changed:find("name", 1, true) - 1
vim.api.nvim_buf_set_text(buf, 1, column, 1, column, { "my_" })
out.hover_after_insert = request("textDocument/hover", { position = at(1, 26) })

-- Rename through the request, applied by Neovim's workspace-edit code.
local rename = request("textDocument/rename", { position = at(3, 9), newName = "salute" })
out.rename = rename
if rename.result then vim.lsp.util.apply_workspace_edit(rename.result, "utf-16") end
out.after_rename = vim.api.nvim_buf_get_lines(buf, 0, -1, false)

-- Formatting through vim.lsp.buf.format, which asks, waits and applies the edits.
vim.api.nvim_buf_set_lines(buf, 2, 3, false, { "x = 1   ", "" })
vim.lsp.buf.format({ bufnr = buf, async = false, timeout_ms = 20000, id = id })
out.after_format = vim.api.nvim_buf_get_lines(buf, 0, -1, false)

client:stop()
vim.wait(5000, function() return vim.lsp.get_client_by_id(id) == nil end, 20)
out.stopped = vim.lsp.get_client_by_id(id) == nil
io.stdout:write(vim.json.encode(out) .. "\n")
