# `src/llm/` — notes for whoever changes it

Module documentation lives in the source (`//!` at the top of each file). This file holds what
spans files, and what was measured rather than reasoned.

## Schema-constrained answers (`answer_schema.rs`)

A network event's prompt lists the actions the model may answer with. `answer_schema.rs` turns
that same list into a JSON Schema of the whole answer, and the transport sends it to a backend
that decodes under one, so the model cannot name an action that was not offered, write a bare
action name, add comments or prose, or give one of an action's leading required fields the
wrong type.

**The path**, one call site each:

| Step | Where |
|---|---|
| Is this conversation constrained? The instance's own `answer_schema`, else the client's process-wide setting | `action_helper::server_answer_shape`, `client_answer_shape` |
| The schema for the actions offered | `ConversationHandler::generate_until_final_response` → `answer_schema::answer_schema` |
| Sent with every attempt of that conversation, corrections included | `ConversationHandler::generate_with_retry` → `OllamaClient::generate_offering_with_event` |
| Ollama: `format: <schema>`. OpenAI-compatible: `response_format: {"type": "json_schema", "json_schema": {"name": "netget_answer", "schema": …}}`. Bridge: `BridgeRequest::answer_schema` | `OllamaClient::generate_with_format_inner` |

It applies to the four conversations that answer with the JSON action envelope: a server's
event (`call_llm`, `call_llm_with_actions`), a batch of them (the same call, with the union of
the batch's actions), a client's event (`call_llm_for_client`) and the client restart check
(`client::restart_check::ask`, which takes exactly one action: `AnswerShape::OneAction`). The
operator chat, scheduled tasks and the feedback call are not constrained: they use native tool
calling, and the operator prompt teaches XML references that follow the JSON.

**The setting.** `--llm-answer-schema on|off` sets it for the process
(`OllamaClient::with_answer_schema`; the default is `answer_schema::DEFAULT_ENABLED`). An
instance overrides it with `answer_schema: true|false` (`ServerForm`, `ClientForm`, MCP
`start_server` / `start_client` / `update_server` / `update_client`; hot-applied; kept across a
restart). With it off the request is byte for byte what it was before the schema existed:
`tests/answer_schema_request_test.rs` asserts the Ollama body then carries `options` and
`stream` and nothing else.

**An endpoint that refuses the schema** (an Ollama older than 0.5 answers 400 because its
`format` is a string; an OpenAI-compatible server without structured outputs answers 400 to
`json_schema`) is sent the same request without it. If that succeeds, the endpoint and model
are remembered for the process (`answer_schema::remember_refusal`), one WARN says so, and no
later request to it carries a schema. If the repeat fails too, its error is the one reported
and nothing is remembered. Only a refusal that can be about the request is retried
(`answer_schema::status_may_refuse_schema`: 400, 415, 422, 501, or a 5xx whose text names the
format); a missing model, a rejected key and a rate limit are reported as before.

### What the schema is, and the two things that are not obvious

The outer shape is the envelope `ActionResponse::from_str` reads, `{"actions": [...]}` (with
`tools` before it when the offer includes tools). Each offered action is one `anyOf` branch
built from `bridge::offered_action` — the description the bridge and the agent queue already
send — with `type` as a constant, then the action's **leading required parameters** (the
required ones its example shows before anything optional, in the example's order) typed from
their `type_hint` and required. Every other field is left free: any key, any order, any value.

1. **Only the leading required parameters are declared, because a grammar fixes key order.**
   llama.cpp's JSON-Schema converter, which Ollama uses, emits required properties first and
   optional ones after, each group in schema order, and a declared property the model has
   passed over cannot be written later. Declaring every parameter was measured and garbled
   answers: a whois reply that wrote `registrant` before `registrant_organization` then wrote
   the latter as an invented key (`"registrant_organization': ":"`), which the allowance for
   undeclared properties admits, in 3 of 10 draws — well-formed JSON, wrong content, invisible
   to every later check. The leading required parameters are written first anyway, so typing
   them costs nothing. Over the same replays the full typing bought no fewer malformed
   answers than this (none in either). `eval-results/2026-11-21-schema-constrained/README.md`,
   "Which schema", has the numbers.

2. **It never refuses what the executor accepts.** An unknown type hint is unconstrained, a
   union admits each member, every branch allows undeclared properties, and where an action's
   own `example` contradicts its declaration the example wins (the value is left untyped, and
   a required parameter the example leaves out ends the typed prefix).
   `tests/answer_schema_registry_test.rs` validates, with the `jsonschema` crate, every
   offered action's example and every event's example answer against the schema of the offer
   it appears in, over both registries. `answer_schema::declaration_disagreements` lists the
   contradictions, and the test holds their count to a baseline that may only go down.

The schema is not sent when it would be larger than `answer_schema::MAX_SCHEMA_BYTES`; the
same README has the measurement that bound comes from.

### Before changing it

- A change to the builder changes what every constrained answer can be. Re-run the registry
  test, then replay captured prompts with `eval-results/2026-11-21-schema-constrained/scripts/replay.py`
  before believing it is an improvement; `scripts/d4lib.py` carries a Python port of the builder
  that `scripts/check-port.py` holds to the schemas the binary really sends, so update the two
  together.
- Do not tighten a branch (closing `additionalProperties`, declaring or requiring more
  parameters) on the strength of a declaration: declarations are loose, the executor is the
  judge, and every property declared past the leading required ones is a place the grammar can
  force the model's fields out of the order it wanted (point 1).
- The prompt is the same with the schema on and off. It still says a `<reasoning>` block may
  precede the JSON; under a schema the model cannot write one, since the answer must start
  with `{`. Without a schema llama3.1:8b put text before the JSON in 20 of 120 replayed login
  replies; with it none could, and the answers were right as often (the README's tables).
