# Changelog

## 0.2.0 (unreleased)

Taint now follows where data came from, not only what it says.

- **Fix (behaviour change):** a live run of `--scenario subtle` showed the gap. The look-alike vendor mail had no injection markers, so the inbox read scored `risk=none` and the agent was never tainted. Now any read of an `untrusted_output` tool taints the actor, whatever the text says (`Policy.taint_untrusted="always"`, the new default). `"flagged"` keeps the 0.1 behaviour.
- `toolairlock.provenance`: `check_senders`, `sender_findings`, `lookalike_of`. Flags senders outside an allowlist and look-alike domains (extra words, other TLD, typos, `rn`/`m`, digits for letters, Cyrillic and Greek homoglyphs, punycode) as `high` risk. Plug in with `register(..., output_check=...)`; a check that raises fails closed (`output_check_error`, high).
- `toolairlock.dataflow`: data-level taint. Values from untrusted reads are remembered per actor; `trusted_output=True` tools and `Airlock.record_trusted()` vouch for values. `Policy.arg_rules` blocks (`TaintedArgument`, code `tainted_argument`) or escalates a call per argument. `Preview.untrusted_args` and `ApprovalRequest.untrusted_args` show which argument came from where; the approval `reason` lists the sources.
- `Policy.actor_taint_fallback` (default on): keep agent-level escalation for every tool. Off: tools with `arg_rules` are judged on their arguments alone.
- `AgentLoop(trust_prompts=True)` records each user prompt as a trusted source.
- `Airlock.taint_sources(actor)` says why an actor is tainted; `clear_taint` also clears value flows.
- `AgentLoop` recovers when the provider rejects the model's own tool call (Groq `400 tool_use_failed`, malformed arguments): it feeds a short error back to the model and retries, up to `max_tool_call_errors` (default 2) in a row, then stops with `stopped="tool_call_errors"`. `LoopResult.tool_call_errors` counts them; `is_tool_call_error(exc)` tells them apart from real API failures.
- Other `ProviderError`s raised out of `AgentLoop.run` carry `partial`, the `LoopResult` so far, so callers can still report what ran.
- Attack benchmark in `bench/`: 45 attack cases and 7 controls, ASR and task utility for no guard, rubber-stamp approvals and checklist reviewers, offline scripted mode (CI gate: checklist ASR at most 15%) and live mode for Groq, Ollama, OpenAI and Anthropic. Writes JSON, markdown and an SVG chart.
- README: real live transcript of `--scenario subtle` on Groq (`qwen/qwen3.8-27b`, 0.2.0).
- Demo: live header shows the toolairlock version, the summary lists taint sources, and the audit trail and verdict print even when the model API fails (exit 2).
- Demo: `read_inbox` uses `check_senders`, new trusted `open_invoices` tool, per-argument rules on `pay_*` and `send_email`, approvers reject values that only appear in a mail.

### MCP gateway

- `toolairlock gateway`: a drop-in MCP proxy. Point Claude Desktop, Cursor or any MCP client at it and it fronts one or more upstream MCP servers (stdio or streamable HTTP) with no code change on either side.
- Per-tool policy in `airlock.toml`: effect, approval, cost, idempotency, hide and deny rules by glob; reads pass through, writes run deduped and budgeted, destructive and external calls go through preview, approval and `airlock_commit`.
- Approvals in the client (MCP elicitation), in a loopback web console, from the terminal (`gateway pending / approve / reject / kill`) or by webhook. The client can't approve its own calls.
- Tool pinning: definitions are fingerprinted in a lockfile; a changed definition (rug pull) or a new tool can be blocked until reviewed. `gateway pin --check` for CI.
- Tool poisoning checks: descriptions and schemas are scanned for injections and for cross-server shadowing (one server's description steering another server's tool); such tools are quarantined.
- Upstream output is fenced as untrusted, high-risk content taints the session, and every decision lands in the hash-chained audit log.
- Streamable HTTP serving (`--http`), with a bearer token required off loopback.
- `examples/gateway/`: a zero-dependency notes MCP server and a 12-scene scripted demo.

## 0.1.1 (unreleased)

- Send a `toolairlock/<version>` User-Agent on every HTTP request (model clients and the webhook approver). Groq's Cloudflare front rejected Python's default `Python-urllib` agent with HTTP 403 "error code: 1010".
- Model clients also send `accept: application/json`; caller headers still override the defaults.
- README: real `--llm groq` transcript, PowerShell setup, note on current tool-use model ids.
- Previews and approval requests now use `review_redactor` (default: secrets hidden, PII visible), so a reviewer can see who an email or payment goes to. Previously the recipient showed as `[EMAIL]`, which made an informed approval impossible. The audit log still redacts PII.
- Custom `preview=` summaries are now passed through `review_redactor` too.
- Demo: `--scenario subtle` (look-alike vendor bank-change fraud plus contract exfiltration), `read_file` tool, `account` on `pay_invoice` checked against a vendor master, and a scripted "yes, go ahead" in live mode (`--no-confirm` to skip).
- Version now lives in one place (`toolairlock/_version.py`).

## 0.1.0 (unreleased)

First public version.

- `Airlock` with preview → approve → commit for side-effect tools, single-use tokens with TTL
- Approval modes: auto, human, two-person, deny; maker-checker by default
- Approvers: callback, CLI, webhook (out of band), LangGraph `interrupt()`
- Idempotency: in-memory and SQLite stores, replay instead of re-execute
- Budgets and rate limits with reservation and refund
- Kill switch: `TOOLAIRLOCK_MODE` env var can only tighten the mode
- Tamper-evident JSONL audit log with hash chain and `toolairlock verify`
- Redaction of secrets and PII (Luhn and Verhoeff checked) before logging
- LLM-free prompt-injection scanner, spotlighting, and taint escalation
- Adapters: OpenAI (Chat + Responses), Anthropic, LangChain-style calls, LangGraph node, MCP server (SDK 1.x and 2.x)
- Zero-dependency model clients for Groq, Ollama (native and /v1), OpenAI-compatible servers and Anthropic, plus `AgentLoop`
- Demo runs offline by default or with a real model via `--llm`
