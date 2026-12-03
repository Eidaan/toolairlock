# Changelog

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
