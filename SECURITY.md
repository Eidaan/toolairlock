# Security

toolairlock is a safety layer, so bugs in it can matter. If you find a way to:

- run a side-effect tool without the required approvals,
- change a call's arguments after preview,
- execute the same call twice when it should replay,
- get a secret or a raw preview token into the audit log, or
- edit the audit log without `toolairlock verify` noticing,

please open a private security advisory on GitHub instead of a public issue.

## What toolairlock does not do

- The injection scanner is a cheap, deterministic first line of defence. It will miss novel attacks.
  Keep approvals on for anything that matters.
- The audit hash chain detects edits and deletions. It does not stop someone with write access from
  rewriting the whole file; ship the log to append-only storage if that is in your threat model.
- `MemoryStore` state is lost on restart. Use `SQLiteStore` (or your own `Store`) in production.
