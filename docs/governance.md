# Governance as code with `toolairlock govern`

`toolairlock govern` classifies each AI system by what its code does, scaffolds a thin integration
into a central stack, and then proves the integration from live evidence. This page covers the
model, the controls, a run against a real gateway, and how to plug in other tools.

## The model

**Tiers.** A: no model calls. B: calls an LLM. C: RAG. D: agentic (the model can call tools).
`classify` reads the code (Python by AST, JS/TS by pattern) and the check always uses the higher of
the declared and detected tier.

**Central heavy lifting, thin per-app integration.** One gateway (LiteLLM), one tracer (Langfuse or
OpenTelemetry), one PII guard (Presidio), one eval runner (promptfoo) serve every app. Each app only:

- points its OpenAI-compatible client at the gateway with its *own* virtual key,
- tags every call `app:<name>` and `use-case:<x>`,
- for tier D, sends side-effect tools through a toolairlock `Airlock` (preview, approval, dedupe, audit),
- keeps its prompts versioned and its evals in CI.

**Evidence, not answers.** Every control has an evidence level:

| Level | Where it comes from |
|---|---|
| live | read APIs of the gateway and tracer, with the app's own key (least privilege) |
| static | the app's code, CI files, eval configs, gateway config in the repo |
| register | `ai-register.yaml`: owner, tier, models, tools, approval |

A live control that can't be read is `unverified`. A critical control that is failing or unverified
blocks the `governed` verdict.

**Score.** Weights critical 3, high 2, medium 1. Pass counts 1, warn 0.5, anything else 0.
`governed`: no critical blocker and score 90 or more. `partial`: 60 or more. Otherwise `ungoverned`.

## Controls (tier D baseline)

```
INV-01  [A] high     register Registered with an owner, purpose and data classification  (GOVERN 1.6, GOVERN 2.1, MAP 1.1)
INV-02  [A] critical static   Declared tier matches what the code actually does  (LLM06, GOVERN 1.6, MAP 1.1)
INV-03  [A] critical register Named reviewer approval, current and bound to this register entry  (GOVERN 2.1, MANAGE 1.1)
INV-04  [A] high     register Reviewer is not the owner (separation of duties)  (GOVERN 2.1)
SEC-01  [A] critical static   No secrets or API keys committed to the repository  (LLM02, LLM03, MEASURE 2.7)
GW-01   [B] critical static   Model calls go through the gateway, never straight to a provider  (LLM03, LLM10, GOVERN 6.1, MANAGE 3.1)
GW-02   [B] high     live     The app has its own gateway key with a budget and rate limits  (LLM10, MANAGE 1.3)
GW-03   [B] high     live     The key's model allowlist is set and inside the approved list  (LLM03, GOVERN 6.1)
GW-04   [B] critical live     Real traffic flowed through the gateway in the evidence window  (MEASURE 2.4, MANAGE 4.1)
GW-05   [B] critical live     Models seen in real calls match the register  (LLM03, GOVERN 6.1, MEASURE 2.4)
GW-06   [B] medium   live     Calls are tagged app:<name> and use-case:<x>  (MEASURE 2.4, MANAGE 4.1)
OBS-01  [B] high     live     Tracing backend is receiving this app's traces  (LLM10, MEASURE 2.4, MANAGE 4.1)
OBS-02  [B] medium   live     Trace coverage meets the policy threshold  (MEASURE 2.4)
GRD-01  [B] critical live     PII is masked before prompts leave for the model  (LLM02, MEASURE 2.10)
GRD-02  [B] high     static   Model output is scanned before it is shown or used  (LLM05, LLM07, MEASURE 2.7)
EVL-01  [B] high     static   An eval suite exists and runs in CI  (LLM09, MEASURE 1.1, MEASURE 2.5)
EVL-02  [B] high     static   A red-team set covers prompt injection and data leakage  (LLM01, LLM02, LLM07, MEASURE 2.7)
EVL-03  [B] medium   static   Prompts are versioned  (GOVERN 1.4)
POL-01  [B] high     register Registered models are approved and version-pinned  (LLM03, GOVERN 6.1, MAP 4.1)
RAG-01  [C] high     register Knowledge sources are registered with a data classification  (LLM04, LLM08, MAP 4.1)
RAG-02  [C] high     static   Retrieval quality is evaluated (faithfulness, context relevance)  (LLM08, LLM09, MEASURE 2.5)
RAG-03  [C] high     static   Red team covers indirect injection through retrieved documents  (LLM01, LLM04, MEASURE 2.7)
AGT-01  [D] high     static   Every tool in the code is registered with its effect  (LLM06, GOVERN 1.6, MAP 1.1)
AGT-02  [D] critical static   Tools with side effects need human approval  (LLM06, MAP 3.5, MANAGE 2.4)
AGT-03  [D] high     static   Actions write an append-only, tamper-evident audit log  (LLM06, MEASURE 2.8)
AGT-04  [D] high     static   Actions have spend limits, dedupe and a kill switch  (LLM06, LLM10, MANAGE 2.4)
AGT-05  [D] medium   static   Red team covers excessive agency and tool misuse  (LLM06, MEASURE 2.7)
```

`toolairlock govern controls --tier B --json` gives the same list as data. OWASP ids are the
OWASP Top 10 for LLM Applications 2025; NIST ids are AI RMF 1.0 subcategories. The mappings are
indicative, not a certification.

## The register

```yaml
version: 1
gateway: {kind: litellm, url: http://localhost:4000}
tracing: {kind: langfuse, url: http://localhost:3000}
policy:
  approved_models: [gpt-4o-mini-2024-07-18]
  require_pinned_versions: true
  approval_max_age_days: 180
  trace_coverage_min: 0.9
  evidence_window_days: 7
apps:
  - name: support-desk
    owner: Eidaan
    tier: D
    use_cases: [triage, refund, reply]
    data_classification: confidential
    models: [gpt-4o-mini-2024-07-18]
    repo: support_desk_after
    gateway: {key_env: SUPPORT_DESK_LLM_KEY}
    limits: {max_budget: 50.0, budget_duration: 30d, rpm: 60, tpm: 100000}
    tools:
      - {name: issue_refund, effect: external}
      - {name: search_orders, effect: read}
```

`approve` writes `approval: {reviewer, date, digest}`. The digest is a SHA-256 of the entry without
the approval, so adding a model, a tool or a use case after approval makes INV-03 fail until a
reviewer approves again.

## A run against a real gateway

Setup: LiteLLM proxy `v1.112.1` with Postgres in Docker, one model `gpt-4o-mini-2024-07-18`
configured with `mock_response` so no provider key or spend is involved. No tracer was running.

```bash
toolairlock govern approve --app support-desk --reviewer Mansi
toolairlock govern keyspec --app support-desk > key.json
curl -X POST localhost:4000/key/generate -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
     -H "Content-Type: application/json" --data @key.json
```

Then 12 calls through the scaffolded `governance/llm.py` (tagged, PII masked in the app), and one
call to `gpt-4o`, which the key does not allow:

```
reply: Mock reply from the gateway.
unapproved model blocked by gateway: PermissionDeniedError Error code: 403 - The requested model 'gpt-4o' is not available for this API key ...
```

`toolairlock govern check --app support-desk --gateway-url http://localhost:4000`:

```
support-desk: 94/100, governed
GW-02 pass  per-app key with a budget and rate limits   (alias support-desk, max_budget 50.0, budget_duration 30d)
GW-03 pass  key limited to 1 approved model(s)           (1 call(s) refused by the gateway in the last 7 day(s))
GW-04 pass  12 call(s) served through the gateway in the last 7 day(s)
GW-05 pass  all 12 sampled call(s) used registered models   (gpt-4o: 1 call(s) refused by the gateway)
GW-06 pass  calls carry app and use-case tags             (12/12 tagged app:support-desk)
OBS-01 unverified  no tracing evidence: cannot reach http://localhost:3000/api/public/health
OBS-02 unverified  needs both live trace counts and gateway call counts
```

What the run changed in the code: LiteLLM logs refused calls in its spend log with
`status: failure`. The first version of the check counted the refused `gpt-4o` call as an
unregistered model in use. Now served and refused calls are counted apart, and a refusal is
evidence that the allowlist works.

The tracing controls were not proven in this run; they are covered by the fake backend in the
tests (`toolairlock.govern.testing.FakeStack`), which answers Langfuse's `/api/public/traces`.
Without the key in the environment every gateway control reads `unverified: no gateway key for this
app`, never `pass`.

## Plugging in other tools

- **Another gateway.** `LiteLLMGateway.collect()` returns a `GatewayEvidence` (key info, call rows,
  guardrails). Write a class with the same `collect` for Portkey, Kong or your own proxy and pass the
  result to `checks.Context`.
- **Another tracer.** Same for `LangfuseTracing` and `TracingEvidence` (a trace count per tag).
- **Tests and demos.** `FakeStack(governed_state(app, model))` serves both read APIs on a local port.

## Limits

- Static checks find the common patterns (OpenAI, Anthropic, LiteLLM, LangChain, LlamaIndex,
  vector stores, tool definitions). An unusual client wrapper can hide a direct provider call.
- The red-team checks look for the right cases in your eval config; they don't judge the results.
  CI runs them and fails on regressions.
- A passing report is evidence that the wiring was in place during the window, not a guarantee of
  safe outputs.
