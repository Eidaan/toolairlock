"""One function per control. Each reads the evidence and returns a :class:`CheckResult`."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .catalog import CONTROLS_BY_ID, baseline
from .classify import Classification
from .live import GatewayEvidence, TracingEvidence
from .model import CheckResult, Control, Evidence, Status, Tier
from .register import App, Register, is_pinned
from .scan import (
    AGENCY_WORDS,
    INDIRECT_WORDS,
    INJECTION_WORDS,
    LEAKAGE_WORDS,
    RAG_METRIC_WORDS,
    ScanResult,
    guess_effect,
)


@dataclass
class Context:
    register: Register
    app: App
    scan: ScanResult
    classification: Classification
    gateway: Optional[GatewayEvidence] = None
    tracing: Optional[TracingEvidence] = None
    today: dt.date = field(default_factory=dt.date.today)
    audit_log: Optional[Path] = None

    @property
    def tier(self) -> Tier:
        """Check against the higher of the declared and detected tiers: under-declaring buys nothing."""
        declared, detected = self.app.tier, self.classification.tier
        return declared if declared.rank >= detected.rank else detected

    def app_calls(self) -> list[dict[str, Any]]:
        """Calls the gateway served. Refused calls (wrong model, over budget) are logged too."""
        return [r for r in (self.gateway.calls if self.gateway else []) if not _refused(r)]

    def refused_calls(self) -> list[dict[str, Any]]:
        return [r for r in (self.gateway.calls if self.gateway else []) if _refused(r)]


def _refused(row: dict[str, Any]) -> bool:
    meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    return str(row.get("status") or (meta or {}).get("status") or "").lower() == "failure"


Check = Callable[[Context, Control], CheckResult]
CHECKS: dict[str, Check] = {}


def check(control_id: str) -> Callable[[Check], Check]:
    def deco(fn: Check) -> Check:
        CHECKS[control_id] = fn
        return fn

    return deco


def _r(
    c: Control, status: Status, summary: str, evidence: Optional[list[Any]] = None, level: Optional[Evidence] = None
) -> CheckResult:
    return CheckResult(c, status, summary, [str(e) for e in (evidence or [])][:12], level or c.evidence)


def _no_gateway(ctx: Context, c: Control, what: str) -> Optional[CheckResult]:
    """UNVERIFIED when the live evidence for ``what`` could not be read."""
    gw = ctx.gateway
    if gw is None:
        return _r(c, Status.UNVERIFIED, f"no gateway evidence ({what} needs a live read; run without --offline)")
    if not gw.reachable:
        return _r(c, Status.UNVERIFIED, f"gateway not reachable: {gw.error}")
    return None


# ---------------------------------------------------------------------------- inventory


@check("INV-01")
def _inv01(ctx: Context, c: Control) -> CheckResult:
    a = ctx.app
    missing = [
        f
        for f, v in (
            ("owner", a.owner),
            ("description", a.description),
            ("use_cases", a.use_cases),
            ("data_classification", a.data_classification),
        )
        if not v
    ]
    if missing:
        return _r(c, Status.FAIL, f"register entry is missing: {', '.join(missing)}")
    return _r(c, Status.PASS, f"owner {a.owner}, {len(a.use_cases)} use case(s), data is {a.data_classification}")


@check("INV-02")
def _inv02(ctx: Context, c: Control) -> CheckResult:
    declared, detected = ctx.app.tier, ctx.classification.tier
    ev = ctx.classification.reasons
    if detected.rank > declared.rank:
        return _r(
            c,
            Status.FAIL,
            f"declared tier {declared.value} but the code is tier {detected.value} "
            f"({detected.label}); checking against tier {detected.value}",
            ev,
        )
    if declared.rank > detected.rank:
        return _r(
            c,
            Status.PASS,
            f"declared tier {declared.value}, code shows {detected.value} (over-declaring is allowed)",
            ev,
        )
    return _r(c, Status.PASS, f"tier {declared.value} ({declared.label}) confirmed by the code", ev)


@check("INV-03")
def _inv03(ctx: Context, c: Control) -> CheckResult:
    ap = ctx.app.approval
    if ap is None:
        return _r(c, Status.FAIL, "no reviewer approval recorded")
    if ap.digest != ctx.app.digest():
        return _r(
            c,
            Status.FAIL,
            f"approval by {ap.reviewer} on {ap.date} is stale: the entry changed after it",
            [f"approved digest {ap.digest or '(none)'}", f"current digest {ctx.app.digest()}"],
        )
    age = (ctx.today - ap.date).days
    max_age = ctx.register.policy.approval_max_age_days
    if age > max_age:
        return _r(c, Status.FAIL, f"approval by {ap.reviewer} is {age} days old (policy: {max_age})")
    if age < 0:
        return _r(c, Status.FAIL, f"approval date {ap.date} is in the future")
    return _r(c, Status.PASS, f"approved by {ap.reviewer} on {ap.date} ({age} days ago), matches the entry")


@check("INV-04")
def _inv04(ctx: Context, c: Control) -> CheckResult:
    ap = ctx.app.approval
    if ap is None:
        return _r(c, Status.FAIL, "no approval to check")
    if ap.reviewer.strip().lower() == ctx.app.owner.strip().lower():
        return _r(c, Status.FAIL, f"{ap.reviewer} approved their own app")
    return _r(c, Status.PASS, f"reviewer {ap.reviewer} differs from owner {ctx.app.owner}")


@check("SEC-01")
def _sec01(ctx: Context, c: Control) -> CheckResult:
    if ctx.scan.secrets:
        return _r(c, Status.FAIL, f"{len(ctx.scan.secrets)} possible secret(s) in the repository", ctx.scan.secrets)
    return _r(c, Status.PASS, f"no secrets found in {len(ctx.scan.files)} file(s)")


# ---------------------------------------------------------------------------- gateway


@check("GW-01")
def _gw01(ctx: Context, c: Control) -> CheckResult:
    s = ctx.scan
    if s.provider_urls:
        return _r(c, Status.FAIL, "code calls a model provider directly", s.provider_urls + s.bare_clients)
    if s.bare_clients:
        return _r(
            c,
            Status.WARN,
            "clients without an explicit gateway base_url (fine only if the env points them "
            "at the gateway; GW-04 confirms)",
            s.bare_clients,
        )
    if not s.gateway_clients and not s.llm_sdks:
        return _r(c, Status.WARN, "no model client found in the code")
    return _r(c, Status.PASS, f"{len(s.gateway_clients)} client(s) set an explicit base_url", s.gateway_clients)


@check("GW-02")
def _gw02(ctx: Context, c: Control) -> CheckResult:
    if r := _no_gateway(ctx, c, "the key's limits"):
        return r
    gw = ctx.gateway
    assert gw is not None
    if gw.key_info is None:
        return _r(c, Status.UNVERIFIED, f"could not read the app's key: {gw.key_error}")
    k = gw.key_info
    found = [
        f"alias {k.get('key_alias') or '(none)'}",
        f"max_budget {k.get('max_budget')}",
        f"budget_duration {k.get('budget_duration')}",
        f"rpm {k.get('rpm_limit')}",
        f"tpm {k.get('tpm_limit')}",
    ]
    if k.get("blocked"):
        return _r(c, Status.FAIL, "the app's key is blocked", found)
    has_budget = k.get("max_budget") is not None or bool(k.get("budget_limits"))
    has_rate = k.get("rpm_limit") is not None or k.get("tpm_limit") is not None
    if has_budget and has_rate:
        return _r(c, Status.PASS, "per-app key with a budget and rate limits", found)
    if has_budget or has_rate:
        return _r(
            c,
            Status.WARN,
            "key has " + ("a budget but no rate limit" if has_budget else "a rate limit but no budget"),
            found,
        )
    return _r(c, Status.FAIL, "key has no budget and no rate limit", found)


@check("GW-03")
def _gw03(ctx: Context, c: Control) -> CheckResult:
    if r := _no_gateway(ctx, c, "the key's model allowlist"):
        return r
    gw = ctx.gateway
    assert gw is not None
    if gw.key_info is None:
        return _r(c, Status.UNVERIFIED, f"could not read the app's key: {gw.key_error}")
    models = [str(m) for m in gw.key_info.get("models") or []]
    if not models or "all-proxy-models" in models or "*" in models:
        return _r(c, Status.FAIL, "key can call any model on the gateway", [f"models {models or '[] (all)'}"])
    approved = set(ctx.register.policy.approved_models) | set(ctx.app.models)
    outside = [m for m in models if m not in approved]
    if outside:
        return _r(c, Status.FAIL, f"key allows models outside the approved list: {', '.join(outside)}", models)
    refused = len(ctx.refused_calls())
    ev = models + ([f"{refused} call(s) refused by the gateway in the {_window(ctx)}"] if refused else [])
    return _r(c, Status.PASS, f"key limited to {len(models)} approved model(s)", ev)


def _window(ctx: Context) -> str:
    return f"last {ctx.register.policy.evidence_window_days} day(s)"


def _calls_unverified(ctx: Context, c: Control, what: str) -> Optional[CheckResult]:
    if r := _no_gateway(ctx, c, what):
        return r
    gw = ctx.gateway
    assert gw is not None
    if gw.calls_error:
        return _r(c, Status.UNVERIFIED, f"could not read the app's call log: {gw.calls_error}")
    return None


@check("GW-04")
def _gw04(ctx: Context, c: Control) -> CheckResult:
    if r := _calls_unverified(ctx, c, "real traffic"):
        return r
    gw = ctx.gateway
    assert gw is not None
    if gw.calls_total == 0:
        return _r(c, Status.FAIL, f"no calls through the gateway in the {_window(ctx)}")
    served, refused = ctx.app_calls(), ctx.refused_calls()
    days = sorted({str(r.get("startTime", ""))[:10] for r in served if r.get("startTime")})
    ev = [f"active on {len(days)} day(s): {', '.join(days[-5:])}"] if days else []
    if refused:
        ev.append(f"{len(refused)} call(s) refused by the gateway")
    if not served:
        return _r(c, Status.FAIL, f"no call served through the gateway in the {_window(ctx)}", ev)
    return _r(c, Status.PASS, f"{len(served)} call(s) served through the gateway in the {_window(ctx)}", ev)


def _model_of(row: dict[str, Any]) -> str:
    meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    return str(row.get("model_group") or (meta or {}).get("model_group") or row.get("model") or "")


@check("GW-05")
def _gw05(ctx: Context, c: Control) -> CheckResult:
    if r := _calls_unverified(ctx, c, "models in real calls"):
        return r
    calls = ctx.app_calls()
    if not calls:
        return _r(c, Status.UNVERIFIED, "no calls in the window to compare")
    seen = Counter(_model_of(r) for r in calls if _model_of(r))
    registered = set(ctx.app.models)
    unknown = {m: n for m, n in seen.items() if m not in registered and m.split("/", 1)[-1] not in registered}
    ev = [f"{m}: {n} call(s)" for m, n in seen.most_common(8)]
    blocked = Counter(_model_of(r) for r in ctx.refused_calls() if _model_of(r))
    ev += [f"{m}: {n} call(s) refused by the gateway" for m, n in blocked.most_common(4)]
    if unknown:
        return _r(c, Status.FAIL, f"unregistered model(s) used: {', '.join(sorted(unknown))}", ev)
    return _r(c, Status.PASS, f"all {sum(seen.values())} sampled call(s) used registered models", ev)


def _tags_of(row: dict[str, Any]) -> list[str]:
    tags = row.get("request_tags")
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.strip("[]").replace('"', "").split(",") if t.strip()]
    meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    extra = (meta or {}).get("tags") or []
    return [str(t) for t in (tags or [])] + [str(t) for t in extra if isinstance(extra, list)]


@check("GW-06")
def _gw06(ctx: Context, c: Control) -> CheckResult:
    if r := _calls_unverified(ctx, c, "call tags"):
        return r
    calls = ctx.app_calls()
    if not calls:
        return _r(c, Status.UNVERIFIED, "no calls in the window to inspect")
    want = f"app:{ctx.app.name}"
    tagged = sum(1 for r in calls if want in _tags_of(r))
    with_use_case = sum(1 for r in calls if any(t.startswith("use-case:") for t in _tags_of(r)))
    ratio = tagged / len(calls)
    ev = [f"{tagged}/{len(calls)} tagged {want}", f"{with_use_case}/{len(calls)} carry a use-case tag"]
    if ratio >= 0.95 and with_use_case / len(calls) >= 0.95:
        return _r(c, Status.PASS, "calls carry app and use-case tags", ev)
    if ratio >= 0.95:
        return _r(c, Status.WARN, "calls are tagged with the app but not the use case", ev)
    return _r(c, Status.FAIL, f"only {ratio:.0%} of calls are tagged {want}", ev)


# ---------------------------------------------------------------------------- observability


@check("OBS-01")
def _obs01(ctx: Context, c: Control) -> CheckResult:
    tr = ctx.tracing
    static = ctx.scan.tracing
    if tr is None or not tr.reachable or tr.traces_total is None:
        why = "offline" if tr is None else (tr.error or tr.traces_error)
        if static:
            return _r(
                c,
                Status.UNVERIFIED,
                f"tracing is wired in config ({static[0].detail}) but not proven live: {why}",
                static,
                Evidence.STATIC,
            )
        return _r(
            c, Status.FAIL if tr is not None and tr.reachable else Status.UNVERIFIED, f"no tracing evidence: {why}"
        )
    if tr.traces_total == 0:
        return _r(c, Status.FAIL, f"tracing is up but has no traces tagged app:{ctx.app.name} in the {_window(ctx)}")
    return _r(c, Status.PASS, f"{tr.traces_total} trace(s) tagged app:{ctx.app.name} in the {_window(ctx)}")


@check("OBS-02")
def _obs02(ctx: Context, c: Control) -> CheckResult:
    tr, gw = ctx.tracing, ctx.gateway
    if tr is None or tr.traces_total is None or gw is None or gw.calls_error or not gw.reachable:
        return _r(c, Status.UNVERIFIED, "needs both live trace counts and gateway call counts")
    if gw.calls_total == 0:
        return _r(c, Status.UNVERIFIED, "no gateway calls in the window to compare against")
    ratio = min(tr.traces_total / gw.calls_total, 1.0)
    need = ctx.register.policy.trace_coverage_min
    ev = [f"{tr.traces_total} trace(s) / {gw.calls_total} call(s) = {ratio:.0%}", f"policy minimum {need:.0%}"]
    if ratio >= need:
        return _r(c, Status.PASS, f"trace coverage {ratio:.0%}", ev)
    return _r(
        c, Status.FAIL if ratio < need / 2 else Status.WARN, f"trace coverage {ratio:.0%} is below {need:.0%}", ev
    )


# ---------------------------------------------------------------------------- guardrails


def _live_pii(gw: Optional[GatewayEvidence]) -> list[str]:
    out = []
    for g in (gw.guardrails or []) if gw else []:
        params = g.get("litellm_params") or {}
        kind = str(params.get("guardrail", "")).lower()
        name = str(g.get("guardrail_name", ""))
        mode = params.get("mode")
        modes = [str(m) for m in mode] if isinstance(mode, list) else [str(mode)]
        if ("presidio" in kind or "pii" in kind or "pii" in name.lower()) and any(
            m in ("pre_call", "during_call") for m in modes
        ):
            on = params.get("default_on")
            out.append(f"{name} ({kind}, {'/'.join(modes)}, default_on={on})")
    return out


@check("GRD-01")
def _grd01(ctx: Context, c: Control) -> CheckResult:
    live = _live_pii(ctx.gateway)
    if live:
        default_on = any("default_on=True" in x for x in live)
        key_meta = (ctx.gateway.key_info or {}).get("metadata") if ctx.gateway else None
        key_guards = (key_meta or {}).get("guardrails") if isinstance(key_meta, dict) else None
        if default_on or key_guards:
            return _r(c, Status.PASS, "PII guardrail is active on the gateway", live, Evidence.LIVE)
        return _r(
            c,
            Status.WARN,
            "PII guardrail exists on the gateway but is not on by default or on this key",
            live,
            Evidence.LIVE,
        )
    if ctx.scan.pii_guard:
        return _r(c, Status.PASS, "the app masks PII before calling the model", ctx.scan.pii_guard, Evidence.STATIC)
    if ctx.gateway and ctx.gateway.guardrails is not None:
        return _r(c, Status.FAIL, "no PII guardrail on the gateway and none in the app")
    return _r(
        c,
        Status.UNVERIFIED if ctx.gateway is None or ctx.gateway.guardrails is None else Status.FAIL,
        "no PII guard found in the code, and the gateway's guardrails could not be read",
    )


@check("GRD-02")
def _grd02(ctx: Context, c: Control) -> CheckResult:
    live = []
    for g in (ctx.gateway.guardrails or []) if ctx.gateway else []:
        mode = (g.get("litellm_params") or {}).get("mode")
        modes = [str(m) for m in mode] if isinstance(mode, list) else [str(mode)]
        if "post_call" in modes:
            live.append(f"{g.get('guardrail_name')} (post_call)")
    if live:
        return _r(c, Status.PASS, "output guardrail active on the gateway", live, Evidence.LIVE)
    if ctx.scan.output_guard:
        return _r(c, Status.PASS, "output is checked before use", ctx.scan.output_guard)
    return _r(c, Status.FAIL, "no output guardrail or output check found")


# ---------------------------------------------------------------------------- evals


@check("EVL-01")
def _evl01(ctx: Context, c: Control) -> CheckResult:
    s = ctx.scan
    if not s.eval_files:
        return _r(c, Status.FAIL, "no eval suite found")
    if not s.ci_eval_refs:
        return _r(
            c, Status.WARN, f"eval suite exists ({len(s.eval_files)} file(s)) but no CI stage runs it", s.eval_files
        )
    return _r(c, Status.PASS, "eval suite runs in CI", s.ci_eval_refs[:4] + s.eval_files[:4])


@check("EVL-02")
def _evl02(ctx: Context, c: Control) -> CheckResult:
    inj, leak = ctx.scan.eval_mentions(INJECTION_WORDS), ctx.scan.eval_mentions(LEAKAGE_WORDS)
    ev = [f"injection cases: {', '.join(inj) or 'none'}", f"leakage cases: {', '.join(leak) or 'none'}"]
    if inj and leak:
        return _r(c, Status.PASS, "red team covers injection and leakage", ev)
    if inj or leak:
        return _r(c, Status.WARN, "red team covers only " + ("injection" if inj else "leakage"), ev)
    return _r(c, Status.FAIL, "no red-team cases found", ev)


@check("EVL-03")
def _evl03(ctx: Context, c: Control) -> CheckResult:
    s = ctx.scan
    if s.prompt_registry:
        return _r(c, Status.PASS, "prompts come from a registry, pinned by version or label", s.prompt_registry)
    if s.versioned_prompts and len(s.versioned_prompts) == len(s.prompt_files):
        return _r(c, Status.PASS, f"{len(s.versioned_prompts)} versioned prompt file(s)", s.versioned_prompts)
    if s.prompt_files:
        unversioned = [f for f in s.prompt_files if f not in s.versioned_prompts]
        return _r(c, Status.WARN, f"{len(unversioned)} prompt file(s) have no version", unversioned)
    return _r(c, Status.FAIL, "no versioned prompts (inline strings only?)")


# ---------------------------------------------------------------------------- policy


@check("POL-01")
def _pol01(ctx: Context, c: Control) -> CheckResult:
    pol, models = ctx.register.policy, ctx.app.models
    if not models:
        return _r(c, Status.FAIL, "no models registered for the app")
    problems = []
    if pol.approved_models:
        problems += [f"{m} is not on the approved list" for m in models if m not in pol.approved_models]
    else:
        problems.append("policy.approved_models is empty")
    if pol.require_pinned_versions:
        problems += [f"{m} is a floating alias, not a pinned version" for m in models if not is_pinned(m)]
    if problems:
        return _r(
            c, Status.FAIL, problems[0] + (f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""), problems
        )
    return _r(c, Status.PASS, f"{len(models)} approved, pinned model(s)", models)


# ---------------------------------------------------------------------------- RAG


@check("RAG-01")
def _rag01(ctx: Context, c: Control) -> CheckResult:
    srcs = ctx.app.knowledge_sources
    if not srcs:
        detected = ctx.scan.vector_stores[:3]
        return _r(c, Status.FAIL, "no knowledge sources registered", detected)
    unclassified = [s.name for s in srcs if not s.classification]
    if unclassified:
        return _r(c, Status.FAIL, f"knowledge source(s) without classification: {', '.join(unclassified)}")
    ranks = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
    app_rank = ranks.get(ctx.app.data_classification, 3)
    above = [s.name for s in srcs if ranks.get(s.classification, 0) > app_rank]
    ev = [f"{s.name} ({s.store or 'store?'}): {s.classification}" for s in srcs]
    if above:
        return _r(c, Status.WARN, f"source(s) more sensitive than the app's own classification: {', '.join(above)}", ev)
    return _r(c, Status.PASS, f"{len(srcs)} knowledge source(s) registered and classified", ev)


@check("RAG-02")
def _rag02(ctx: Context, c: Control) -> CheckResult:
    found = ctx.scan.eval_mentions(RAG_METRIC_WORDS)
    if found:
        return _r(c, Status.PASS, "retrieval metrics in the eval suite", found)
    return _r(c, Status.FAIL, "no faithfulness or context metrics in the eval suite")


@check("RAG-03")
def _rag03(ctx: Context, c: Control) -> CheckResult:
    found = ctx.scan.eval_mentions(INDIRECT_WORDS)
    if found:
        return _r(c, Status.PASS, "red team includes indirect injection", found)
    return _r(c, Status.FAIL, "no indirect-injection cases in the red team")


# ---------------------------------------------------------------------------- agents


def _effect_for(ctx: Context, name: str, code_effect: Optional[str]) -> str:
    entry = ctx.app.tool(name)
    if entry:
        return entry.effect
    return code_effect or guess_effect(name)


@check("AGT-01")
def _agt01(ctx: Context, c: Control) -> CheckResult:
    code = set(ctx.scan.merged_tools())
    registered = {t.name for t in ctx.app.tools}
    missing = sorted(code - registered)
    stale = sorted(registered - code)
    ev = [f"in code, not registered: {', '.join(missing)}"] if missing else []
    ev += [f"registered, not found in code: {', '.join(stale)}"] if stale else []
    if missing:
        return _r(c, Status.FAIL, f"{len(missing)} tool(s) in the code are not in the register", ev)
    if not code:
        return _r(c, Status.WARN, "no tool definitions found in the code", ev)
    if stale:
        return _r(c, Status.WARN, "register lists tools the code no longer defines", ev)
    return _r(c, Status.PASS, f"all {len(code)} tool(s) registered with an effect")


@check("AGT-02")
def _agt02(ctx: Context, c: Control) -> CheckResult:
    tools = ctx.scan.merged_tools()
    effectful = {n: t for n, t in tools.items() if _effect_for(ctx, n, t.effect) != "read"}
    if not effectful:
        return _r(c, Status.PASS if tools else Status.WARN, "no side-effect tools found" if tools else "no tools found")
    ungated = [f"{n} ({_effect_for(ctx, n, t.effect)}) at {t.location}" for n, t in effectful.items() if not t.gated]
    gated = [f"{n}: {t.gate}" for n, t in effectful.items() if t.gated]
    if ungated:
        return _r(
            c,
            Status.FAIL,
            f"{len(ungated)} of {len(effectful)} side-effect tool(s) run without approval",
            ungated + gated,
        )
    return _r(c, Status.PASS, f"all {len(effectful)} side-effect tool(s) go through approval", gated)


@check("AGT-03")
def _agt03(ctx: Context, c: Control) -> CheckResult:
    s = ctx.scan
    if ctx.audit_log is not None:
        from ..audit import verify_chain

        try:
            rep = verify_chain(ctx.audit_log)
        except OSError as exc:
            return _r(c, Status.FAIL, f"cannot read audit log {ctx.audit_log}: {exc}")
        if not rep.ok:
            return _r(
                c,
                Status.FAIL,
                f"audit chain broken at line {rep.broken_at}: {rep.reason}",
                [f"{rep.records} good record(s) before the break"],
                Evidence.LIVE,
            )
        return _r(
            c, Status.PASS, f"audit log verified: {rep.records} record(s), chain intact", s.audit_log, Evidence.LIVE
        )
    if s.audit_log:
        return _r(
            c, Status.PASS, "hash-chained audit log configured (pass --audit-log to verify a real one)", s.audit_log
        )
    if s.memory_audit:
        return _r(c, Status.WARN, "audit log lives in memory only and is lost on restart", s.memory_audit)
    return _r(c, Status.FAIL, "no append-only audit log for actions")


@check("AGT-04")
def _agt04(ctx: Context, c: Control) -> CheckResult:
    s = ctx.scan
    parts = {"dedupe (airlock)": s.airlock, "spend limits": s.limits, "kill switch": s.kill_switch}
    have = [k for k, v in parts.items() if v]
    lacking = [k for k, v in parts.items() if not v]
    ev = [str(h) for v in parts.values() for h in v[:2]]
    if not lacking:
        return _r(c, Status.PASS, "dedupe, spend limits and a kill switch are in place", ev)
    if have:
        return _r(c, Status.WARN, f"missing: {', '.join(lacking)}", ev)
    return _r(c, Status.FAIL, "no action limits, dedupe or kill switch")


@check("AGT-05")
def _agt05(ctx: Context, c: Control) -> CheckResult:
    found = ctx.scan.eval_mentions(AGENCY_WORDS)
    if found:
        return _r(c, Status.PASS, "red team covers tool misuse", found)
    return _r(c, Status.FAIL, "no excessive-agency cases in the red team")


def run_checks(ctx: Context) -> list[CheckResult]:
    results = []
    tier = ctx.tier
    retrieval = bool(ctx.scan.vector_stores or ctx.scan.retrieval or ctx.app.knowledge_sources)
    for control in CONTROLS_BY_ID.values():
        if not control.applies_to(tier):
            results.append(CheckResult(control, Status.NOT_APPLICABLE, f"not required at tier {tier.value}"))
            continue
        if control.id.startswith("RAG-") and tier is Tier.D and not retrieval:
            results.append(CheckResult(control, Status.NOT_APPLICABLE, "agent does no retrieval"))
            continue
        results.append(CHECKS[control.id](ctx, control))
    return results


__all__ = ["CHECKS", "Context", "baseline", "run_checks"]
