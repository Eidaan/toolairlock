"""The :class:`Airlock`: every tool call passes through it.

Flow for a side-effect tool::

    preview(tool, args)  ->  Preview(token, summary)      # nothing has happened yet
    approve(token, ...)                                   # optional, out of band
    commit(token)        ->  CallResult                   # runs at most once

The arguments are frozen at preview time and stored server side, so whatever reads the
token (an LLM, a webhook) cannot change what will run. Read tools skip preview and run
straight away, but still pass kill switch, policy, budgets and audit.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import logging
import os
import secrets
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Optional, TypeVar, Union, overload

from . import errors as E
from .approvals import Approver
from .audit import AuditSink, MemoryAuditLog, token_ref
from .budget import BudgetLedger, Limit, Reservation
from .dataflow import FlowLedger
from .injection import Finding, InjectionReport, Risk, scan, spotlight
from .policy import Policy
from .redact import Redactor
from .schema import parameters_schema
from .store import MemoryStore, PendingCall, Store
from .types import (
    ApprovalDecision,
    ApprovalMode,
    ApprovalRequest,
    CallResult,
    CostFn,
    Effect,
    Mode,
    OutputCheckFn,
    Preview,
    PreviewFn,
    ToolSpec,
)

log = logging.getLogger("toolairlock")

F = TypeVar("F", bound=Callable[..., Any])

ENV_MODE = "TOOLAIRLOCK_MODE"


def canonical_args(args: dict[str, Any]) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)


def derive_key(tool: str, args: dict[str, Any], explicit: Optional[str] = None) -> str:
    material = f"{tool}\x00explicit\x00{explicit}" if explicit else f"{tool}\x00{canonical_args(args)}"
    return hashlib.sha256(material.encode()).hexdigest()[:32]


def _iter_strings(value: Any, depth: int = 0) -> Iterable[str]:
    if depth > 10:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _iter_strings(v, depth + 1)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _iter_strings(v, depth + 1)


@dataclass
class _Commit:
    call: PendingCall
    spec: ToolSpec
    approvers: tuple[str, ...]
    reservation: Optional[Reservation]


class Airlock:
    """Guards tool calls with previews, approvals, idempotency, budgets, a kill switch and audit.

    ``mode`` defaults to :attr:`Mode.DRY_RUN`: nothing with side effects runs until you opt in
    with ``Mode.LIVE``. The ``TOOLAIRLOCK_MODE`` environment variable can only make the mode
    *stricter*, so ops can stop a fleet of agents without a deploy.
    """

    def __init__(
        self,
        *,
        mode: Union[Mode, str] = Mode.DRY_RUN,
        policy: Optional[Policy] = None,
        approvers: Optional[list[Approver]] = None,
        store: Optional[Store] = None,
        audit: Optional[AuditSink] = None,
        limits: Optional[list[Limit]] = None,
        redactor: Optional[Redactor] = None,
        review_redactor: Optional[Redactor] = None,
        env_var: str = ENV_MODE,
        clock: Callable[[], float] = time.time,
    ):
        self._mode = Mode(mode)
        self.policy = policy or Policy()
        self.approvers: list[Approver] = list(approvers or [])
        self.store: Store = store or MemoryStore()
        self.audit: AuditSink = audit or MemoryAuditLog()
        self.budget = BudgetLedger(limits)
        self.redactor = redactor or Redactor()
        # What approvers and the model see in a preview. A reviewer has to see *who* an email or payment
        # goes to, so PII (emails, phones, IDs) stays visible here; secrets and card numbers are still
        # hidden. The audit log uses ``redactor`` and redacts PII too.
        self.review_redactor = review_redactor or Redactor(redact_pii=False)
        self.env_var = env_var
        self._clock = clock
        self._tools: dict[str, ToolSpec] = {}
        self._kill_reason: Optional[str] = None
        self._tainted: dict[str, list[str]] = {}
        self.flows = FlowLedger()
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ registration

    @overload
    def tool(self, func: F) -> F: ...

    @overload
    def tool(
        self,
        func: None = None,
        *,
        effect: Union[Effect, str] = ...,
        name: Optional[str] = ...,
        description: Optional[str] = ...,
        idempotent: bool = ...,
        preview: Optional[PreviewFn] = ...,
        cost: Union[float, CostFn] = ...,
        approval: Optional[Union[ApprovalMode, str]] = ...,
        untrusted_output: bool = ...,
        output_check: Optional[OutputCheckFn] = ...,
        trusted_output: bool = ...,
        scan_args: bool = ...,
    ) -> Callable[[F], F]: ...

    def tool(self, func: Optional[F] = None, **kwargs: Any) -> Any:
        """Register a function as a guarded tool.

        Used bare (``@airlock.tool``) the tool is treated as :attr:`Effect.READ`. The
        decorated function keeps working when called directly in Python, but now goes
        through the airlock; use :meth:`call` / :meth:`preview` for full control.
        """

        def deco(fn: F) -> F:
            spec = self.register(fn, **kwargs)

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*a: Any, **kw: Any) -> Any:
                    bound = inspect.signature(fn).bind(*a, **kw)
                    return (await self.acall(spec.name, dict(bound.arguments))).value

                async_wrapper.__airlock_spec__ = spec  # type: ignore[attr-defined]
                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def wrapper(*a: Any, **kw: Any) -> Any:
                bound = inspect.signature(fn).bind(*a, **kw)
                return self.call(spec.name, dict(bound.arguments)).value

            wrapper.__airlock_spec__ = spec  # type: ignore[attr-defined]
            return wrapper  # type: ignore[return-value]

        return deco(func) if func is not None else deco

    def register(
        self,
        func: Callable[..., Any],
        *,
        effect: Union[Effect, str] = Effect.READ,
        name: Optional[str] = None,
        description: Optional[str] = None,
        idempotent: bool = False,
        preview: Optional[PreviewFn] = None,
        cost: Union[float, CostFn] = 0.0,
        approval: Optional[Union[ApprovalMode, str]] = None,
        untrusted_output: bool = False,
        output_check: Optional[OutputCheckFn] = None,
        trusted_output: bool = False,
        scan_args: bool = True,
    ) -> ToolSpec:
        tool_name = name or func.__name__
        if tool_name in self._tools:
            raise E.ConfigError(f"tool {tool_name!r} is already registered")
        if trusted_output and (untrusted_output or output_check is not None):
            raise E.ConfigError(f"tool {tool_name!r} can't be both trusted_output and untrusted_output")
        spec = ToolSpec(
            name=tool_name,
            func=func,
            effect=Effect(effect),
            description=(description if description is not None else inspect.getdoc(func) or "").strip(),
            idempotent=idempotent,
            preview=preview,
            cost=cost,
            approval=ApprovalMode(approval) if approval is not None else None,
            untrusted_output=untrusted_output or output_check is not None,
            output_check=output_check,
            trusted_output=trusted_output,
            scan_args=scan_args,
            parameters=parameters_schema(func),
        )
        self._tools[tool_name] = spec
        log.debug("registered tool %s (%s)", tool_name, spec.effect.value)
        return spec

    @property
    def tools(self) -> dict[str, ToolSpec]:
        return dict(self._tools)

    def spec(self, name: str) -> ToolSpec:
        try:
            return self._tools[name]
        except KeyError:
            raise E.UnknownTool(f"no tool named {name!r}") from None

    # ------------------------------------------------------------------ mode / kill switch

    @property
    def mode(self) -> Mode:
        """Effective mode: the strictest of code, environment and kill switch."""
        mode = self._mode
        env = os.environ.get(self.env_var, "").strip().lower()
        if env:
            try:
                mode = mode.stricter(Mode(env))
            except ValueError:
                log.warning("ignoring %s=%r; falling back to read_only", self.env_var, env)
                mode = Mode.READ_ONLY
        if self._kill_reason is not None:
            mode = Mode.READ_ONLY
        return mode

    def engage_kill_switch(self, reason: str = "manual") -> None:
        self._kill_reason = reason
        self._audit("kill_switch", reason=reason, state="engaged")
        log.warning("kill switch engaged: %s", reason)

    def release_kill_switch(self) -> None:
        self._kill_reason = None
        self._audit("kill_switch", state="released")

    # ------------------------------------------------------------------ taint

    def is_tainted(self, actor: str) -> bool:
        return bool(self._tainted.get(actor))

    def taint_sources(self, actor: str) -> list[str]:
        """Why ``actor`` is tainted, one entry per untrusted read, e.g. ``"read_inbox (high: lookalike_sender)"``."""
        with self._lock:
            return list(dict.fromkeys(self._tainted.get(actor, [])))

    def clear_taint(self, actor: str) -> None:
        """Forget what ``actor`` has read: both the agent-level taint and the value flows."""
        self._tainted.pop(actor, None)
        self.flows.clear(actor)

    def record_trusted(self, value: Any, *, actor: str = "agent", source: str = "user") -> None:
        """Vouch for the values in ``value`` for ``actor``, e.g. the user's own request.

        An argument whose value appears here is not treated as derived from untrusted data,
        even if the same value also showed up in an email. :class:`~toolairlock.adapters.AgentLoop`
        records each user prompt this way.
        """
        self.flows.record(actor, source, value, trusted=True)

    def untrusted_args(self, actor: str, args: dict[str, Any]) -> dict[str, list[str]]:
        """Which of ``args`` came from untrusted reads by ``actor`` (and from which)."""
        return self.flows.untrusted_args(actor, args)

    def _taint(self, actor: str, source: str, risk: Risk = Risk.NONE, kinds: Optional[list[str]] = None) -> None:
        label = source if risk is Risk.NONE else f"{source} ({risk.value}: {', '.join(kinds or []) or 'flagged'})"
        with self._lock:
            self._tainted.setdefault(actor, []).append(label)

    def _decide(self, spec: ToolSpec, bound: dict[str, Any], actor: str) -> tuple[ApprovalMode, dict[str, list[str]]]:
        """Approval mode for this call, per-argument taint included. Raises on a blocked flow."""
        rules = self.policy.arg_rules_for(spec.name)
        flows = self.flows.untrusted_args(actor, bound) if spec.effect.has_side_effects else {}
        tainted = self.is_tainted(actor) and (self.policy.actor_taint_fallback or not rules)
        mode = self.policy.approval_for(spec, tainted=tainted)
        if mode is ApprovalMode.DENY:
            return mode, flows
        hits = {arg: rule for arg, rule in ((a, self.policy.rule_for_arg(rules, a)) for a in flows) if rule}
        blocked = sorted(a for a, rule in hits.items() if rule is ApprovalMode.DENY)
        if blocked:
            why = "; ".join(f"{a} came from {', '.join(flows[a])}" for a in blocked)
            self._audit(
                "blocked",
                tool=spec.name,
                actor=actor,
                code=E.TaintedArgument.code,
                untrusted_args={a: flows[a] for a in blocked},
            )
            raise E.TaintedArgument(
                f"{spec.name} refused: {why}. Get this value from a trusted source or the user.",
                tool=spec.name,
                details={"untrusted_args": {a: flows[a] for a in blocked}},
            )
        for rule in hits.values():
            mode = mode.stricter(rule)
        return mode, flows

    def _taint_reason(self, actor: str, untrusted: Optional[dict[str, list[str]]] = None) -> str:
        parts = []
        if untrusted:
            parts.append("untrusted values: " + "; ".join(f"{a} from {', '.join(s)}" for a, s in untrusted.items()))
        sources = self.taint_sources(actor)
        if sources:
            parts.append("tainted actor: read untrusted output from " + "; ".join(sources[-5:]))
        return " | ".join(parts)

    # ------------------------------------------------------------------ helpers

    def _audit(self, event: str, **fields: Any) -> None:
        try:
            self.audit.write({"event": event, **{k: v for k, v in fields.items() if v is not None}})
        except Exception:  # audit must never take the agent down silently
            log.exception("audit write failed for %s", event)
            raise

    def _bind(self, spec: ToolSpec, args: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(args, dict):
            raise E.InvalidArguments("arguments must be an object", tool=spec.name)
        try:
            bound = inspect.signature(spec.func).bind(**args)
        except TypeError as exc:
            raise E.InvalidArguments(f"{spec.name}: {exc}", tool=spec.name) from None
        bound.apply_defaults()
        return dict(bound.arguments)

    def _check_injection(self, spec: ToolSpec, args: dict[str, Any], actor: str) -> InjectionReport:
        report = InjectionReport()
        if not spec.scan_args:
            return report
        for s in _iter_strings(args):
            report.findings.extend(scan(s).findings)
        if report.flagged and spec.effect.has_side_effects and report.risk.rank >= self.policy.block_injection_at.rank:
            self._audit(
                "blocked", tool=spec.name, actor=actor, code=E.InjectionBlocked.code, injection=report.to_dict()
            )
            raise E.InjectionBlocked(
                f"{spec.name}: arguments look like a prompt injection ({', '.join(report.kinds())})",
                tool=spec.name,
                details=report.to_dict(),
            )
        return report

    def _gate(self, spec: ToolSpec, actor: str) -> None:
        if self.policy.is_denied(spec.name):
            self._audit("blocked", tool=spec.name, actor=actor, code=E.PolicyDenied.code)
            raise E.PolicyDenied(f"{spec.name} is not allowed by policy", tool=spec.name)
        if spec.effect.has_side_effects and self.mode is Mode.READ_ONLY:
            reason = self._kill_reason or f"mode is read_only ({self.env_var} or config)"
            self._audit("blocked", tool=spec.name, actor=actor, code=E.KillSwitchEngaged.code, reason=reason)
            raise E.KillSwitchEngaged(f"{spec.name} refused: {reason}", tool=spec.name)

    def _summary(self, spec: ToolSpec, args: dict[str, Any]) -> Any:
        if spec.preview is None:
            return {"would_call": spec.name, "with": self.review_redactor.redact(args)}
        try:
            return self.review_redactor.redact(spec.preview(**args))
        except Exception as exc:
            raise E.InvalidArguments(f"{spec.name}: preview failed: {exc}", tool=spec.name) from exc

    # ------------------------------------------------------------------ read path

    def _read_prepare(self, spec: ToolSpec, args: dict[str, Any], actor: str) -> tuple[dict[str, Any], Reservation]:
        self._gate(spec, actor)
        bound = self._bind(spec, args)
        self._check_injection(spec, bound, actor)
        try:
            res = self.budget.reserve(spec.name, spec.estimate_cost(bound))
        except E.AirlockBlocked as exc:
            self._audit("blocked", tool=spec.name, actor=actor, code=exc.code, reason=str(exc))
            raise
        return bound, res

    def _read_finish(self, spec: ToolSpec, bound: dict[str, Any], actor: str, value: Any) -> CallResult:
        injection = None
        if spec.untrusted_output:
            value, injection = self._fence(spec, value, actor)
        elif spec.trusted_output:
            self.flows.record(actor, spec.name, value, trusted=True)
        self._audit(
            "read",
            tool=spec.name,
            effect=spec.effect.value,
            actor=actor,
            args=self.redactor.redact(bound),
            injection=injection,
        )
        return CallResult(spec.name, value)

    def _fence(self, spec: ToolSpec, value: Any, actor: str) -> tuple[str, Optional[dict[str, Any]]]:
        """Return the whole result as one fenced string and taint the actor.

        Taint follows provenance: with ``Policy.taint_untrusted="always"`` any read of an
        untrusted tool taints the actor, even when nothing in the text looks hostile.
        """
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        extra: list[Finding] = []
        if spec.output_check is not None:
            try:
                extra = list(spec.output_check(value))
            except Exception as exc:  # a broken check must not hide the content's origin
                log.warning("output_check for %s raised %s; treating output as high risk", spec.name, exc)
                extra = [Finding("output_check_error", type(exc).__name__, Risk.HIGH)]
        sp = spotlight(text, source=spec.name, extra=extra)
        worst = sp.report.risk
        self.flows.record(actor, spec.name, value, trusted=False, risk=worst, kinds=sp.report.kinds())
        flagged = worst is not Risk.NONE
        if not flagged and self.policy.taint_untrusted != "always":
            return sp.text, None
        self._taint(actor, spec.name, worst, sp.report.kinds())
        if flagged:
            log.warning("untrusted output from %s flagged %s; actor %s is now tainted", spec.name, worst.value, actor)
        info: dict[str, Any] = {
            "risk": worst.value,
            "findings": sp.report.kinds(),
            "tainted_actor": actor,
            "taint": "flagged" if flagged else "source",
        }
        if extra:
            info["details"] = [f.detail for f in extra][:10]
        return sp.text, info

    # ------------------------------------------------------------------ preview / approve / commit

    def preview(
        self,
        name: str,
        args: Optional[dict[str, Any]] = None,
        *,
        actor: str = "agent",
        idempotency_key: Optional[str] = None,
        ttl: Optional[float] = None,
    ) -> Preview:
        """Freeze a side-effect call and return a single-use token. Runs nothing."""
        spec = self.spec(name)
        if not spec.effect.has_side_effects:
            raise E.ConfigError(f"{name} is a read tool; call it directly")
        self._gate(spec, actor)
        bound = self._bind(spec, args or {})
        report = self._check_injection(spec, bound, actor)
        approval, untrusted = self._decide(spec, bound, actor)
        if approval is ApprovalMode.DENY:
            self._audit("blocked", tool=name, actor=actor, code=E.PolicyDenied.code)
            raise E.PolicyDenied(f"{name} is not allowed by policy", tool=name)
        now = self._clock()
        token = "alk_" + secrets.token_urlsafe(18)
        key = derive_key(name, bound, idempotency_key)
        summary = self._summary(spec, bound)
        call = PendingCall(
            token=token,
            tool=name,
            args=bound,
            actor=actor,
            idempotency_key=key,
            created_at=now,
            expires_at=now + (ttl if ttl is not None else self.policy.preview_ttl),
            summary=summary,
        )
        self.store.put_preview(call)
        prior = None if spec.idempotent else self.store.peek(key)
        already_done = prior is not None and prior.state == "done"
        self._audit(
            "preview",
            tool=name,
            effect=spec.effect.value,
            actor=actor,
            token=token_ref(token),
            key=key,
            approval=approval.value,
            args=self.redactor.redact(bound),
            summary=self.redactor.redact(summary),
            injection=report.to_dict() if report.flagged else None,
            untrusted_args=untrusted or None,
            already_done=already_done or None,
        )
        return Preview(
            token, name, spec.effect, summary, call.expires_at, approval, key, already_done, untrusted_args=untrusted
        )

    def _load(self, token: str) -> tuple[PendingCall, ToolSpec]:
        call = self.store.get_preview(token)
        if call is None:
            raise E.InvalidToken("unknown preview token; call preview again")
        if call.used:
            raise E.TokenAlreadyUsed("this preview token was already used", tool=call.tool)
        if self._clock() > call.expires_at:
            self._audit("blocked", tool=call.tool, actor=call.actor, token=token_ref(token), code=E.TokenExpired.code)
            raise E.TokenExpired("preview token expired; preview again", tool=call.tool)
        return call, self.spec(call.tool)

    def _record_decision(self, token: str, decision: ApprovalDecision) -> PendingCall:
        call, _ = self._load(token)
        if decision.approver in {a["approver"] for a in call.approvals}:
            raise E.ApprovalDenied(f"{decision.approver} has already decided on this call", tool=call.tool)
        call.approvals.append(decision.to_dict())
        self.store.update_preview(call)
        self._audit(
            "approve" if decision.approved else "reject",
            tool=call.tool,
            actor=call.actor,
            token=token_ref(token),
            approver=decision.approver,
            reason=decision.reason,
        )
        return call

    def approve(self, token: str, approver: str, reason: Optional[str] = None) -> None:
        """Record an out-of-band approval (webhook, chat button, LangGraph resume)."""
        self._record_decision(token, ApprovalDecision(True, approver, reason))

    def reject(self, token: str, approver: str, reason: Optional[str] = None) -> None:
        self._record_decision(token, ApprovalDecision(False, approver, reason))

    def pending(self, token: str) -> PendingCall:
        call, _ = self._load(token)
        return call

    def _collect_approvals(self, call: PendingCall, spec: ToolSpec, approval: ApprovalMode) -> tuple[str, ...]:
        required = approval.required_approvals
        decisions = [ApprovalDecision.from_dict(a) for a in call.approvals]
        for d in decisions:
            if d.approved is False:
                self.store.consume_preview(call.token)
                raise E.ApprovalDenied(
                    f"{spec.name} rejected by {d.approver}: {d.reason or 'no reason'}", tool=spec.name
                )

        def valid(d: ApprovalDecision) -> bool:
            return d.approved is True and not (self.policy.maker_checker and d.approver == call.actor)

        approved = [d.approver for d in decisions if valid(d)]
        approved = list(dict.fromkeys(approved))
        if len(approved) >= required:
            return tuple(approved[:required]) if required else ()

        pending = False
        decided = {d.approver for d in decisions}
        untrusted = self.flows.untrusted_args(call.actor, call.args)
        for approver in self.approvers:
            req = ApprovalRequest(
                tool=spec.name,
                effect=spec.effect,
                args=self.review_redactor.redact(call.args),
                preview=self.review_redactor.redact(call.summary),
                token=call.token,
                actor=call.actor,
                required=required,
                already_approved_by=tuple(approved),
                reason=self._taint_reason(call.actor, untrusted),
                untrusted_args=untrusted,
            )
            decision = approver(req)
            if decision.approver in decided:
                continue
            if decision.approved is None:
                pending = True
                self._audit("approval_pending", tool=spec.name, token=token_ref(call.token), approver=decision.approver)
                continue
            decided.add(decision.approver)
            call = self._record_decision(call.token, decision)
            if decision.approved is False:
                self.store.consume_preview(call.token)
                raise E.ApprovalDenied(
                    f"{spec.name} rejected by {decision.approver}: {decision.reason or 'no reason'}", tool=spec.name
                )
            if valid(decision):
                approved.append(decision.approver)
            if len(approved) >= required:
                return tuple(approved[:required])

        msg = f"{spec.name} needs {required} approval(s) from someone other than {call.actor}; has {len(approved)}"
        if pending or not self.approvers:
            raise E.ApprovalRequired(msg, token=call.token, tool=spec.name, details={"approved_by": approved})
        raise E.ApprovalDenied(msg, tool=spec.name, details={"approved_by": approved})

    def _commit_prepare(self, token: str) -> Union[_Commit, CallResult]:
        call, spec = self._load(token)
        mode = self.mode
        if mode is Mode.READ_ONLY:
            self._gate(spec, call.actor)
        if self.policy.is_denied(spec.name):
            self._gate(spec, call.actor)
        try:
            approval, _ = self._decide(spec, call.args, call.actor)
        except E.TaintedArgument:
            self.store.consume_preview(token)
            raise
        if approval is ApprovalMode.DENY:
            raise E.PolicyDenied(f"{spec.name} is not allowed by policy", tool=spec.name)
        key = call.idempotency_key
        if not spec.idempotent:
            done = self.store.peek(key)
            if done is not None and done.state == "done" and self.store.consume_preview(token):
                # Already executed: hand back the stored result. Nothing new happens, so no approval is needed.
                self._audit("replay", tool=spec.name, actor=call.actor, token=token_ref(token), key=key)
                return CallResult(spec.name, done.result, replayed=True, idempotency_key=key)
        approvers = self._collect_approvals(call, spec, approval)
        if mode is Mode.DRY_RUN:
            self._audit("blocked", tool=spec.name, actor=call.actor, token=token_ref(token), code=E.DryRunBlocked.code)
            raise E.DryRunBlocked(
                f"{spec.name} not executed: airlock is in dry_run mode",
                tool=spec.name,
                details={"preview": call.summary},
            )
        if not self.store.consume_preview(token):
            raise E.TokenAlreadyUsed("this preview token was already used", tool=spec.name)

        if not spec.idempotent:
            claim = self.store.claim(key)
            if claim.state == "done":
                self._audit("replay", tool=spec.name, actor=call.actor, token=token_ref(token), key=key)
                return CallResult(spec.name, claim.result, replayed=True, idempotency_key=key, approvers=approvers)
            if claim.state == "in_flight":
                self._audit("blocked", tool=spec.name, actor=call.actor, key=key, code=E.DuplicateInFlight.code)
                raise E.DuplicateInFlight(f"{spec.name}: an identical call is already running", tool=spec.name)
        try:
            reservation = self.budget.reserve(spec.name, spec.estimate_cost(call.args))
        except E.AirlockBlocked as exc:
            if not spec.idempotent:
                self.store.release(key)
            self._audit("blocked", tool=spec.name, actor=call.actor, key=key, code=exc.code, reason=str(exc))
            raise
        return _Commit(call, spec, approvers, reservation)

    def _commit_finish(self, ctx: _Commit, value: Any) -> CallResult:
        if not ctx.spec.idempotent:
            self.store.complete(ctx.call.idempotency_key, value)
        self._audit(
            "commit",
            tool=ctx.spec.name,
            effect=ctx.spec.effect.value,
            actor=ctx.call.actor,
            token=token_ref(ctx.call.token),
            key=ctx.call.idempotency_key,
            approvers=list(ctx.approvers),
            args=self.redactor.redact(ctx.call.args),
            result=self.redactor.redact(value),
        )
        return CallResult(ctx.spec.name, value, False, ctx.call.idempotency_key, ctx.approvers)

    def _commit_fail(self, ctx: _Commit, exc: BaseException) -> None:
        if ctx.reservation is not None:
            self.budget.refund(ctx.reservation)
        if not ctx.spec.idempotent:
            self.store.release(ctx.call.idempotency_key)
        self._audit(
            "error",
            tool=ctx.spec.name,
            actor=ctx.call.actor,
            token=token_ref(ctx.call.token),
            key=ctx.call.idempotency_key,
            error=f"{type(exc).__name__}: {self.redactor.redact_text(str(exc))}",
        )

    def commit(self, token: str) -> CallResult:
        """Run a previewed call: at most once, only with enough approvals, only in LIVE mode."""
        ctx = self._commit_prepare(token)
        if isinstance(ctx, CallResult):
            return ctx
        try:
            value = ctx.spec.func(**ctx.call.args)
            if inspect.isawaitable(value):
                if hasattr(value, "close"):
                    value.close()
                raise E.ConfigError(f"{ctx.spec.name} is async; use acommit/acall")
        except BaseException as exc:
            self._commit_fail(ctx, exc)
            raise
        return self._commit_finish(ctx, value)

    async def acommit(self, token: str) -> CallResult:
        ctx = self._commit_prepare(token)
        if isinstance(ctx, CallResult):
            return ctx
        try:
            value = ctx.spec.func(**ctx.call.args)
            if inspect.isawaitable(value):
                value = await value
        except BaseException as exc:
            self._commit_fail(ctx, exc)
            raise
        return self._commit_finish(ctx, value)

    # ------------------------------------------------------------------ one-shot

    def call(
        self,
        name: str,
        args: Optional[dict[str, Any]] = None,
        *,
        actor: str = "agent",
        idempotency_key: Optional[str] = None,
    ) -> CallResult:
        """Run a tool through the airlock in one step.

        Read tools run directly. Side-effect tools are previewed then committed, which
        asks the configured approvers synchronously. If an approval is pending out of band
        this raises :class:`~toolairlock.errors.ApprovalRequired` carrying the token.
        """
        spec = self.spec(name)
        if not spec.effect.has_side_effects:
            bound, res = self._read_prepare(spec, args or {}, actor)
            try:
                value = spec.func(**bound)
                if inspect.isawaitable(value):
                    if hasattr(value, "close"):
                        value.close()
                    raise E.ConfigError(f"{name} is async; use acall")
            except BaseException:
                self.budget.refund(res)
                raise
            return self._read_finish(spec, bound, actor, value)
        return self.commit(self.preview(name, args, actor=actor, idempotency_key=idempotency_key).token)

    async def acall(
        self,
        name: str,
        args: Optional[dict[str, Any]] = None,
        *,
        actor: str = "agent",
        idempotency_key: Optional[str] = None,
    ) -> CallResult:
        spec = self.spec(name)
        if not spec.effect.has_side_effects:
            bound, res = self._read_prepare(spec, args or {}, actor)
            try:
                value = spec.func(**bound)
                if inspect.isawaitable(value):
                    value = await value
            except BaseException:
                self.budget.refund(res)
                raise
            return self._read_finish(spec, bound, actor, value)
        return await self.acommit(self.preview(name, args, actor=actor, idempotency_key=idempotency_key).token)
