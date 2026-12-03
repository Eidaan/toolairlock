"""The gateway: one MCP server in front of many, with every tool call going through an :class:`Airlock`.

Reads pass straight through (still audited, budgeted and fenced as untrusted). Tools with side
effects get the airlock treatment: a frozen preview, approval by a person, at-most-once
commit, spend caps, a kill switch and a hash-chained audit record. Neither the MCP client nor
the MCP servers need a code change.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import re
import secrets
import threading
import time
import webbrowser
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Optional

from .. import errors as E
from .._version import __version__
from ..adapters.tool_calling import COMMIT_TOOL
from ..approvals import WebhookApprover
from ..audit import AuditSink, JSONLAuditLog, MemoryAuditLog, token_ref
from ..guard import Airlock
from ..injection import Risk, scan, spotlight, spotlight_instructions
from ..policy import Policy
from ..store import MemoryStore, SQLiteStore, Store
from ..types import ApprovalDecision, ApprovalMode, ApprovalRequest, Effect, Mode, Preview
from .config import GatewayConfig, ServerConfig
from .jsonrpc import INVALID_PARAMS, METHOD_NOT_FOUND, RpcError
from .pins import PinStore, check_description, tool_fingerprint
from .upstream import LATEST_PROTOCOL, SUPPORTED_PROTOCOLS, Upstream, make_upstream

log = logging.getLogger("toolairlock.gateway")

META_KEY = "io.toolairlock/airlock"
_EFFECT_RANK = {Effect.READ: 0, Effect.WRITE: 1, Effect.EXTERNAL: 2, Effect.DESTRUCTIVE: 3}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_-]")

_COMMIT_DESCRIPTION = (
    "Run an action that toolairlock previewed. Pass the exact token from the preview. Only call this "
    "after the user has agreed to the previewed action. If a person still has to approve it, this "
    "returns approval_required; call it again once they have."
)


class UpstreamToolError(Exception):
    """The upstream tool returned ``isError: true``. Nothing is recorded as done, so a retry is allowed."""

    def __init__(self, result: dict[str, Any]):
        super().__init__("upstream tool reported an error")
        self.result = result


# ---------------------------------------------------------------------- sessions


class Session:
    """One connected MCP client. ``request``/``notify`` reach that client, when the transport allows."""

    def __init__(
        self,
        actor: str,
        *,
        request: Optional[Callable[[str, dict[str, Any], float], Any]] = None,
        notify: Optional[Callable[[str, dict[str, Any]], None]] = None,
        transport: str = "stdio",
    ):
        self.id = secrets.token_hex(8)
        self.actor = actor
        self.transport = transport
        self._request = request
        self._notify = notify
        self.client_info: dict[str, Any] = {}
        self.client_capabilities: dict[str, Any] = {}
        self.protocol_version = LATEST_PROTOCOL
        self.initialized = False
        self.last_seen = time.time()

    @property
    def client_name(self) -> str:
        return str(self.client_info.get("name") or "MCP client")

    @property
    def supports_elicitation(self) -> bool:
        return self._request is not None and "elicitation" in self.client_capabilities

    def request(self, method: str, params: dict[str, Any], timeout: float) -> Any:
        if self._request is None:
            raise RpcError(METHOD_NOT_FOUND, "this transport cannot send requests to the client")
        return self._request(method, params, timeout)

    def notify(self, method: str, params: dict[str, Any]) -> None:
        if self._notify is not None:
            try:
                self._notify(method, params)
            except Exception:
                log.debug("could not notify session %s", self.id, exc_info=True)


_local = threading.local()


def current_session() -> Optional[Session]:
    return getattr(_local, "session", None)


# ---------------------------------------------------------------------- audit tee


class TeeAudit:
    """Writes to the real audit sink and keeps the last records in memory for the console."""

    def __init__(self, inner: AuditSink, keep: int = 200):
        self.inner = inner
        self.recent: deque[dict[str, Any]] = deque(maxlen=keep)
        self._listeners: list[Callable[[dict[str, Any]], None]] = []

    def write(self, event: dict[str, Any]) -> dict[str, Any]:
        rec = self.inner.write(event)
        self.recent.append(rec)
        for fn in list(self._listeners):
            try:
                fn(rec)
            except Exception:
                log.debug("audit listener failed", exc_info=True)
        return rec

    def subscribe(self, fn: Callable[[dict[str, Any]], None]) -> None:
        self._listeners.append(fn)


# ---------------------------------------------------------------------- approvers


class ElicitationApprover:
    """Asks the person in front of the MCP client, in the client's own UI (MCP elicitation).

    The model cannot answer an elicitation; only the human can. Clients without elicitation
    support leave the decision pending, and the console or CLI takes over.
    """

    def __init__(self, gateway: Gateway, name: str = "client-user"):
        self.gateway = gateway
        self.name = name

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        if self.name in request.already_approved_by:
            return ApprovalDecision(True, self.name, "approved earlier")
        session = current_session()
        if session is None or not session.supports_elicitation:
            return ApprovalDecision(None, self.name, "client cannot show approval prompts")
        lines = [f"toolairlock: approve {request.tool}? ({request.effect.value})", ""]
        preview = request.preview
        if isinstance(preview, dict) and isinstance(preview.get("arguments"), dict):
            lines.append(f"Server: {preview.get('server')}   Tool: {preview.get('upstream_tool')}")
            for key, value in preview["arguments"].items():
                shown = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
                lines.append(f"  {key}: {shown[:400]}{' ...' if len(shown) > 400 else ''}")
        else:
            summary = json.dumps(preview, default=str, ensure_ascii=False, indent=1)
            lines.append(summary[:1500] + (" ..." if len(summary) > 1500 else ""))
        lines += ["", f"Requested by: {request.actor}"]
        if request.reason:
            lines.append(f"Why you are asked: {request.reason}")
        if request.required > 1:
            done = ", ".join(request.already_approved_by) or "nobody yet"
            lines.append(f"Needs {request.required} approvals; approved so far by {done}.")
        params = {
            "message": "\n".join(lines),
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "decision": {
                        "type": "string",
                        "title": "Decision",
                        "enum": ["approve", "reject"],
                        "enumNames": ["Approve", "Reject"],
                    },
                    "reason": {"type": "string", "title": "Reason (optional)"},
                },
                "required": ["decision"],
            },
        }
        try:
            result = session.request("elicitation/create", params, self.gateway.config.elicitation_timeout) or {}
        except RpcError as exc:
            log.info("elicitation failed (%s); waiting for console approval", exc.message)
            return ApprovalDecision(None, self.name, "client did not answer")
        action = result.get("action")
        content = result.get("content") or {}
        who = f"{self.name}@{session.client_name}"
        reason = str(content.get("reason") or "") or None
        if action == "accept" and content.get("decision") == "approve":
            return ApprovalDecision(True, self.name, reason or f"approved in {session.client_name}")
        if action in ("accept", "decline"):
            return ApprovalDecision(False, self.name, reason or f"rejected in {session.client_name} by {who}")
        return ApprovalDecision(None, self.name, "dismissed in the client")


class ConsoleApprover:
    """Leaves the decision pending and tells the operator: console, optional browser tab, webhooks."""

    name = "console"

    def __init__(self, gateway: Gateway):
        self.gateway = gateway
        self._notified: set[str] = set()
        self._lock = threading.Lock()
        self.webhooks = [
            WebhookApprover(
                str(h["url"]),
                name=str(h.get("name") or "webhook"),
                headers={str(k): str(v) for k, v in (h.get("headers") or {}).items()},
            )
            for h in gateway.config.webhooks
        ]

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        with self._lock:
            first = request.token not in self._notified
            self._notified.add(request.token)
        if first:
            self.gateway._on_approval_needed(request)
            for hook in self.webhooks:
                hook(request)  # always pending (or a logged failure); the answer comes back via the console API
        return ApprovalDecision(None, self.name, "waiting for a person")


# ---------------------------------------------------------------------- catalog


@dataclass
class ToolEntry:
    exposed: str
    server: str
    upstream_name: str
    definition: dict[str, Any]
    effect: Effect = Effect.EXTERNAL
    approval: Optional[ApprovalMode] = None
    cost: float = 0.0
    idempotent: bool = False
    status: str = "ok"
    """ok | changed | quarantined | unpinned | hidden | denied | collision"""
    reason: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    allow_flagged: bool = False

    @property
    def available(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.exposed,
            "server": self.server,
            "upstream_name": self.upstream_name,
            "effect": self.effect.value,
            "approval": self.approval.value if self.approval else None,
            "status": self.status,
            "reason": self.reason,
            "findings": self.findings,
            "description": str(self.definition.get("description") or "")[:500],
        }


@dataclass
class PendingApproval:
    ref: str
    token: str
    tool: str
    server: str
    effect: str
    approval: str
    required: int
    summary: Any
    actor: str
    created_at: float
    expires_at: float

    def to_dict(self, approvals: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "tool": self.tool,
            "server": self.server,
            "effect": self.effect,
            "approval": self.approval,
            "required": self.required,
            "summary": self.summary,
            "actor": self.actor,
            "created_at": self.created_at,
            "expires_in_seconds": max(0, round(self.expires_at - time.time())),
            "approvals": approvals,
        }


def _effect_from_annotations(ann: dict[str, Any], default: Effect, trusted: bool) -> Effect:
    """MCP hints. Trusted: they can relax the default. Untrusted: they can only make it stricter."""
    read_only = ann.get("readOnlyHint") is True
    destructive = ann.get("destructiveHint")
    open_world = ann.get("openWorldHint")
    if trusted:
        if read_only:
            return Effect.READ
        if destructive is True:
            return Effect.DESTRUCTIVE
        if open_world is True:
            return Effect.EXTERNAL
        if destructive is False and open_world is False:
            return Effect.WRITE
        return default
    if destructive is True and not read_only and _EFFECT_RANK[default] < _EFFECT_RANK[Effect.DESTRUCTIVE]:
        return Effect.DESTRUCTIVE
    return default


def _annotations_for(entry: ToolEntry) -> dict[str, Any]:
    original = entry.definition.get("annotations") or {}
    ann: dict[str, Any] = {}
    if isinstance(original, dict) and original.get("title"):
        ann["title"] = original["title"]
    ann.update(
        {
            "readOnlyHint": entry.effect is Effect.READ,
            "destructiveHint": entry.effect is Effect.DESTRUCTIVE,
            "idempotentHint": entry.idempotent or entry.effect is Effect.READ,
            "openWorldHint": entry.effect is Effect.EXTERNAL,
        }
    )
    return ann


# ---------------------------------------------------------------------- the gateway


class Gateway:
    """Owns the upstream connections, the tool catalog and the :class:`Airlock` every call goes through."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        upstreams: Optional[dict[str, Upstream]] = None,
        audit: Optional[AuditSink] = None,
        store: Optional[Store] = None,
    ):
        self.config = config
        if audit is None:
            path = config.path(config.audit)
            audit = JSONLAuditLog(path) if path else MemoryAuditLog()
        self.audit = TeeAudit(audit)
        if store is None:
            spath = config.path(config.state)
            store = (
                SQLiteStore(spath, idempotency_ttl=config.idempotency_window)
                if spath
                else MemoryStore(idempotency_ttl=config.idempotency_window)
            )
        self.elicitation = ElicitationApprover(self)
        self.console_approver = ConsoleApprover(self)
        policy = Policy(
            deny=config.deny,
            allow=config.allow,
            block_injection_at=config.block_injection_at,
            preview_ttl=config.preview_ttl,
            taint_untrusted=config.taint_untrusted,  # type: ignore[arg-type]  # validated in config
        )
        self.airlock = Airlock(
            mode=config.mode,
            policy=policy,
            approvers=[self.elicitation, self.console_approver],
            store=store,
            audit=self.audit,
            limits=list(config.limits),
        )
        self.pins = PinStore(config.path(config.lockfile))
        self.upstreams: dict[str, Upstream] = (
            upstreams
            if upstreams is not None
            else {s.name: make_upstream(s, self._on_upstream_notification) for s in config.servers}
        )
        self.entries: dict[str, ToolEntry] = {}
        self.resources: dict[str, str] = {}
        self.prompts: dict[str, tuple[str, str]] = {}
        self.pending: dict[str, PendingApproval] = {}
        self.sessions: dict[str, Session] = {}
        self.console_url: Optional[str] = None
        self.console_key: str = config.console_key or secrets.token_urlsafe(24)
        self._accepted_flagged: set[str] = set()
        self._catalog_lock = threading.RLock()
        self._catalog_ready = False
        self._decision = threading.Condition()
        self._progress: dict[Any, Session] = {}
        self._opened: set[str] = set()
        self._started = False

    # ------------------------------------------------------------------ lifecycle

    def start(self, wait: bool = False) -> None:
        """Start every upstream in the background (or wait for them with ``wait=True``)."""
        if self._started:
            return
        self._started = True
        threads = []
        for up in self.upstreams.values():
            t = threading.Thread(target=up.start, name=f"airlock-start-{up.name}", daemon=True)
            t.start()
            threads.append(t)
        self.audit.write(
            {
                "event": "gateway_start",
                "version": __version__,
                "mode": self.airlock.mode.value,
                "servers": [s.name for s in self.config.servers],
            }
        )
        if wait:
            for t in threads:
                t.join()

    def wait_ready(self) -> None:
        for up in self.upstreams.values():
            up.wait_ready()

    def close(self) -> None:
        for up in self.upstreams.values():
            try:
                up.close()
            except Exception:
                log.debug("closing %s failed", up.name, exc_info=True)
        store = self.airlock.store
        if isinstance(store, SQLiteStore):
            store.close()

    # ------------------------------------------------------------------ helpers

    def _server_cfg(self, name: str) -> ServerConfig:
        return self.config.server(name)

    def _taint(self, actor: str, source: str, risk: Risk = Risk.NONE, kinds: Optional[list[str]] = None) -> None:
        self.airlock._taint(actor, source, risk, kinds)

    def _audit(self, event: str, **fields: Any) -> None:
        self.audit.write({"event": event, **{k: v for k, v in fields.items() if v is not None}})

    def _on_upstream_notification(self, server: str, method: str, params: dict[str, Any]) -> None:
        if method in ("notifications/tools/list_changed", "notifications/prompts/list_changed"):
            log.info("%s changed its %s; refreshing", server, method.split("/")[1])
            with self._catalog_lock:
                self._catalog_ready = False
            try:
                self.refresh()
            except Exception:
                log.exception("refresh after %s from %s failed", method, server)
            for s in list(self.sessions.values()):
                s.notify(method, {})
        elif method == "notifications/resources/list_changed":
            for s in list(self.sessions.values()):
                s.notify(method, {})
        elif method == "notifications/progress":
            session = self._progress.get(params.get("progressToken"))
            if session is not None:
                session.notify(method, params)
        elif method == "notifications/message":
            log.info("[%s] %s", server, json.dumps(params.get("data"), default=str)[:500])

    # ------------------------------------------------------------------ catalog

    def _exposed_name(self, server: ServerConfig, tool: str) -> str:
        return _SAFE_NAME.sub("_", f"{self.config.prefix_for(server)}{tool}")[:64]

    def _classify(self, server: ServerConfig, tool: dict[str, Any], exposed: str) -> ToolEntry:
        entry = ToolEntry(exposed, server.name, str(tool["name"]), tool)
        rule_effect = rule_approval = rule_cost = rule_idem = None
        hide = allow_flagged = False
        for rule in self.config.rules:
            if not rule.applies(exposed, server.name):
                continue
            rule_effect = rule_effect or rule.effect
            rule_approval = rule_approval or rule.approval
            rule_cost = rule_cost if rule_cost is not None else rule.cost
            rule_idem = rule_idem if rule_idem is not None else rule.idempotent
            hide = hide or rule.hide
            allow_flagged = allow_flagged or rule.allow_flagged
        raw_ann = tool.get("annotations")
        ann: dict[str, Any] = raw_ann if isinstance(raw_ann, dict) else {}
        entry.effect = rule_effect or _effect_from_annotations(
            ann, self.config.default_effect, server.trust_annotations
        )
        if rule_approval is not None:
            entry.approval = rule_approval
        elif any(fnmatch.fnmatchcase(exposed, p) for p in self.config.two_person):
            entry.approval = ApprovalMode.TWO_PERSON
        entry.cost = float(rule_cost or 0.0)
        entry.idempotent = bool(rule_idem)
        if hide:
            entry.status, entry.reason = "hidden", "hidden by a rule"
        elif self.airlock.policy.is_denied(exposed):
            entry.status, entry.reason = "denied", "denied by policy"
        entry.allow_flagged = allow_flagged
        return entry

    def _check_trust(self, entry: ToolEntry, other_tools: dict[str, str]) -> None:
        """Description scan and pinning. May change ``entry.status``."""
        allow_flagged = entry.allow_flagged
        entry.findings = []
        flagged = False
        if self.config.scan_descriptions:
            report = check_description(entry.definition, other_tools)
            if report.findings:
                entry.findings = report.to_dict()["findings"]
            if report.risk.rank >= self.config.block_injection_at.rank and report.risk is not Risk.NONE:
                flagged = not (allow_flagged or self._is_accepted(entry))
        if flagged:
            entry.status = "quarantined"
            entry.reason = "description looks like a prompt injection: " + ", ".join(
                f["detail"] for f in entry.findings[:3]
            )
            return
        check = self.pins.check(entry.server, entry.definition)
        if check.status == "same":
            return
        if check.status == "new":
            if self.config.pin_new_tools == "block" and self.pins.path is not None:
                entry.status = "unpinned"
                entry.reason = "not in the lockfile; review it and run: toolairlock gateway pin"
                return
            self.pins.pin(entry.server, entry.definition)
            return
        # changed
        if self.config.pin_changes == "block":
            entry.status = "changed"
            was = (check.pinned or {}).get("description", "")
            entry.reason = "definition changed since it was pinned (possible rug pull); review it before use"
            entry.findings = [*entry.findings, {"kind": "pinned_description", "detail": was[:500], "risk": "info"}]
            return
        if self.config.pin_changes == "warn":
            log.warning("tool %s from %s changed since it was pinned", entry.upstream_name, entry.server)
            self._audit("tool_changed", tool=entry.exposed, server=entry.server, action="accepted (warn mode)")
        self.pins.pin(entry.server, entry.definition)

    def _is_accepted(self, entry: ToolEntry) -> bool:
        pinned = self.pins.tools.get(PinStore.key(entry.server, entry.upstream_name)) or {}
        return bool(pinned.get("accepted_flagged")) and pinned.get("sha256") == tool_fingerprint(entry.definition)

    def refresh(self) -> dict[str, ToolEntry]:
        """Re-read tools from every ready upstream, re-check trust and (re)register them on the airlock."""
        with self._catalog_lock:
            listings: dict[str, list[dict[str, Any]]] = {}
            for name, up in self.upstreams.items():
                if not up.wait_ready(0 if self._catalog_ready else None):
                    if up.error:
                        log.warning("skipping %s: %s", name, up.error)
                    continue
                try:
                    listings[name] = [t for t in up.list_tools() if isinstance(t.get("name"), str)]
                except RpcError as exc:
                    log.error("tools/list on %s failed: %s", name, exc.message)
            all_names = {str(t["name"]): s for s, tools in listings.items() for t in tools}
            new_entries: dict[str, ToolEntry] = {}
            for server_name, tools in listings.items():
                server = self._server_cfg(server_name)
                others = {n: s for n, s in all_names.items() if s != server_name}
                for tool in tools:
                    exposed = self._exposed_name(server, str(tool["name"]))
                    entry = self._classify(server, tool, exposed)
                    if exposed in new_entries or exposed == COMMIT_TOOL:
                        entry.status, entry.reason = "collision", f"name clashes with {exposed!r} from another server"
                    if entry.status == "ok":
                        self._check_trust(entry, others)
                    old = self.entries.get(exposed)
                    changed = old is None or (old.status, old.reason) != (entry.status, entry.reason)
                    if changed and entry.status not in ("ok", "hidden"):
                        log.warning("tool %s blocked: %s", exposed, entry.reason)
                        self._audit(
                            "tool_blocked",
                            tool=exposed,
                            server=server_name,
                            status=entry.status,
                            reason=entry.reason,
                            findings=entry.findings or None,
                        )
                    if exposed not in new_entries:
                        new_entries[exposed] = entry
            self.entries = new_entries
            for entry in new_entries.values():
                if entry.available:
                    self._register(entry)
            self._catalog_ready = True
            return dict(new_entries)

    def _register(self, entry: ToolEntry) -> None:
        tools = self.airlock.tools
        current = tools.get(entry.exposed)
        wanted = (entry.effect, entry.approval, entry.cost, entry.idempotent)
        if current is not None:
            if (current.effect, current.approval, current.cost, current.idempotent) == wanted:
                return
            self.airlock._tools.pop(entry.exposed, None)  # settings changed (config or pin accepted)
        name = entry.exposed

        def call_upstream(arguments: dict) -> Any:
            live = self.entries.get(name)
            if live is None or not live.available:
                raise E.PolicyDenied(f"{name} is not available", tool=name)
            meta = getattr(_local, "meta", None)
            result = self.upstreams[live.server].call_tool(live.upstream_name, arguments, meta)
            if result.get("isError"):
                raise UpstreamToolError(result)
            return result

        server, upstream_name = entry.server, entry.upstream_name

        def preview(arguments: dict) -> dict[str, Any]:
            return {"tool": name, "server": server, "upstream_tool": upstream_name, "arguments": arguments}

        self.airlock.register(
            call_upstream,
            name=name,
            effect=entry.effect,
            description=str(entry.definition.get("description") or ""),
            idempotent=entry.idempotent,
            preview=preview if entry.effect.has_side_effects else None,
            cost=entry.cost,
            approval=entry.approval,
            untrusted_output=False,  # the gateway fences MCP content blocks itself
        )

    def ensure_catalog(self) -> None:
        if not self._catalog_ready:
            self.refresh()

    def accept_tool(self, name: str, approver: str) -> ToolEntry:
        """A person reviewed a changed or quarantined tool and accepts its current definition."""
        with self._catalog_lock:
            entry = self.entries.get(name)
            if entry is None:
                raise E.UnknownTool(f"no tool named {name!r}")
            if entry.status not in ("changed", "quarantined", "unpinned"):
                return entry
            flagged = entry.status == "quarantined" or any(f.get("risk") in ("high", "medium") for f in entry.findings)
            self.pins.pin(entry.server, entry.definition, save=False)
            if flagged:
                self.pins.tools[PinStore.key(entry.server, entry.upstream_name)]["accepted_flagged"] = True
            self.pins.save()
            self._audit("tool_accepted", tool=name, server=entry.server, approver=approver, was=entry.status)
            self._catalog_ready = False
        self.refresh()
        for s in list(self.sessions.values()):
            s.notify("notifications/tools/list_changed", {})
        return self.entries[name]

    # ------------------------------------------------------------------ MCP methods

    def handle(self, session: Session, method: str, params: dict[str, Any]) -> Any:
        """Answer one JSON-RPC request from an MCP client."""
        _local.session = session
        session.last_seen = time.time()
        try:
            if method == "initialize":
                return self._initialize(session, params)
            if method == "ping":
                return {}
            if method == "tools/list":
                return self._tools_list()
            if method == "tools/call":
                return self._tools_call(session, params)
            if method == "resources/list":
                return self._resources_list()
            if method == "resources/templates/list":
                return {"resourceTemplates": self._gather("list_resource_templates")}
            if method == "resources/read":
                return self._resources_read(session, params)
            if method == "prompts/list":
                return self._prompts_list()
            if method == "prompts/get":
                return self._prompts_get(params)
            if method == "logging/setLevel":
                return {}
            if method == "completion/complete":
                return {"completion": {"values": [], "hasMore": False}}
            raise RpcError(METHOD_NOT_FOUND, f"method {method} not supported")
        finally:
            _local.session = None
            _local.meta = None

    def handle_notification(self, session: Session, method: str, params: dict[str, Any]) -> None:
        if method == "notifications/initialized":
            session.initialized = True

    def _initialize(self, session: Session, params: dict[str, Any]) -> dict[str, Any]:
        requested = str(params.get("protocolVersion") or LATEST_PROTOCOL)
        session.protocol_version = requested if requested in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL
        session.client_info = dict(params.get("clientInfo") or {})
        session.client_capabilities = dict(params.get("capabilities") or {})
        self.sessions[session.id] = session
        self.start()
        self.wait_ready()
        self._audit(
            "session_start",
            session=session.id,
            actor=session.actor,
            client=session.client_name,
            elicitation=session.supports_elicitation,
        )
        caps: dict[str, Any] = {"tools": {"listChanged": True}}
        if any("resources" in u.capabilities for u in self.upstreams.values()):
            caps["resources"] = {"listChanged": True}
        if any("prompts" in u.capabilities for u in self.upstreams.values()):
            caps["prompts"] = {"listChanged": True}
        caps["logging"] = {}
        return {
            "protocolVersion": session.protocol_version,
            "capabilities": caps,
            "serverInfo": {"name": "toolairlock-gateway", "title": "toolairlock gateway", "version": __version__},
            "instructions": self._instructions(),
        }

    def _instructions(self) -> str:
        parts = [
            "Tools here pass through toolairlock. Tools that change something may return a preview with a "
            f"token instead of running: show the preview to the user, and call {COMMIT_TOOL} with that token only "
            "after they agree. Some actions also need a person to approve them; the preview says how.",
            spotlight_instructions(),
        ]
        for up in self.upstreams.values():
            if up.instructions:
                parts.append(spotlight(up.instructions, source=f"{up.name}.instructions").text)
        return "\n\n".join(parts)

    def _tools_list(self) -> dict[str, Any]:
        self.ensure_catalog()
        tools = []
        side_effects = False
        for entry in self.entries.values():
            if not entry.available:
                continue
            d = dict(entry.definition)
            d["name"] = entry.exposed
            desc = str(d.get("description") or entry.upstream_name)
            if entry.effect.has_side_effects:
                side_effects = True
                desc += (
                    f"\n\n[toolairlock: {entry.effect.value}. Calling this returns a preview and a token; "
                    f"nothing happens until {COMMIT_TOOL} is called with that token.]"
                )
            d["description"] = desc
            d["annotations"] = _annotations_for(entry)
            d.setdefault("inputSchema", {"type": "object"})
            tools.append(d)
        if side_effects:
            tools.append(
                {
                    "name": COMMIT_TOOL,
                    "title": "Commit previewed action",
                    "description": _COMMIT_DESCRIPTION,
                    "inputSchema": {
                        "type": "object",
                        "properties": {"token": {"type": "string", "description": "Token from the preview."}},
                        "required": ["token"],
                    },
                    "annotations": {
                        "title": "Commit previewed action",
                        "readOnlyHint": False,
                        "destructiveHint": True,
                        "idempotentHint": True,
                        "openWorldHint": True,
                    },
                }
            )
        return {"tools": tools}

    # -------------------------------------------------------------- tools/call

    @staticmethod
    def _text_result(body: Any, *, is_error: bool = False, meta: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        text = body if isinstance(body, str) else json.dumps(body, default=str, ensure_ascii=False, indent=1)
        out: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
        if meta:
            out["_meta"] = {META_KEY: meta}
        return out

    def _blocked_result(self, exc: E.AirlockError) -> dict[str, Any]:
        if isinstance(exc, E.AirlockBlocked):
            return self._text_result(exc.to_tool_message(), is_error=True, meta={"status": exc.code})
        return self._text_result(f"[toolairlock:error] {exc}", is_error=True, meta={"status": "error"})

    def _fence(
        self, entry: Optional[ToolEntry], server: str, result: dict[str, Any], actor: str, *, read: bool = True
    ) -> dict[str, Any]:
        """Fence text from ``server`` as untrusted data and taint ``actor`` when it should be.

        ``read`` is False for the output of a committed side effect: that only taints when flagged,
        otherwise every second write in a session would need a person.
        """
        cfg = self._server_cfg(server)
        if not cfg.untrusted_output:
            return result
        source = f"{server}.{entry.upstream_name if entry else 'output'}"
        worst = Risk.NONE
        kinds: list[str] = []

        def fence_text(text: str) -> str:
            nonlocal worst
            sp = spotlight(text, source=source)
            if sp.report.risk.rank > worst.rank:
                worst = sp.report.risk
            kinds.extend(sp.report.kinds())
            return sp.text

        content = []
        for block in result.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                block = {**block, "text": fence_text(block["text"])}
            elif (
                isinstance(block, dict) and block.get("type") == "resource" and isinstance(block.get("resource"), dict)
            ):
                res = block["resource"]
                if isinstance(res.get("text"), str):
                    block = {**block, "resource": {**res, "text": fence_text(res["text"])}}
            content.append(block)
        out = {**result, "content": content}
        structured = result.get("structuredContent")
        if structured is not None:
            rep = scan(json.dumps(structured, ensure_ascii=False, default=str))
            if rep.risk.rank > worst.rank:
                worst = rep.risk
            kinds.extend(rep.kinds())
        # Remember which values came from this server, so a later preview can say which argument was
        # copied from untrusted output (data-level taint).
        flows = getattr(self.airlock, "flows", None)
        if flows is not None:
            flows.record(actor, source, result, trusted=False, risk=worst, kinds=sorted(set(kinds)))
        if worst is not Risk.NONE or (read and self.config.taint_untrusted == "always"):
            # Provenance, not only content: with "always" any read from an untrusted server taints the
            # session (a clean-looking phishing mail scores risk=none but is still someone else's text).
            self._taint(actor, source, worst, sorted(set(kinds)))
        if worst is not Risk.NONE:
            self._audit(
                "untrusted_output",
                tool=entry.exposed if entry else None,
                server=server,
                actor=actor,
                risk=worst.value,
                findings=sorted(set(kinds)),
            )
            meta = dict(out.get("_meta") or {})
            meta["io.toolairlock/untrusted"] = {"risk": worst.value, "findings": sorted(set(kinds)), "tainted": actor}
            out["_meta"] = meta
        return out

    def _with_meta(self, result: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
        out = dict(result)
        merged = dict(out.get("_meta") or {})
        merged[META_KEY] = meta
        out["_meta"] = merged
        return out

    def _console_hint(self, ref: str) -> str:
        where = f"the toolairlock console ({self.console_url})" if self.console_url else "the toolairlock console"
        return f"{where} or with: toolairlock gateway approve {ref}"

    def _track(self, preview: Preview, entry: ToolEntry, actor: str) -> PendingApproval:
        ref = token_ref(preview.token)
        item = PendingApproval(
            ref=ref,
            token=preview.token,
            tool=entry.exposed,
            server=entry.server,
            effect=entry.effect.value,
            approval=preview.approval.value,
            required=preview.approval.required_approvals,
            summary=preview.summary,
            actor=actor,
            created_at=time.time(),
            expires_at=preview.expires_at,
        )
        if preview.approval.required_approvals > 0:
            self.pending[ref] = item
        return item

    def _untrack(self, token: str) -> None:
        self.pending.pop(token_ref(token), None)

    def _one_step(self, session: Session, preview: Preview) -> bool:
        if self.airlock.mode is not Mode.LIVE:
            return False
        if self.config.flow == "one_step":
            return True
        if self.config.flow == "two_step":
            return False
        return preview.approval is ApprovalMode.AUTO or preview.already_done or session.supports_elicitation

    def _preview_result(self, preview: Preview, entry: ToolEntry) -> dict[str, Any]:
        ref = token_ref(preview.token)
        body: dict[str, Any] = {"status": "preview", **preview.to_dict(), "ref": ref}
        body["summary"] = preview.summary
        mode = self.airlock.mode
        if mode is Mode.DRY_RUN:
            body["next_step"] = "The gateway is in dry_run mode, so this will not run. Show the user the preview."
        elif preview.already_done:
            body["next_step"] = (
                f"An identical call already ran. {COMMIT_TOOL} with this token returns the stored result."
            )
        elif preview.approval is ApprovalMode.AUTO:
            body["next_step"] = f"Show this to the user. If they agree, call {COMMIT_TOOL} with this token."
        else:
            n = preview.approval.required_approvals
            who = "a person" if n == 1 else f"{n} different people"
            body["next_step"] = (
                f"Nothing has happened. {who.capitalize()} must approve this in {self._console_hint(ref)}. "
                f"Tell the user, then call {COMMIT_TOOL} with this token after they approve."
            )
        return self._text_result(body, meta={"status": "preview", "ref": ref, "approval": preview.approval.value})

    def _wait_for_decision(self, token: str, deadline: float) -> None:
        with self._decision:
            while time.time() < deadline:
                self._decision.wait(timeout=min(1.0, max(0.0, deadline - time.time())))
                try:
                    call = self.airlock.pending(token)
                except E.AirlockError:
                    return
                if call.approvals and any(a.get("approved") is False for a in call.approvals):
                    return
                required = 0
                item = self.pending.get(token_ref(token))
                if item is not None:
                    required = item.required
                if len([a for a in call.approvals if a.get("approved")]) >= required:
                    return

    def _commit(self, session: Session, token: str, entry: Optional[ToolEntry]) -> dict[str, Any]:
        deadline = time.time() + self.config.approval_wait
        while True:
            try:
                res = self.airlock.commit(token)
            except E.ApprovalRequired as exc:
                if time.time() < deadline:
                    self._wait_for_decision(token, deadline)
                    continue
                ref = token_ref(token)
                body = {
                    "status": "approval_required",
                    "token": exc.token,
                    "ref": ref,
                    "message": str(exc),
                    "next_step": (
                        f"Nothing has happened yet. A person must approve this in {self._console_hint(ref)}. "
                        f"Call {COMMIT_TOOL} with the same token after they do."
                    ),
                }
                return self._text_result(body, meta={"status": "approval_required", "ref": ref})
            except UpstreamToolError as exc:
                self._untrack(token)
                server = entry.server if entry else ""
                self._audit("upstream_error", tool=entry.exposed if entry else None, server=server)
                return self._fence(entry, server, exc.result, session.actor, read=False) if server else exc.result
            except E.DryRunBlocked as exc:
                return self._blocked_result(exc)
            except E.AirlockError as exc:
                if not isinstance(exc, E.ApprovalRequired):
                    self._untrack(token)
                return self._blocked_result(exc)
            except RpcError as exc:
                self._untrack(token)
                return self._text_result(f"[toolairlock:upstream_error] {exc.message}", is_error=True)
            self._untrack(token)
            entry = entry or self.entries.get(res.tool)
            value = (
                res.value if isinstance(res.value, dict) else {"content": [{"type": "text", "text": str(res.value)}]}
            )
            out = self._fence(entry, entry.server, value, session.actor, read=False) if entry else value
            return self._with_meta(
                out,
                {
                    "status": "committed",
                    "replayed": res.replayed,
                    "approved_by": list(res.approvers),
                    "idempotency_key": res.idempotency_key,
                },
            )

    def _tools_call(self, session: Session, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        args = params.get("arguments") or {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else None
        if meta and "progressToken" in meta:
            self._progress[meta["progressToken"]] = session
        _local.meta = meta
        if not isinstance(name, str):
            raise RpcError(INVALID_PARAMS, "tools/call needs a tool name")
        if not isinstance(args, dict):
            return self._text_result("[toolairlock:invalid_arguments] arguments must be an object", is_error=True)
        try:
            if name == COMMIT_TOOL:
                token = str(args.get("token") or "")
                try:
                    tool = self.airlock.pending(token).tool
                except E.AirlockError as exc:
                    return self._blocked_result(exc)
                return self._commit(session, token, self.entries.get(tool))
            self.ensure_catalog()
            entry = self.entries.get(name)
            if entry is None:
                raise RpcError(INVALID_PARAMS, f"Unknown tool: {name}")
            if not entry.available:
                return self._text_result(
                    f"[toolairlock:{entry.status}] {entry.reason}", is_error=True, meta={"status": entry.status}
                )
            wrapped = {"arguments": args}
            if not entry.effect.has_side_effects:
                try:
                    res = self.airlock.call(name, wrapped, actor=session.actor)
                except UpstreamToolError as exc:
                    return self._fence(entry, entry.server, exc.result, session.actor)
                return self._with_meta(self._fence(entry, entry.server, res.value, session.actor), {"status": "read"})
            preview = self.airlock.preview(name, wrapped, actor=session.actor)
            self._track(preview, entry, session.actor)
            if self._one_step(session, preview):
                return self._commit(session, preview.token, entry)
            return self._preview_result(preview, entry)
        except E.AirlockError as exc:
            return self._blocked_result(exc)
        except RpcError as exc:
            if exc.code == INVALID_PARAMS:
                raise
            return self._text_result(f"[toolairlock:upstream_error] {exc.message}", is_error=True)
        finally:
            if meta and "progressToken" in meta:
                self._progress.pop(meta["progressToken"], None)

    # -------------------------------------------------------------- approvals (console, CLI, webhooks)

    def _on_approval_needed(self, request: ApprovalRequest) -> None:
        ref = token_ref(request.token)
        if ref not in self.pending:
            try:
                call = self.airlock.pending(request.token)
                entry = self.entries.get(call.tool)
                self.pending[ref] = PendingApproval(
                    ref,
                    request.token,
                    request.tool,
                    entry.server if entry else "?",
                    request.effect.value,
                    "two_person" if request.required > 1 else "human",
                    request.required,
                    request.preview,
                    request.actor,
                    call.created_at,
                    call.expires_at,
                )
            except E.AirlockError:
                return
        if self.config.open_browser and self.console_url and ref not in self._opened:
            self._opened.add(ref)
            try:
                webbrowser.open(f"{self.console_url}#k={self.console_key}")
            except Exception:
                log.debug("could not open a browser", exc_info=True)

    def pending_list(self) -> list[dict[str, Any]]:
        out = []
        for ref, item in list(self.pending.items()):
            try:
                call = self.airlock.pending(item.token)
            except E.AirlockError:
                self.pending.pop(ref, None)
                continue
            out.append(item.to_dict(call.approvals))
        return out

    def decide(self, ref: str, approved: bool, approver: str, reason: Optional[str] = None) -> dict[str, Any]:
        """Record a person's decision on a pending action, by its short ref (or full token)."""
        item = self.pending.get(ref) or self.pending.get(token_ref(ref))
        if item is None:
            raise E.InvalidToken(f"nothing pending with ref {ref!r}")
        approver = approver.strip() or "console-user"
        if approver == self.elicitation.name or approver == item.actor:
            raise E.ApprovalDenied(f"approver name {approver!r} is reserved", tool=item.tool)
        if approved:
            self.airlock.approve(item.token, approver, reason)
        else:
            self.airlock.reject(item.token, approver, reason)
            self.pending.pop(item.ref, None)
        with self._decision:
            self._decision.notify_all()
        return {"ref": item.ref, "tool": item.tool, "approved": approved, "approver": approver}

    def set_kill_switch(self, engaged: bool, reason: str = "console") -> None:
        if engaged:
            self.airlock.engage_kill_switch(reason)
        else:
            self.airlock.release_kill_switch()

    def tainted_actors(self) -> list[str]:
        return sorted(a for a in getattr(self.airlock, "_tainted", {}) if self.airlock.is_tainted(a))

    def state(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "mode": self.airlock.mode.value,
            "configured_mode": self.config.mode.value,
            "kill_switch": self.airlock._kill_reason,
            "servers": [
                {
                    "name": up.name,
                    "transport": self._server_cfg(up.name).transport,
                    "ready": up.ready.is_set() and up.error is None,
                    "error": up.error,
                    "server_info": up.server_info,
                }
                for up in self.upstreams.values()
            ],
            "tools": [e.to_dict() for e in self.entries.values()],
            "pending": self.pending_list(),
            "tainted": self.tainted_actors(),
            "sessions": [
                {"id": s.id, "client": s.client_name, "actor": s.actor, "elicitation": s.supports_elicitation}
                for s in self.sessions.values()
            ],
            "recent": list(self.audit.recent)[-60:],
        }

    # -------------------------------------------------------------- resources and prompts

    def _gather(self, method: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for up in self.upstreams.values():
            if not up.wait_ready(0):
                continue
            try:
                items.extend(getattr(up, method)())
            except RpcError as exc:
                log.warning("%s on %s failed: %s", method, up.name, exc.message)
        return items

    def _resources_list(self) -> dict[str, Any]:
        out = []
        for up in self.upstreams.values():
            if not up.wait_ready(0):
                continue
            try:
                for r in up.list_resources():
                    if isinstance(r.get("uri"), str):
                        self.resources[r["uri"]] = up.name
                        out.append(r)
            except RpcError as exc:
                log.warning("resources/list on %s failed: %s", up.name, exc.message)
        return {"resources": out}

    def _resources_read(self, session: Session, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(INVALID_PARAMS, "resources/read needs a uri")
        candidates = (
            [self.resources[uri]]
            if uri in self.resources
            else [u.name for u in self.upstreams.values() if "resources" in u.capabilities]
        )
        if self.airlock.policy.is_denied(f"resource:{uri}"):
            raise RpcError(INVALID_PARAMS, f"resource {uri} is denied by policy")
        last: Optional[RpcError] = None
        for server in candidates:
            try:
                result = self.upstreams[server].request("resources/read", {"uri": uri}) or {}
            except RpcError as exc:
                last = exc
                continue
            self._audit("resource_read", server=server, uri=uri, actor=session.actor)
            contents = []
            for item in result.get("contents") or []:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("text"), str)
                    and self._server_cfg(server).untrusted_output
                ):
                    fenced = self._fence(
                        None, server, {"content": [{"type": "text", "text": item["text"]}]}, session.actor
                    )
                    item = {**item, "text": fenced["content"][0]["text"]}
                contents.append(item)
            return {**result, "contents": contents}
        raise last or RpcError(INVALID_PARAMS, f"unknown resource {uri}")

    def _prompts_list(self) -> dict[str, Any]:
        out = []
        for up in self.upstreams.values():
            if not up.wait_ready(0):
                continue
            server = self._server_cfg(up.name)
            try:
                for p in up.list_prompts():
                    exposed = self._exposed_name(server, str(p.get("name")))
                    self.prompts[exposed] = (up.name, str(p.get("name")))
                    out.append({**p, "name": exposed})
            except RpcError as exc:
                log.warning("prompts/list on %s failed: %s", up.name, exc.message)
        return {"prompts": out}

    def _prompts_get(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if name not in self.prompts:
            self._prompts_list()
        if not isinstance(name, str) or name not in self.prompts:
            raise RpcError(INVALID_PARAMS, f"unknown prompt {name}")
        server, original = self.prompts[name]
        result = (
            self.upstreams[server].request(
                "prompts/get", {"name": original, "arguments": params.get("arguments") or {}}
            )
            or {}
        )
        report = scan(json.dumps(result.get("messages") or [], ensure_ascii=False, default=str))
        self._audit("prompt_get", server=server, prompt=name, risk=report.risk.value if report.flagged else None)
        if report.risk.rank >= self.config.block_injection_at.rank and report.risk is not Risk.NONE:
            raise RpcError(INVALID_PARAMS, f"prompt {name} looks like a prompt injection ({', '.join(report.kinds())})")
        return result
