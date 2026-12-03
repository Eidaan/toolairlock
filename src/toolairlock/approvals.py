"""Pluggable approvers.

An approver receives an :class:`ApprovalRequest` and returns an :class:`ApprovalDecision`.
Return ``approved=None`` when the decision will arrive later (webhook, chat button,
LangGraph interrupt); the caller then gets :class:`~toolairlock.errors.ApprovalRequired`
and commits again once :meth:`Airlock.approve` has recorded the answer.
"""

from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Callable
from typing import Any, Optional, Protocol

from ._version import USER_AGENT
from .types import ApprovalDecision, ApprovalRequest

log = logging.getLogger(__name__)


class Approver(Protocol):
    def __call__(self, request: ApprovalRequest) -> ApprovalDecision: ...


class AutoApprove:
    """Approves everything. For tests and trusted local scripts only."""

    def __init__(self, name: str = "auto"):
        self.name = name

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(True, self.name, "auto-approved")


class DenyAll:
    def __init__(self, name: str = "deny-all"):
        self.name = name

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(False, self.name, "no approver configured")


class CallbackApprover:
    """Wrap any function ``(request) -> bool | ApprovalDecision``."""

    def __init__(self, fn: Callable[[ApprovalRequest], Any], name: str = "callback"):
        self.fn = fn
        self.name = name

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        out = self.fn(request)
        if isinstance(out, ApprovalDecision):
            return out
        return ApprovalDecision(bool(out), self.name)


class CLIApprover:
    """Asks on the terminal. ``input_fn`` and ``output_fn`` are injectable for tests."""

    def __init__(
        self,
        name: str,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ):
        self.name = name
        self.input_fn = input_fn
        self.output_fn = output_fn

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        self.output_fn(
            f"\n[{self.name}] approval needed for {request.tool} ({request.effect.value})\n"
            f"  requested by: {request.actor}\n"
            f"  preview: {json.dumps(request.preview, default=str)}\n"
            f"  args: {json.dumps(request.args, default=str)}"
        )
        if request.already_approved_by:
            self.output_fn(f"  already approved by: {', '.join(request.already_approved_by)}")
        answer = self.input_fn(f"[{self.name}] approve? [y/N] ").strip().lower()
        return ApprovalDecision(answer in ("y", "yes"), self.name, None if answer else "no answer")


class WebhookApprover:
    """Posts the request to a URL and returns a *pending* decision.

    Wire the receiving side (Slack, Teams, an internal page) to call
    :meth:`Airlock.approve` or :meth:`Airlock.reject` with the token.
    ``transport`` defaults to a plain ``urllib`` POST and can be swapped for tests.
    """

    def __init__(
        self,
        url: str,
        name: str = "webhook",
        headers: Optional[dict[str, str]] = None,
        transport: Optional[Callable[[str, bytes, dict[str, str]], None]] = None,
        timeout: float = 5.0,
    ):
        if not url.startswith("https://") and not url.startswith("http://localhost"):
            raise ValueError("webhook url must be https (or http://localhost for development)")
        self.url = url
        self.name = name
        self.headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT, **(headers or {})}
        self.timeout = timeout
        self.transport = transport or self._post

    def _post(self, url: str, body: bytes, headers: dict[str, str]) -> None:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - scheme checked above
            resp.read()

    def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        payload = {
            "tool": request.tool,
            "effect": request.effect.value,
            "args": request.args,
            "preview": request.preview,
            "token": request.token,
            "actor": request.actor,
            "required_approvals": request.required,
            "already_approved_by": list(request.already_approved_by),
        }
        try:
            self.transport(self.url, json.dumps(payload, default=str).encode(), self.headers)
        except Exception as exc:  # fail closed: a failed notification never approves
            log.warning("webhook approver could not notify %s: %s", self.url, exc)
            return ApprovalDecision(False, self.name, f"notification failed: {exc}")
        return ApprovalDecision(None, self.name, "sent for out-of-band approval")
