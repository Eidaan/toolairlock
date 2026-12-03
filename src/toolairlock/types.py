"""Core value types shared across toolairlock."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional, Union


class Effect(str, Enum):
    """What a tool does to the world. Drives default policy."""

    READ = "read"
    """No side effects. Safe to retry and to run without approval."""

    WRITE = "write"
    """Internal, reversible change (create a draft, add a row)."""

    DESTRUCTIVE = "destructive"
    """Deletes or overwrites data. Hard or impossible to undo."""

    EXTERNAL = "external"
    """Reaches outside the system: sends mail, moves money, calls a third party."""

    @property
    def has_side_effects(self) -> bool:
        return self is not Effect.READ


class ApprovalMode(str, Enum):
    """How many humans must approve a call before it runs."""

    AUTO = "auto"
    HUMAN = "human"
    TWO_PERSON = "two_person"
    DENY = "deny"

    @property
    def required_approvals(self) -> int:
        return {"auto": 0, "human": 1, "two_person": 2, "deny": 0}[self.value]

    def stricter(self, other: ApprovalMode) -> ApprovalMode:
        order = [ApprovalMode.AUTO, ApprovalMode.HUMAN, ApprovalMode.TWO_PERSON, ApprovalMode.DENY]
        return max(self, other, key=order.index)


class Mode(str, Enum):
    """Global execution mode. Acts as a kill switch.

    * ``LIVE``: side-effect tools may commit.
    * ``DRY_RUN``: side-effect tools can be previewed but never committed.
    * ``READ_ONLY``: side-effect tools are refused outright.
    """

    LIVE = "live"
    DRY_RUN = "dry_run"
    READ_ONLY = "read_only"

    @property
    def rank(self) -> int:
        return {"live": 0, "dry_run": 1, "read_only": 2}[self.value]

    def stricter(self, other: Mode) -> Mode:
        return self if self.rank >= other.rank else other


CostFn = Callable[[dict[str, Any]], float]
PreviewFn = Callable[..., Any]
OutputCheckFn = Callable[[Any], Any]
"""Gets a tool's raw result, returns an iterable of :class:`toolairlock.injection.Finding`."""


@dataclass(frozen=True)
class ToolSpec:
    """Everything the airlock knows about one tool."""

    name: str
    func: Callable[..., Any]
    effect: Effect
    description: str = ""
    idempotent: bool = False
    preview: Optional[PreviewFn] = None
    cost: Union[float, CostFn] = 0.0
    approval: Optional[ApprovalMode] = None
    untrusted_output: bool = False
    output_check: Optional[OutputCheckFn] = None
    trusted_output: bool = False
    scan_args: bool = True
    parameters: dict[str, Any] = field(default_factory=dict)

    def estimate_cost(self, args: dict[str, Any]) -> float:
        if callable(self.cost):
            return float(self.cost(args))
        return float(self.cost)

    @property
    def needs_preview(self) -> bool:
        return self.effect in (Effect.DESTRUCTIVE, Effect.EXTERNAL)


@dataclass
class ApprovalDecision:
    """One approver's answer. ``approved=None`` means the request is pending out of band."""

    approved: Optional[bool]
    approver: str
    reason: Optional[str] = None
    at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {"approved": self.approved, "approver": self.approver, "reason": self.reason, "at": self.at}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApprovalDecision:
        return cls(
            approved=data.get("approved"),
            approver=str(data["approver"]),
            reason=data.get("reason"),
            at=float(data.get("at", time.time())),
        )


@dataclass(frozen=True)
class ApprovalRequest:
    """What an approver is shown. Arguments are already redacted."""

    tool: str
    effect: Effect
    args: dict[str, Any]
    preview: Any
    token: str
    actor: str
    required: int
    already_approved_by: tuple[str, ...] = ()
    reason: str = ""
    untrusted_args: dict[str, list[str]] = field(default_factory=dict)
    """Arguments whose values came from untrusted reads, with the sources, e.g. ``{"account": ["read_inbox"]}``."""


@dataclass(frozen=True)
class Preview:
    """Returned by :meth:`Airlock.preview`. The token is the only way to commit."""

    token: str
    tool: str
    effect: Effect
    summary: Any
    expires_at: float
    approval: ApprovalMode
    idempotency_key: str
    already_done: bool = False
    """True when an identical call already completed; committing returns the stored result."""
    untrusted_args: dict[str, list[str]] = field(default_factory=dict)
    """Arguments whose values came from untrusted reads. Shown to the model and to approvers."""

    @property
    def expires_in(self) -> float:
        return max(0.0, self.expires_at - time.time())

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "tool": self.tool,
            "effect": self.effect.value,
            "summary": self.summary,
            "expires_in_seconds": round(self.expires_in, 1),
            "approval": self.approval.value,
            **({"already_done": True} if self.already_done else {}),
            **({"untrusted_args": self.untrusted_args} if self.untrusted_args else {}),
        }


@dataclass(frozen=True)
class CallResult:
    """Outcome of a committed or read call."""

    tool: str
    value: Any
    replayed: bool = False
    idempotency_key: Optional[str] = None
    approvers: tuple[str, ...] = ()
