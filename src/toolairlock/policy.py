"""Who has to approve what."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Optional

from .injection import Risk
from .types import ApprovalMode, Effect, ToolSpec

DEFAULT_APPROVALS: dict[Effect, ApprovalMode] = {
    Effect.READ: ApprovalMode.AUTO,
    Effect.WRITE: ApprovalMode.AUTO,
    Effect.DESTRUCTIVE: ApprovalMode.HUMAN,
    Effect.EXTERNAL: ApprovalMode.HUMAN,
}


@dataclass
class Policy:
    """Approval rules.

    Resolution order for a tool's approval mode:

    1. ``ToolSpec.approval`` if the tool sets one,
    2. the first glob in ``rules`` that matches the tool name,
    3. ``defaults[effect]``.

    Then ``deny`` / ``allow`` lists apply, and a *tainted* actor (one that has read
    flagged untrusted content) is escalated from ``AUTO`` to ``HUMAN`` for any side effect.
    """

    defaults: dict[Effect, ApprovalMode] = field(default_factory=lambda: dict(DEFAULT_APPROVALS))
    rules: dict[str, ApprovalMode] = field(default_factory=dict)
    deny: tuple[str, ...] = ()
    allow: Optional[tuple[str, ...]] = None
    block_injection_at: Risk = Risk.HIGH
    escalate_when_tainted: bool = True
    maker_checker: bool = True
    preview_ttl: float = 300.0

    def is_denied(self, tool: str) -> bool:
        if any(fnmatch.fnmatchcase(tool, pat) for pat in self.deny):
            return True
        if self.allow is not None and not any(fnmatch.fnmatchcase(tool, pat) for pat in self.allow):
            return True
        return False

    def approval_for(self, spec: ToolSpec, *, tainted: bool = False) -> ApprovalMode:
        if spec.approval is not None:
            mode = spec.approval
        else:
            mode = next(
                (m for pat, m in self.rules.items() if fnmatch.fnmatchcase(spec.name, pat)),
                self.defaults.get(spec.effect, ApprovalMode.HUMAN),
            )
        if self.is_denied(spec.name):
            return ApprovalMode.DENY
        if tainted and self.escalate_when_tainted and spec.effect.has_side_effects:
            mode = mode.stricter(ApprovalMode.HUMAN)
        return mode
