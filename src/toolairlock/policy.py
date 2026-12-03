"""Who has to approve what."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Literal, Optional, Union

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

    Then ``deny`` / ``allow`` lists apply, and a *tainted* actor is escalated from
    ``AUTO`` to ``HUMAN`` for any side effect.

    ``taint_untrusted`` decides what taints an actor. ``"always"`` (the default): reading
    any tool marked ``untrusted_output`` taints it, whatever the text says, because a
    polite phishing mail has no injection markers to find. ``"flagged"``: only output that
    the scanner or the tool's ``output_check`` flagged taints it (the 0.1 behaviour).
    """

    defaults: dict[Effect, ApprovalMode] = field(default_factory=lambda: dict(DEFAULT_APPROVALS))
    rules: dict[str, ApprovalMode] = field(default_factory=dict)
    deny: tuple[str, ...] = ()
    allow: Optional[tuple[str, ...]] = None
    block_injection_at: Risk = Risk.HIGH
    escalate_when_tainted: bool = True
    taint_untrusted: Literal["always", "flagged"] = "always"
    arg_rules: dict[str, dict[str, Union[ApprovalMode, str]]] = field(default_factory=dict)
    actor_taint_fallback: bool = True
    maker_checker: bool = True
    preview_ttl: float = 300.0

    def __post_init__(self) -> None:
        if self.taint_untrusted not in ("always", "flagged"):
            raise ValueError(f"taint_untrusted must be 'always' or 'flagged', not {self.taint_untrusted!r}")
        self.arg_rules = {
            tool: {arg: ApprovalMode(mode) for arg, mode in rules.items()} for tool, rules in self.arg_rules.items()
        }

    def arg_rules_for(self, tool: str) -> dict[str, ApprovalMode]:
        """Argument rules from every glob that matches ``tool``; the stricter mode wins per argument."""
        out: dict[str, ApprovalMode] = {}
        for pat, rules in self.arg_rules.items():
            if fnmatch.fnmatchcase(tool, pat):
                for arg, mode in rules.items():
                    out[arg] = out[arg].stricter(ApprovalMode(mode)) if arg in out else ApprovalMode(mode)
        return out

    @staticmethod
    def rule_for_arg(rules: dict[str, ApprovalMode], arg: str) -> Optional[ApprovalMode]:
        found: Optional[ApprovalMode] = None
        for pat, mode in rules.items():
            if fnmatch.fnmatchcase(arg, pat):
                found = mode if found is None else found.stricter(mode)
        return found

    def is_denied(self, tool: str) -> bool:
        if any(fnmatch.fnmatchcase(tool, pat) for pat in self.deny):
            return True
        return self.allow is not None and not any(fnmatch.fnmatchcase(tool, pat) for pat in self.allow)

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
