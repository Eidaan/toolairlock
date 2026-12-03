"""Exceptions. Every refusal is an :class:`AirlockBlocked` so adapters can catch one type."""

from __future__ import annotations

from typing import Any, Optional


class AirlockError(Exception):
    """Base class for all toolairlock errors."""


class ConfigError(AirlockError):
    """The airlock or a tool was configured incorrectly."""


class UnknownTool(AirlockError):
    """No tool with that name is registered."""


class AirlockBlocked(AirlockError):
    """A call was refused. ``code`` is stable and machine readable."""

    code = "blocked"

    def __init__(self, message: str, *, tool: Optional[str] = None, details: Optional[dict[str, Any]] = None):
        super().__init__(message)
        self.tool = tool
        self.details = details or {}

    def to_tool_message(self) -> str:
        """Text safe to hand back to an LLM as the tool result."""
        return f"[toolairlock:{self.code}] {self}"


class KillSwitchEngaged(AirlockBlocked):
    code = "kill_switch"


class DryRunBlocked(AirlockBlocked):
    code = "dry_run"


class PolicyDenied(AirlockBlocked):
    code = "policy_denied"


class ApprovalRequired(AirlockBlocked):
    """Not enough approvals yet. Carry the token and retry commit once approved."""

    code = "approval_required"

    def __init__(self, message: str, *, token: str, **kw: Any):
        super().__init__(message, **kw)
        self.token = token


class ApprovalDenied(AirlockBlocked):
    code = "approval_denied"


class BudgetExceeded(AirlockBlocked):
    code = "budget_exceeded"


class RateLimited(AirlockBlocked):
    code = "rate_limited"


class PreviewRequired(AirlockBlocked):
    code = "preview_required"


class InvalidToken(AirlockBlocked):
    code = "invalid_token"


class TokenExpired(AirlockBlocked):
    code = "token_expired"


class TokenAlreadyUsed(AirlockBlocked):
    code = "token_used"


class DuplicateInFlight(AirlockBlocked):
    code = "duplicate_in_flight"


class InjectionBlocked(AirlockBlocked):
    code = "injection_blocked"


class TaintedArgument(AirlockBlocked):
    """An argument's value came from untrusted content and ``Policy.arg_rules`` forbids that."""

    code = "tainted_argument"


class InvalidArguments(AirlockBlocked):
    code = "invalid_arguments"
