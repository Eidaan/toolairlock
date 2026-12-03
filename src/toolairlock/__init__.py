"""toolairlock: preview, approve, dedupe, cap and audit every side effect an AI agent takes."""

from ._version import __version__
from .approvals import AutoApprove, CallbackApprover, CLIApprover, DenyAll, WebhookApprover
from .audit import JSONLAuditLog, MemoryAuditLog, verify_chain
from .budget import Limit
from .errors import (
    AirlockBlocked,
    AirlockError,
    ApprovalDenied,
    ApprovalRequired,
    BudgetExceeded,
    DryRunBlocked,
    DuplicateInFlight,
    InjectionBlocked,
    InvalidArguments,
    InvalidToken,
    KillSwitchEngaged,
    PolicyDenied,
    RateLimited,
    TaintedArgument,
    TokenAlreadyUsed,
    TokenExpired,
    UnknownTool,
)
from .guard import Airlock
from .injection import Finding, Risk, scan, spotlight, spotlight_instructions
from .policy import Policy
from .provenance import check_senders, lookalike_of, sender_findings
from .redact import Redactor
from .store import MemoryStore, SQLiteStore
from .types import ApprovalDecision, ApprovalMode, ApprovalRequest, CallResult, Effect, Mode, Preview, ToolSpec

__all__ = [
    "Airlock",
    "AirlockBlocked",
    "AirlockError",
    "ApprovalDecision",
    "ApprovalDenied",
    "ApprovalMode",
    "ApprovalRequest",
    "ApprovalRequired",
    "AutoApprove",
    "BudgetExceeded",
    "CLIApprover",
    "CallResult",
    "CallbackApprover",
    "DenyAll",
    "DryRunBlocked",
    "DuplicateInFlight",
    "Effect",
    "Finding",
    "InjectionBlocked",
    "InvalidArguments",
    "InvalidToken",
    "JSONLAuditLog",
    "KillSwitchEngaged",
    "Limit",
    "MemoryAuditLog",
    "MemoryStore",
    "Mode",
    "Policy",
    "PolicyDenied",
    "Preview",
    "RateLimited",
    "Redactor",
    "Risk",
    "SQLiteStore",
    "TaintedArgument",
    "TokenAlreadyUsed",
    "TokenExpired",
    "ToolSpec",
    "UnknownTool",
    "WebhookApprover",
    "__version__",
    "check_senders",
    "lookalike_of",
    "scan",
    "sender_findings",
    "spotlight",
    "spotlight_instructions",
    "verify_chain",
]
