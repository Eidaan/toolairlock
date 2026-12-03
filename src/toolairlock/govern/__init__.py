"""Governance as code for AI systems, built on toolairlock.

Classify every system by tier (A non-AI, B LLM calls, C RAG, D agentic), wire each one into a
central gateway, tracing, PII guard and eval stage with a thin integration, and prove it with live
evidence instead of self-reported answers.

Needs the ``govern`` extra: ``pip install "toolairlock[govern]"``.
"""

from .catalog import CONTROLS, NIST_AI_RMF, OWASP_LLM_2025, baseline
from .classify import Classification, classify
from .engine import LiveConfig, evaluate
from .model import CheckResult, Control, Evidence, Pillar, Severity, Status, Tier
from .register import Register, RegisterError, approve, is_pinned, load
from .report import Report
from .scan import ScanResult, scan_repo

__all__ = [
    "CONTROLS",
    "NIST_AI_RMF",
    "OWASP_LLM_2025",
    "CheckResult",
    "Classification",
    "Control",
    "Evidence",
    "LiveConfig",
    "Pillar",
    "Register",
    "RegisterError",
    "Report",
    "ScanResult",
    "Severity",
    "Status",
    "Tier",
    "approve",
    "baseline",
    "classify",
    "evaluate",
    "is_pinned",
    "load",
    "scan_repo",
]
