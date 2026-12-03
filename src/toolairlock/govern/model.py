"""Value types for the governance kit: tiers, controls and check results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Tier(str, Enum):
    """How far a system reaches into AI. Each tier adds a baseline on top of the one below."""

    A = "A"
    """A plain application with no model calls."""

    B = "B"
    """Calls a language model."""

    C = "C"
    """Retrieval-augmented: the model answers from a knowledge store."""

    D = "D"
    """Agentic: the model can call tools that act on the world."""

    @property
    def rank(self) -> int:
        return "ABCD".index(self.value)

    @property
    def label(self) -> str:
        return {
            "A": "non-AI app",
            "B": "LLM calls",
            "C": "RAG",
            "D": "agentic (tools / actions)",
        }[self.value]

    def includes(self, other: Tier) -> bool:
        """True when a system at this tier must meet ``other``'s baseline."""
        return self.rank >= other.rank

    @classmethod
    def parse(cls, value: Any) -> Tier:
        text = str(value).strip().upper()
        if text not in {"A", "B", "C", "D"}:
            raise ValueError(f"tier must be one of A, B, C, D (got {value!r})")
        return cls(text)


class Pillar(str, Enum):
    INVENTORY = "inventory"
    GATEWAY = "gateway"
    OBSERVABILITY = "observability"
    GUARDRAILS = "guardrails"
    EVALS = "evals"
    POLICY_AUDIT = "policy-and-audit"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"

    @property
    def weight(self) -> int:
        return {"critical": 3, "high": 2, "medium": 1}[self.value]


class Evidence(str, Enum):
    """Where a control's proof comes from. Live beats static beats declared."""

    LIVE = "live"
    """Read from a running gateway or tracing backend."""

    STATIC = "static"
    """Read from the code, CI and config in the repository."""

    REGISTER = "register"
    """Read from the register file (self-declared, checked for consistency)."""


class Status(str, Enum):
    PASS = "pass"  # noqa: S105 - a status, not a secret
    WARN = "warn"
    FAIL = "fail"
    UNVERIFIED = "unverified"
    """Needs live evidence that could not be collected (no endpoint, no key, offline)."""
    NOT_APPLICABLE = "n/a"

    @property
    def credit(self) -> float:
        return {"pass": 1.0, "warn": 0.5}.get(self.value, 0.0)

    @property
    def icon(self) -> str:
        return {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "unverified": "UNVERIFIED", "n/a": "n/a"}[self.value]


@dataclass(frozen=True)
class Control:
    """One requirement in the baseline, with where it maps in OWASP LLM Top 10 (2025) and NIST AI RMF 1.0."""

    id: str
    pillar: Pillar
    title: str
    min_tier: Tier
    severity: Severity
    evidence: Evidence
    owasp: tuple[str, ...]
    nist: tuple[str, ...]
    fix: str

    def applies_to(self, tier: Tier) -> bool:
        return tier.includes(self.min_tier)


@dataclass
class CheckResult:
    control: Control
    status: Status
    summary: str
    evidence: list[str] = field(default_factory=list)
    level: Evidence | None = None

    def to_dict(self) -> dict[str, Any]:
        c = self.control
        return {
            "id": c.id,
            "title": c.title,
            "pillar": c.pillar.value,
            "severity": c.severity.value,
            "status": self.status.value,
            "summary": self.summary,
            "evidence": list(self.evidence),
            "evidence_level": self.level.value if self.level else None,
            "owasp": list(c.owasp),
            "nist": list(c.nist),
            "fix": c.fix if self.status not in (Status.PASS, Status.NOT_APPLICABLE) else None,
        }
