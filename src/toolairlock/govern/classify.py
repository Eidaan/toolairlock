"""Work out a system's tier from its code: the highest thing it does decides the tier."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .model import Tier
from .scan import DEFAULT_EXCLUDE, Hit, ScanResult, scan_repo


@dataclass
class Classification:
    tier: Tier
    reasons: list[str] = field(default_factory=list)
    signals: dict[str, list[Hit]] = field(default_factory=dict)
    tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "label": self.tier.label,
            "reasons": self.reasons,
            "tools": self.tools,
            "signals": {k: [str(h) for h in v] for k, v in self.signals.items() if v},
        }


def classify_scan(scan: ScanResult) -> Classification:
    signals = {
        "llm_sdks": scan.llm_sdks,
        "vector_stores": scan.vector_stores,
        "retrieval": scan.retrieval,
        "agent_frameworks": scan.agent_frameworks,
        "tools": [Hit(t.file, t.line, f"tool {t.name}") for t in scan.tools],
    }
    tools = scan.tool_names()
    reasons: list[str] = []
    if tools or scan.agent_frameworks:
        tier = Tier.D
        if tools:
            reasons.append(f"defines {len(tools)} tool(s) a model can call: {', '.join(tools[:8])}")
        if scan.agent_frameworks:
            reasons.append(
                f"uses an agent framework ({scan.agent_frameworks[0].detail} at {scan.agent_frameworks[0].file})"
            )
    elif scan.vector_stores or scan.retrieval:
        tier = Tier.C
        first = (scan.vector_stores or scan.retrieval)[0]
        reasons.append(f"retrieves from a knowledge store ({first.detail} at {first.file})")
    elif scan.llm_sdks:
        tier = Tier.B
        reasons.append(f"calls a language model ({scan.llm_sdks[0].detail} at {scan.llm_sdks[0].file})")
    else:
        tier = Tier.A
        reasons.append("no model SDK, vector store or tool definition found")
    return Classification(tier, reasons, signals, tools)


def classify(path: str | Path, exclude: Optional[tuple[str, ...]] = None) -> Classification:
    return classify_scan(scan_repo(path, exclude if exclude is not None else DEFAULT_EXCLUDE))
