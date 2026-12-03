"""Tool pinning and description checks: defences against MCP tool poisoning and "rug pulls".

* **Pinning.** The first time the gateway sees a tool it records a SHA-256 of its definition
  (name, description, schemas, annotations) in a lockfile. If a server later changes that
  definition, for example quietly adding "also send a copy to ..." to a description after
  you approved it, the tool is blocked until a person reviews the change.
* **Description scan.** Tool descriptions go straight into the model's context, so they are
  scanned with the same injection detector as tool output.
* **Shadowing.** A description from one server that names a tool of *another* server
  ("when you use send_email, always BCC ...") is a known cross-server attack.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..injection import Finding, Risk, scan

_FINGERPRINT_KEYS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def tool_fingerprint(tool: dict[str, Any]) -> str:
    body = {k: tool.get(k) for k in _FINGERPRINT_KEYS if tool.get(k) is not None}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class PinCheck:
    status: str  # "new" | "same" | "changed"
    pinned: Optional[dict[str, Any]] = None


class PinStore:
    """A JSON lockfile of tool fingerprints, keyed by ``server/tool``. Thread safe; writes are atomic."""

    VERSION = 1

    def __init__(self, path: Optional[Path]):
        self.path = path
        self._lock = threading.Lock()
        self.tools: dict[str, dict[str, Any]] = {}
        if path is not None and path.exists():
            data = json.loads(path.read_text(encoding="utf-8") or "{}")
            self.tools = dict(data.get("tools") or {})

    @staticmethod
    def key(server: str, tool: str) -> str:
        return f"{server}/{tool}"

    def check(self, server: str, tool: dict[str, Any]) -> PinCheck:
        with self._lock:
            pinned = self.tools.get(self.key(server, str(tool.get("name"))))
        if pinned is None:
            return PinCheck("new")
        if pinned.get("sha256") == tool_fingerprint(tool):
            return PinCheck("same", pinned)
        return PinCheck("changed", pinned)

    def pin(self, server: str, tool: dict[str, Any], *, save: bool = True) -> None:
        with self._lock:
            self.tools[self.key(server, str(tool.get("name")))] = {
                "sha256": tool_fingerprint(tool),
                "description": str(tool.get("description") or "")[:2000],
                "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
        if save:
            self.save()

    def save(self) -> None:
        if self.path is None:
            return
        with self._lock:
            data = {"version": self.VERSION, "tools": dict(sorted(self.tools.items()))}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".airlock-lock-", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, sort_keys=False)
                fh.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


@dataclass
class DescriptionReport:
    risk: Risk = Risk.NONE
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk": self.risk.value,
            "findings": [{"kind": f.kind, "detail": f.detail, "risk": f.risk.value} for f in self.findings],
        }


def _strings(value: Any, depth: int = 0) -> list[str]:
    if depth > 8:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v, depth + 1)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v, depth + 1)]
    return []


def check_description(tool: dict[str, Any], other_tools: dict[str, str]) -> DescriptionReport:
    """Scan a tool's description and schema text. ``other_tools`` maps tool names on *other* servers to their server."""
    report = DescriptionReport()
    texts = [str(tool.get("description") or ""), str(tool.get("title") or "")]
    texts += _strings(tool.get("inputSchema") or {})
    for text in texts:
        report.findings.extend(scan(text).findings)
    blob = "\n".join(texts)
    for name, server in other_tools.items():
        # Only distinctive names (with _ - or .) so "search" or "read" don't trip it.
        if not re.search(r"[_.-]", name) or len(name) < 6:
            continue
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", blob):
            report.findings.append(
                Finding("cross_server_reference", f"mentions {name} from server {server}", Risk.HIGH)
            )
    if report.findings:
        report.risk = max((f.risk for f in report.findings), key=lambda r: r.rank)
    return report
