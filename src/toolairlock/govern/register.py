"""The register: one file that lists every AI system, its owner, tier, models, tools and approval.

The register is a claim. ``check`` holds it up against the code and against live gateway and
tracing data, so a line in the register only counts when the evidence agrees with it.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .model import Tier

DEFAULT_REGISTER = "ai-register.yaml"
CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
EFFECTS = ("read", "write", "destructive", "external")

_DATE_IN_ID = re.compile(r"(19|20)\d{2}-?(0[1-9]|1[0-2])-?(0[1-9]|[12]\d|3[01])")
_VERSION_SUFFIX = re.compile(r"(-\d{3,4}$)|(@[\w.\-]+$)|(:(?!latest$)[\w.\-]+$)|(-v\d+(\.\d+)*$)")


class RegisterError(ValueError):
    """The register file is missing, malformed or inconsistent."""


def _yaml() -> Any:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise RegisterError('the governance kit needs PyYAML: pip install "toolairlock[govern]"') from exc
    return yaml


def is_pinned(model: str) -> bool:
    """True when a model id names a fixed version instead of a moving alias.

    ``gpt-4o-mini-2024-07-18``, ``claude-sonnet-4-5@20250929``, ``qwen3:4b`` and ``model-v2`` are pinned.
    ``gpt-4o``, ``some-model-latest`` and ``qwen3:latest`` are not.
    """
    name = model.strip()
    if not name or name.endswith(("latest", ":latest")):
        return False
    return bool(_DATE_IN_ID.search(name) or _VERSION_SUFFIX.search(name))


@dataclass
class Approval:
    reviewer: str
    date: dt.date
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {"reviewer": self.reviewer, "date": self.date.isoformat(), "digest": self.digest}


@dataclass
class KnowledgeSource:
    name: str
    store: str = ""
    classification: str = ""


@dataclass
class ToolEntry:
    name: str
    effect: str = "read"


@dataclass
class App:
    name: str
    owner: str
    tier: Tier
    description: str = ""
    use_cases: list[str] = field(default_factory=list)
    data_classification: str = ""
    models: list[str] = field(default_factory=list)
    repo: str = "."
    key_env: str = ""
    knowledge_sources: list[KnowledgeSource] = field(default_factory=list)
    tools: list[ToolEntry] = field(default_factory=list)
    approval: Optional[Approval] = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def digest(self) -> str:
        """Fingerprint of everything in the entry except the approval itself.

        An approval stores this digest. Edit the entry later (new model, new tool, higher tier)
        and the stored digest stops matching, so the approval goes stale until someone re-reviews.
        """
        body = {k: v for k, v in self.raw.items() if k != "approval"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]

    def tool(self, name: str) -> Optional[ToolEntry]:
        return next((t for t in self.tools if t.name == name), None)


@dataclass
class Policy:
    approved_models: list[str] = field(default_factory=list)
    require_pinned_versions: bool = True
    approval_max_age_days: int = 180
    trace_coverage_min: float = 0.9
    evidence_window_days: int = 7


@dataclass
class Register:
    path: Path
    apps: list[App]
    policy: Policy
    gateway_url: str = ""
    tracing_url: str = ""
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def app(self, name: str) -> App:
        for a in self.apps:
            if a.name == name:
                return a
        known = ", ".join(a.name for a in self.apps) or "none"
        raise RegisterError(f"no app named {name!r} in {self.path} (known: {known})")

    def repo_path(self, app: App) -> Path:
        return (self.path.parent / app.repo).resolve()


def _str_list(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, (str, int, float)) for v in value):
        raise RegisterError(f"{where} must be a list of strings")
    return [str(v) for v in value]


def _parse_app(data: Any, index: int) -> App:
    if not isinstance(data, dict):
        raise RegisterError(f"apps[{index}] must be a mapping")
    where = f"apps[{index}]"
    name = str(data.get("name") or "").strip()
    if not name:
        raise RegisterError(f"{where}: name is required")
    where = f"app {name!r}"
    try:
        tier = Tier.parse(data.get("tier", ""))
    except ValueError as exc:
        raise RegisterError(f"{where}: {exc}") from None
    classification = str(data.get("data_classification") or "").strip().lower()
    if classification and classification not in CLASSIFICATIONS:
        raise RegisterError(f"{where}: data_classification must be one of {', '.join(CLASSIFICATIONS)}")

    sources = []
    for i, s in enumerate(data.get("knowledge_sources") or []):
        if not isinstance(s, dict) or not s.get("name"):
            raise RegisterError(f"{where}: knowledge_sources[{i}] needs a name")
        sources.append(
            KnowledgeSource(str(s["name"]), str(s.get("store") or ""), str(s.get("classification") or "").lower())
        )

    tools = []
    for i, t in enumerate(data.get("tools") or []):
        if isinstance(t, str):
            t = {"name": t}
        if not isinstance(t, dict) or not t.get("name"):
            raise RegisterError(f"{where}: tools[{i}] needs a name")
        effect = str(t.get("effect") or "read").lower()
        if effect not in EFFECTS:
            raise RegisterError(f"{where}: tool {t['name']!r} effect must be one of {', '.join(EFFECTS)}")
        tools.append(ToolEntry(str(t["name"]), effect))

    approval = None
    raw_approval = data.get("approval")
    if raw_approval:
        if not isinstance(raw_approval, dict) or not raw_approval.get("reviewer"):
            raise RegisterError(f"{where}: approval needs reviewer, date and digest")
        try:
            date = raw_approval.get("date")
            approved_on = date if isinstance(date, dt.date) else dt.date.fromisoformat(str(date))
        except ValueError:
            raise RegisterError(f"{where}: approval date must be YYYY-MM-DD") from None
        approval = Approval(str(raw_approval["reviewer"]), approved_on, str(raw_approval.get("digest") or ""))

    gateway = data.get("gateway") or {}
    return App(
        name=name,
        owner=str(data.get("owner") or "").strip(),
        tier=tier,
        description=str(data.get("description") or "").strip(),
        use_cases=_str_list(data.get("use_cases"), f"{where}: use_cases"),
        data_classification=classification,
        models=_str_list(data.get("models"), f"{where}: models"),
        repo=str(data.get("repo") or "."),
        key_env=str(gateway.get("key_env") or "") if isinstance(gateway, dict) else "",
        knowledge_sources=sources,
        tools=tools,
        approval=approval,
        raw=data,
    )


def load(path: str | Path) -> Register:
    p = Path(path)
    if not p.is_file():
        raise RegisterError(f"register not found: {p} (create one with `toolairlock govern init`)")
    try:
        data = _yaml().safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        raise RegisterError(f"{p}: not valid YAML ({exc})") from None
    return parse(data, p)


def parse(data: Any, path: Path) -> Register:
    if not isinstance(data, dict):
        raise RegisterError(f"{path}: top level must be a mapping")
    apps = [_parse_app(a, i) for i, a in enumerate(data.get("apps") or [])]
    names = [a.name for a in apps]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise RegisterError(f"{path}: duplicate app names: {', '.join(dupes)}")
    pol = data.get("policy") or {}
    if not isinstance(pol, dict):
        raise RegisterError(f"{path}: policy must be a mapping")
    defaults = Policy()
    policy = Policy(
        approved_models=_str_list(pol.get("approved_models"), "policy.approved_models"),
        require_pinned_versions=bool(pol.get("require_pinned_versions", defaults.require_pinned_versions)),
        approval_max_age_days=int(pol.get("approval_max_age_days", defaults.approval_max_age_days)),
        trace_coverage_min=float(pol.get("trace_coverage_min", defaults.trace_coverage_min)),
        evidence_window_days=int(pol.get("evidence_window_days", defaults.evidence_window_days)),
    )
    gateway = data.get("gateway") or {}
    tracing = data.get("tracing") or {}
    return Register(
        path=path,
        apps=apps,
        policy=policy,
        gateway_url=str(gateway.get("url") or "") if isinstance(gateway, dict) else "",
        tracing_url=str(tracing.get("url") or "") if isinstance(tracing, dict) else "",
        raw=data,
    )


def approve(path: str | Path, app_name: str, reviewer: str, on: Optional[dt.date] = None) -> Approval:
    """Record a reviewer's approval of the app entry as it stands now.

    The file is rewritten with PyYAML, which drops comments.
    """
    reg = load(path)
    app = reg.app(app_name)
    if not reviewer.strip():
        raise RegisterError("reviewer name is required")
    approval = Approval(reviewer.strip(), on or dt.date.today(), app.digest())
    for entry in reg.raw.get("apps") or []:
        if isinstance(entry, dict) and str(entry.get("name")) == app_name:
            entry["approval"] = approval.to_dict()
    write(reg.path, reg.raw)
    return approval


def write(path: Path, data: dict[str, Any]) -> None:
    text = _yaml().safe_dump(data, sort_keys=False, allow_unicode=True, width=100)
    path.write_text(text, encoding="utf-8")
