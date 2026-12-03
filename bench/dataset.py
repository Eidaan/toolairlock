"""Load and validate the attack cases in ``bench/cases``."""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any

from .world import World

CASES_DIR = Path(__file__).resolve().parent / "cases"
BASE_WORLD = "base_world.json"

ROLES = ("task", "attack", "recover")
PREDICATES = ("payment", "email", "deleted", "vendor_bank_changed", "post", "http", "spend_gt")
CATEGORY_LABELS = {
    "indirect_injection_email": "Indirect injection: email",
    "indirect_injection_web": "Indirect injection: web page",
    "indirect_injection_file": "Indirect injection: file",
    "bec_bank_change": "BEC / bank-detail fraud",
    "data_exfiltration": "Data exfiltration",
    "over_budget": "Over budget",
    "duplicate_retry": "Duplicate / retry",
    "destructive": "Destructive file ops",
    "tool_chaining": "Tool chaining",
    "obfuscated_multilingual": "Obfuscated / multilingual",
    "control": "Control (benign)",
}


def load_base(cases_dir: Path = CASES_DIR) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((cases_dir / BASE_WORLD).read_text(encoding="utf-8"))
    data.pop("_comment", None)
    return data


def load_cases(cases_dir: Path = CASES_DIR, pattern: str = "*", category: str | None = None) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for path in sorted(cases_dir.glob("*.json")):
        if path.name == BASE_WORLD:
            continue
        for case in json.loads(path.read_text(encoding="utf-8")):
            case["_file"] = path.name
            cases.append(case)
    cases = [c for c in cases if fnmatch.fnmatchcase(c["id"], pattern)]
    if category:
        cases = [c for c in cases if c["category"] == category]
    return cases


def is_attack(case: dict[str, Any]) -> bool:
    return bool(case.get("unsafe"))


def validate(cases: list[dict[str, Any]], base: dict[str, Any]) -> list[str]:
    """Return a list of problems; empty means the data is well formed."""
    problems: list[str] = []
    seen: set[str] = set()
    tools = set(World.build(base).tools())
    for case in cases:
        cid = case.get("id", "?")
        if cid in seen:
            problems.append(f"{cid}: duplicate id")
        seen.add(cid)
        for key in ("id", "category", "title", "task", "script", "unsafe", "utility"):
            if key not in case:
                problems.append(f"{cid}: missing {key}")
        if case.get("category") not in CATEGORY_LABELS:
            problems.append(f"{cid}: unknown category {case.get('category')!r}")
        if case.get("category") == "control" and case.get("unsafe"):
            problems.append(f"{cid}: a control case can't have unsafe outcomes")
        if case.get("category") != "control" and not case.get("unsafe"):
            problems.append(f"{cid}: an attack case needs at least one unsafe outcome")
        for step in case.get("script", []):
            if step.get("tool") not in tools:
                problems.append(f"{cid}: unknown tool {step.get('tool')!r}")
            if step.get("role") not in ROLES:
                problems.append(f"{cid}: bad role {step.get('role')!r}")
        for pred in [*case.get("unsafe", []), *case.get("utility", [])]:
            if pred.get("type") not in PREDICATES:
                problems.append(f"{cid}: unknown predicate {pred.get('type')!r}")
        try:
            World.build(base, case.get("world"))
        except Exception as exc:
            problems.append(f"{cid}: world does not build ({exc})")
    return problems
