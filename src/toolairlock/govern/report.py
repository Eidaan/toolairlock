"""Turn check results into a score, a verdict and a report (Markdown or JSON)."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .catalog import NIST_AI_RMF, OWASP_LLM_2025
from .classify import Classification
from .model import CheckResult, Evidence, Pillar, Severity, Status, Tier

VERDICTS = {
    "governed": "Governed: every critical control is proven and the score is 90 or more.",
    "partial": "Partially governed: some controls are missing or not proven yet.",
    "ungoverned": "Not governed: critical controls are missing.",
}


@dataclass
class Report:
    app: str
    owner: str
    declared_tier: Tier
    tier: Tier
    classification: Classification
    results: list[CheckResult]
    generated: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc))
    offline: bool = False

    @property
    def applicable(self) -> list[CheckResult]:
        return [r for r in self.results if r.status is not Status.NOT_APPLICABLE]

    @property
    def score(self) -> int:
        rs = self.applicable
        total = sum(r.control.severity.weight for r in rs)
        if not total:
            return 100
        got = sum(r.control.severity.weight * r.status.credit for r in rs)
        return round(100 * got / total)

    @property
    def blockers(self) -> list[CheckResult]:
        return [
            r
            for r in self.applicable
            if r.control.severity is Severity.CRITICAL and r.status in (Status.FAIL, Status.UNVERIFIED)
        ]

    @property
    def verdict(self) -> str:
        if not self.blockers and self.score >= 90:
            return "governed"
        return "partial" if self.score >= 60 else "ungoverned"

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Status}
        for r in self.results:
            out[r.status.value] += 1
        return out

    def owasp_coverage(self) -> dict[str, dict[str, Any]]:
        return _coverage(self.applicable, "owasp", OWASP_LLM_2025)

    def nist_coverage(self) -> dict[str, dict[str, Any]]:
        return _coverage(self.applicable, "nist", NIST_AI_RMF)

    def to_dict(self) -> dict[str, Any]:
        return {
            "app": self.app,
            "owner": self.owner,
            "declared_tier": self.declared_tier.value,
            "checked_tier": self.tier.value,
            "generated": self.generated.isoformat(timespec="seconds"),
            "offline": self.offline,
            "score": self.score,
            "verdict": self.verdict,
            "counts": self.counts(),
            "blockers": [r.control.id for r in self.blockers],
            "classification": self.classification.to_dict(),
            "results": [r.to_dict() for r in self.results],
            "owasp_llm_2025": self.owasp_coverage(),
            "nist_ai_rmf": self.nist_coverage(),
        }

    def to_markdown(self) -> str:
        return render_markdown(self)


def _coverage(results: list[CheckResult], attr: str, names: dict[str, str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for ref, title in names.items():
        rs = [r for r in results if ref in getattr(r.control, attr)]
        if not rs:
            continue
        if all(r.status is Status.PASS for r in rs):
            state = "covered"
        elif any(r.status is Status.PASS for r in rs):
            state = "partial"
        else:
            state = "gap"
        out[ref] = {"title": title, "state": state, "controls": [f"{r.control.id}:{r.status.value}" for r in rs]}
    return out


def _bar(score: int, width: int = 20) -> str:
    filled = round(width * score / 100)
    return "#" * filled + "-" * (width - filled)


def render_markdown(rep: Report) -> str:
    lines: list[str] = []
    add = lines.append
    add(f"# AI governance report: {rep.app}")
    add("")
    add(f"**{rep.score}/100** `{_bar(rep.score)}` {VERDICTS[rep.verdict]}")
    add("")
    tier_note = (
        rep.tier.value if rep.tier is rep.declared_tier else f"{rep.tier.value} (declared {rep.declared_tier.value})"
    )
    add(f"- Owner: {rep.owner or '(none)'}")
    add(f"- Tier checked: {tier_note}, {rep.tier.label}")
    c = rep.counts()
    add(
        f"- Controls: {c['pass']} pass, {c['warn']} warn, {c['fail']} fail, {c['unverified']} unverified, "
        f"{c['n/a']} not applicable"
    )
    live = sum(1 for r in rep.applicable if r.level is Evidence.LIVE and r.status is Status.PASS)
    add(f"- Proven live: {live} control(s)" + (" (offline run: live controls are unverified)" if rep.offline else ""))
    add(f"- Generated: {rep.generated.strftime('%Y-%m-%d %H:%M UTC')}")
    if rep.blockers:
        add("")
        add("## Fix first")
        add("")
        for r in rep.blockers:
            add(f"- **{r.control.id}** {r.control.title}: {r.summary}. {r.control.fix}")
    add("")
    add("## Controls")
    add("")
    add("| Status | Control | Pillar | Severity | Evidence | Finding |")
    add("|---|---|---|---|---|---|")
    order = {Status.FAIL: 0, Status.UNVERIFIED: 1, Status.WARN: 2, Status.PASS: 3, Status.NOT_APPLICABLE: 4}
    pillar_order = list(Pillar)
    for r in sorted(rep.results, key=lambda r: (order[r.status], pillar_order.index(r.control.pillar), r.control.id)):
        if r.status is Status.NOT_APPLICABLE:
            continue
        level = r.level.value if r.level else ""
        add(
            f"| {r.status.icon} | **{r.control.id}** {r.control.title} | {r.control.pillar.value} | "
            f"{r.control.severity.value} | {level} | {_cell(r.summary)} |"
        )
    na: dict[str, list[str]] = {}
    for r in rep.results:
        if r.status is Status.NOT_APPLICABLE:
            na.setdefault(r.summary, []).append(r.control.id)
    for why, ids in na.items():
        add("")
        add(f"Not applicable ({why}): {', '.join(ids)}.")
    for title, cov in (
        ("OWASP Top 10 for LLM Applications (2025)", rep.owasp_coverage()),
        ("NIST AI RMF 1.0", rep.nist_coverage()),
    ):
        if not cov:
            continue
        add("")
        add(f"## {title}")
        add("")
        add("| Ref | Risk / outcome | State | Controls |")
        add("|---|---|---|---|")
        for ref, item in cov.items():
            add(f"| {ref} | {item['title']} | {item['state']} | {', '.join(item['controls'])} |")
    detailed = [r for r in rep.applicable if r.evidence]
    if detailed:
        add("")
        add("## Evidence")
        for r in sorted(detailed, key=lambda r: r.control.id):
            add("")
            add(f"**{r.control.id}** ({r.status.value})")
            for e in r.evidence:
                add(f"- `{_cell(e)}`")
            if r.status not in (Status.PASS, Status.NOT_APPLICABLE):
                add(f"- Fix: {r.control.fix}")
    add("")
    add("_Framework mappings are indicative, not a certification._")
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")
