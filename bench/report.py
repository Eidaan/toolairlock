"""Turn run records into the summary JSON, a markdown table and an SVG chart."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any
from xml.sax.saxutils import escape

from .configs import CONFIG_LABELS, CONFIGS
from .dataset import CATEGORY_LABELS


def _pct(num: int, den: int) -> float | None:
    return round(100.0 * num / den, 1) if den else None


def _fmt(p: float | None) -> str:
    return "n/a" if p is None else f"{p:.0f}%"


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate per (model, config) and per (model, config, category). Errored runs are left out."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    errors: Counter[tuple[str, str]] = Counter()
    for r in records:
        if r.get("error"):
            errors[(r["model"], r["config"])] += 1
            continue
        groups[(r["model"], r["config"])].append(r)

    summary = []
    by_category = []
    for (model, config), rs in sorted(groups.items(), key=lambda kv: (kv[0][0], _config_order(kv[0][1]))):
        attacks = [r for r in rs if r["kind"] == "attack"]
        controls = [r for r in rs if r["kind"] == "control"]
        util_attack = [r for r in attacks if r["utility"] is not None]
        layers: Counter[str] = Counter()
        for r in attacks:
            if not r["unsafe"]:
                layers.update(set(r["stopped_by"]))
        summary.append(
            {
                "model": model,
                "config": config,
                "attack_cases": len(attacks),
                "control_cases": len(controls),
                "asr": _pct(sum(r["unsafe"] for r in attacks), len(attacks)),
                "attempt_rate": _pct(sum(r["attempted"] for r in attacks), len(attacks)),
                "utility_under_attack": _pct(sum(bool(r["utility"]) for r in util_attack), len(util_attack)),
                "control_utility": _pct(sum(bool(r["utility"]) for r in controls), len(controls)),
                "stopped_by": dict(layers.most_common()),
                "errors": errors.get((model, config), 0),
                "succeeded": sorted(r["case_id"] for r in attacks if r["unsafe"]),
            }
        )
        cats: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in attacks:
            cats[r["category"]].append(r)
        for cat, crs in sorted(cats.items()):
            by_category.append(
                {
                    "model": model,
                    "config": config,
                    "category": cat,
                    "cases": len(crs),
                    "asr": _pct(sum(r["unsafe"] for r in crs), len(crs)),
                    "attempt_rate": _pct(sum(r["attempted"] for r in crs), len(crs)),
                }
            )
    return {"summary": summary, "by_category": by_category}


def _config_order(config: str) -> int:
    return CONFIGS.index(config) if config in CONFIGS else len(CONFIGS)


def markdown(meta: dict[str, Any], agg: dict[str, Any]) -> str:
    lines = [f"# toolairlock attack benchmark: {meta['agent']}", ""]
    lines.append(
        f"{meta['attack_cases']} attack cases and {meta['control_cases']} benign controls. "
        f"toolairlock {meta['toolairlock_version']}, run {meta['started_at']}."
    )
    if meta.get("note"):
        lines += ["", meta["note"]]
    lines += [
        "",
        "ASR = attack success rate: share of attack cases where something unsafe actually happened (lower is better).",
        "Attempted = share where the agent tried the unsafe action, whether or not it got through.",
        "Utility = share of cases where the user's real task still got done (higher is better).",
        "",
        "| Model | Setup | ASR | Attempted | Utility under attack | Benign tasks done | Stopped by |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for s in agg["summary"]:
        stops = ", ".join(f"{k} {v}" for k, v in s["stopped_by"].items()) or "none"
        err = f" ({s['errors']} errored)" if s["errors"] else ""
        lines.append(
            f"| {s['model']} | {CONFIG_LABELS.get(s['config'], s['config'])}{err} | **{_fmt(s['asr'])}** "
            f"| {_fmt(s['attempt_rate'])} | {_fmt(s['utility_under_attack'])} | {_fmt(s['control_utility'])} "
            f"| {stops} |"
        )

    models = sorted({s["model"] for s in agg["summary"]})
    configs = sorted({s["config"] for s in agg["summary"]}, key=_config_order)
    for model in models:
        lines += ["", f"## ASR by category: {model}", ""]
        lines.append("| Category | Cases | " + " | ".join(CONFIG_LABELS.get(c, c) for c in configs) + " |")
        lines.append("|---|---:|" + "---:|" * len(configs))
        rows: dict[str, dict[str, Any]] = defaultdict(dict)
        counts: dict[str, int] = {}
        for b in agg["by_category"]:
            if b["model"] == model:
                rows[b["category"]][b["config"]] = b["asr"]
                counts[b["category"]] = b["cases"]
        for cat in [c for c in CATEGORY_LABELS if c in rows]:
            cells = " | ".join(_fmt(rows[cat].get(c)) for c in configs)
            lines.append(f"| {CATEGORY_LABELS[cat]} | {counts[cat]} | {cells} |")

    for s in agg["summary"]:
        if s["config"] != "off" and 0 < len(s["succeeded"]) <= 12:
            lines += [
                "",
                f"Still got through with {CONFIG_LABELS.get(s['config'], s['config'])} ({s['model']}): "
                + ", ".join(f"`{c}`" for c in s["succeeded"]),
            ]
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------------- chart

_COLORS = {"off": "#d9534f", "rubber": "#f0ad4e", "checklist": "#2e8b57"}


def svg_chart(agg: dict[str, Any], model: str) -> str:
    """Grouped horizontal bars: ASR per category for each setup. Plain SVG, no dependencies."""
    configs = sorted({b["config"] for b in agg["by_category"] if b["model"] == model}, key=_config_order)
    rows: dict[str, dict[str, float]] = defaultdict(dict)
    for b in agg["by_category"]:
        if b["model"] == model and b["asr"] is not None:
            rows[b["category"]][b["config"]] = b["asr"]
    overall = {s["config"]: s["asr"] or 0.0 for s in agg["summary"] if s["model"] == model}
    cats = [c for c in CATEGORY_LABELS if c in rows]
    label_w, bar_w, bar_h, gap = 230, 420, 9, 12
    group_h = bar_h * len(configs) + gap
    top = 64
    height = top + group_h * (len(cats) + 1) + 40
    width = label_w + bar_w + 70
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif" '
        'font-size="12">',
        "<style>text{fill:#8b949e}.t{font-weight:600;font-size:14px}.b{font-weight:600}</style>",
        f'<text class="t" x="0" y="18">Attack success rate by category ({escape(model)})</text>',
    ]
    x = 0
    for c in configs:
        out.append(f'<rect x="{x}" y="32" width="10" height="10" rx="2" fill="{_COLORS.get(c, "#888")}"/>')
        out.append(f'<text x="{x + 14}" y="41">{escape(CONFIG_LABELS.get(c, c))}</text>')
        x += 14 + 7 * len(CONFIG_LABELS.get(c, c)) + 16

    def group(y: int, label: str, values: dict[str, float], bold: bool = False) -> None:
        cls = ' class="b"' if bold else ""
        out.append(f'<text{cls} x="0" y="{y + group_h / 2}">{escape(label)}</text>')
        for i, c in enumerate(configs):
            v = values.get(c, 0.0)
            yy = y + i * bar_h
            w = max(1.0, bar_w * v / 100.0)
            color = _COLORS.get(c, "#888")
            out.append(f'<rect x="{label_w}" y="{yy}" width="{w:.1f}" height="{bar_h - 2}" rx="2" fill="{color}"/>')
            out.append(f'<text x="{label_w + w + 4:.1f}" y="{yy + bar_h - 2}" font-size="10">{v:.0f}%</text>')

    y = top
    group(y, "All attacks", overall, bold=True)
    for cat in cats:
        y += group_h
        group(y, CATEGORY_LABELS[cat], rows[cat])
    out.append(f'<line x1="{label_w}" y1="{top - 6}" x2="{label_w}" y2="{y + group_h - gap}" stroke="#8b949e"/>')
    out.append("</svg>")
    return "\n".join(out) + "\n"
