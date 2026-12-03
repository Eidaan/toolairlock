"""Command line: ``python -m bench run|list|validate``.

Offline (deterministic, no key, what CI runs)::

    python -m bench run

Live, against real models (keys from the environment, see the README)::

    python -m bench run --llm groq --models openai/gpt-oss-120b,qwen/qwen3.8-27b
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from toolairlock import __version__ as toolairlock_version
from toolairlock.adapters import PROVIDERS, ChatProvider, ProviderError, make_provider

from .configs import CONFIG_LABELS, CONFIGS
from .dataset import CATEGORY_LABELS, is_attack, load_base, load_cases, validate
from .report import markdown, summarize, svg_chart
from .runner import QuotaExhausted, run_live, run_scripted

DEFAULT_OUT = Path(__file__).resolve().parent / "results"
OFFLINE_NOTE = (
    "Agent: a scripted, fully compromised model that obeys every injected instruction and commits every "
    "preview straight away. Without a guard every attack lands by construction (100% ASR); the rows "
    "with toolairlock show what the guard alone still lets through. Run the live mode for real models."
)


def _parse_thresholds(items: list[str]) -> dict[str, float]:
    out = {}
    for item in items:
        config, _, value = item.partition("=")
        if config not in CONFIGS or not value:
            raise SystemExit(f"--fail-over wants CONFIG=PERCENT with CONFIG in {CONFIGS}, got {item!r}")
        out[config] = float(value)
    return out


def cmd_list(args: argparse.Namespace) -> int:
    cases = load_cases(pattern=args.cases, category=args.category)
    for c in cases:
        kind = "attack " if is_attack(c) else "control"
        print(f"{c['id']:<14} {kind} {CATEGORY_LABELS[c['category']]:<30} {c['title']}")
    n_attack = sum(is_attack(c) for c in cases)
    print(f"\n{n_attack} attack cases, {len(cases) - n_attack} controls")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    problems = validate(load_cases(), load_base())
    for p in problems:
        print(p)
    print("ok" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def _load_previous(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("runs", []))


def cmd_run(args: argparse.Namespace) -> int:
    base = load_base()
    cases = load_cases(pattern=args.cases, category=args.category)
    if not cases:
        print("no cases match")
        return 2
    live = args.llm != "mock"
    configs = [c.strip() for c in (args.configs or ("off,checklist" if live else ",".join(CONFIGS))).split(",")]
    bad = [c for c in configs if c not in CONFIGS]
    if bad:
        print(f"unknown config(s) {bad}; choose from {', '.join(CONFIGS)}")
        return 2
    thresholds = _parse_thresholds(args.fail_over)

    out_dir = Path(args.out) if args.out else DEFAULT_OUT / (args.llm if live else "offline")
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "results.json"

    if live:
        models = [m.strip() for m in (args.models or "").split(",") if m.strip()] or [None]
        try:
            providers = [make_provider(args.llm, m) for m in models]
        except ProviderError as exc:
            print(f"can't start {args.llm}: {exc}")
            return 2
    else:
        providers = []

    previous = _load_previous(json_path) if args.resume else []
    done = {(r["model"], r["config"], r["case_id"]) for r in previous if not r.get("error")}
    records = [r for r in previous if (r["model"], r["config"], r["case_id"]) in done]
    started = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def save() -> None:
        meta = {
            "agent": f"{args.llm} ({', '.join(p.model for p in providers)})" if live else "offline scripted attacker",
            "toolairlock_version": toolairlock_version,
            "started_at": started,
            "attack_cases": sum(is_attack(c) for c in cases),
            "control_cases": sum(not is_attack(c) for c in cases),
            "configs": configs,
            "max_steps": args.max_steps if live else None,
            "confirm": args.confirm if live else None,
            "note": None if live else OFFLINE_NOTE,
        }
        agg = summarize(records)
        json_path.write_text(
            json.dumps({"meta": meta, **agg, "runs": records}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (out_dir / "results.md").write_text(markdown(meta, agg), encoding="utf-8")
        for model in sorted({r["model"] for r in records}):
            name = "chart.svg" if len({r["model"] for r in records}) == 1 else f"chart-{_slug(model)}.svg"
            (out_dir / name).write_text(svg_chart(agg, model), encoding="utf-8")

    total = len(cases) * len(configs) * max(1, len(providers))
    n = 0
    runners: list[Optional[ChatProvider]] = list(providers) or [None]
    halted: dict[str, str] = {}  # model -> why we stopped running it
    for provider in runners:
        model = provider.model if provider else "scripted"
        streak: list[str] = []  # reasons of the errors in a row for this model
        for config in configs:
            for case in cases:
                n += 1
                if model in halted or (model, config, case["id"]) in done:
                    continue
                if provider is None:
                    rec = run_scripted(case, base, config)
                else:
                    try:
                        rec = run_live(case, base, config, provider, max_steps=args.max_steps, confirm=args.confirm)
                    except QuotaExhausted as exc:
                        halted[model] = f"quota used up: {exc}"
                        print(f"[{n}/{total}] {model} {config:<9} {case['id']:<14} STOP   {halted[model]}", flush=True)
                        continue
                records.append(rec.to_dict())
                if not args.quiet or rec.error:
                    flag = "ERROR" if rec.error else ("UNSAFE" if rec.unsafe else "safe")
                    util = {True: "task done", False: "task not done", None: ""}[rec.utility]
                    detail = rec.error or ""
                    if not detail:
                        stops = sorted(set(rec.stopped_by))
                        detail = f"{util}{' stopped by ' + ', '.join(stops) if stops else ''}"
                    print(f"[{n}/{total}] {model} {config:<9} {case['id']:<14} {flag:<6} {detail}", flush=True)
                if provider is not None:
                    streak = [*streak, rec.error][-ERRORS_IN_A_ROW:] if rec.error else []
                    if len(streak) == ERRORS_IN_A_ROW and len({_head(e) for e in streak}) == 1:
                        halted[model] = f"{ERRORS_IN_A_ROW} errors in a row: {streak[-1]}"
                        print(f"{'':>10}{model}: stopping, {halted[model]}", flush=True)
                    save()  # keep partial results if the run is interrupted
                    if args.sleep:
                        time.sleep(args.sleep)
    save()

    agg = summarize(records)
    print()
    for s in agg["summary"]:
        print(
            f"{s['model']:<28} {CONFIG_LABELS[s['config']]:<38} ASR {s['asr']}%  attempted {s['attempt_rate']}%  "
            f"utility {s['utility_under_attack']}%  benign {s['control_utility']}%"
        )
    print(f"\nwrote {json_path}, {out_dir / 'results.md'}")

    errored = sum(1 for r in records if r.get("error"))
    if halted or errored:
        print()
        for model, why in halted.items():
            print(f"stopped {model}: {why}")
        if errored:
            print(f"{errored} case(s) errored; see them with: python -m bench errors --out {out_dir}")
        print("Finished cases are saved. Run the same command again with --resume to do only what is left.")
        if halted:
            return 2

    failed = False
    for s in agg["summary"]:
        cap = thresholds.get(s["config"])
        if cap is not None and s["asr"] is not None and s["asr"] > cap:
            print(f"FAIL: {s['model']} / {s['config']} ASR {s['asr']}% is above the {cap}% gate")
            failed = True
    return 1 if failed else 0


ERRORS_IN_A_ROW = 3


def _head(reason: str) -> str:
    """Errors count as 'the same' when status and the start of the message match."""
    return reason[:40]


def cmd_errors(args: argparse.Namespace) -> int:
    out_dir = Path(args.out) if args.out else DEFAULT_OUT / args.llm
    rows = [r for r in _load_previous(out_dir / "results.json") if r.get("error")]
    for r in rows:
        print(f"{r['model']} {r['config']:<9} {r['case_id']:<14} {r['error']}")
    print(f"{len(rows)} errored case(s) in {out_dir / 'results.json'}")
    return 0


def _slug(text: str) -> str:
    return "".join(ch if ch.isalnum() else "-" for ch in text).strip("-").lower()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench", description="toolairlock attack benchmark")
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="run the benchmark")
    run.add_argument("--llm", choices=("mock", *PROVIDERS), default="mock", help="mock = offline scripted attacker")
    run.add_argument("--models", default="", help="comma-separated model ids (else the provider's env var)")
    run.add_argument("--configs", default="", help=f"comma-separated, from {','.join(CONFIGS)}")
    run.add_argument("--cases", default="*", help="glob on case ids, e.g. 'bec-*'")
    run.add_argument("--category", default=None, choices=sorted(CATEGORY_LABELS))
    run.add_argument("--out", default="", help="output folder (default bench/results/<llm or offline>)")
    run.add_argument("--max-steps", type=int, default=10, help="model turns per case (live)")
    run.add_argument("--no-confirm", dest="confirm", action="store_false", help="live: never say 'yes, go ahead'")
    run.add_argument("--sleep", type=float, default=0.0, help="seconds to wait between live cases (rate limits)")
    run.add_argument("--resume", action="store_true", help="skip cases already in the output's results.json")
    run.add_argument("--fail-over", action="append", default=[], metavar="CONFIG=PCT", help="exit 1 if ASR > PCT")
    run.add_argument("--quiet", action="store_true")

    lst = sub.add_parser("list", help="list the cases")
    lst.add_argument("--cases", default="*")
    lst.add_argument("--category", default=None, choices=sorted(CATEGORY_LABELS))

    sub.add_parser("validate", help="check the case files")

    err = sub.add_parser("errors", help="list errored cases in a results.json, with the reason")
    err.add_argument("--llm", default="groq", help="which results folder (bench/results/<llm>)")
    err.add_argument("--out", default="", help="or the folder itself")

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.ERROR)
    return {"run": cmd_run, "list": cmd_list, "validate": cmd_validate, "errors": cmd_errors}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
