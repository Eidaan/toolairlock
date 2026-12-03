"""``toolairlock govern ...``: classify, init, check, approve, controls, stack, keyspec."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from .register import DEFAULT_REGISTER, RegisterError


def add_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    g = sub.add_parser("govern", help="AI governance as code: tiers, baselines and live compliance checks")
    gs = g.add_subparsers(dest="govern_cmd", required=True)

    c = gs.add_parser("classify", help="detect a repo's tier (A non-AI, B LLM, C RAG, D agentic)")
    c.add_argument("path", nargs="?", default=".")
    c.add_argument("--json", action="store_true")

    i = gs.add_parser("init", help="register an app and scaffold its thin integration, evals and CI")
    i.add_argument("path", nargs="?", default=".")
    i.add_argument("--app", required=True)
    i.add_argument("--owner", required=True)
    i.add_argument("--tier", choices=list("ABCD"), help="default: detected from the code")
    i.add_argument("--description", default="")
    i.add_argument("--use-case", action="append", dest="use_cases")
    i.add_argument(
        "--data-classification", default="internal", choices=["public", "internal", "confidential", "restricted"]
    )
    i.add_argument("--model", default="gpt-4o-mini-2024-07-18")
    i.add_argument("--register", help=f"register file (default: <path>/{DEFAULT_REGISTER})")
    i.add_argument("--ci", default="github", choices=["github", "gitlab", "both", "none"])
    i.add_argument("--gateway-url", default="http://localhost:4000")
    i.add_argument("--tracing-url", default="http://localhost:3000")
    i.add_argument("--force", action="store_true", help="overwrite existing files and register entry")

    k = gs.add_parser("check", help="prove an app's governance from code, CI and live gateway/tracing data")
    k.add_argument("--app", required=True)
    k.add_argument("--register", default=DEFAULT_REGISTER)
    k.add_argument("--format", choices=["markdown", "json"], default="markdown")
    k.add_argument("--out", help="write the report here instead of stdout")
    k.add_argument("--offline", action="store_true", help="skip live reads (live controls stay unverified)")
    k.add_argument("--gateway-url", help="override the register's gateway URL")
    k.add_argument("--gateway-key-env", help="env var holding the app's gateway key (default: from the register)")
    k.add_argument("--tracing-url", help="override the register's tracing URL")
    k.add_argument("--audit-log", help="verify a real toolairlock audit log (hash chain)")
    k.add_argument("--fail-under", type=int, default=0, help="exit 1 when the score is below this")
    k.add_argument("--strict", action="store_true", help="exit 1 unless the verdict is 'governed'")

    a = gs.add_parser("approve", help="record a reviewer's approval of an app's register entry")
    a.add_argument("--app", required=True)
    a.add_argument("--reviewer", required=True)
    a.add_argument("--register", default=DEFAULT_REGISTER)

    ls = gs.add_parser("controls", help="list the controls per tier with OWASP and NIST mappings")
    ls.add_argument("--tier", choices=list("ABCD"), default="D")
    ls.add_argument("--json", action="store_true")

    st = gs.add_parser("stack", help="write the reference central stack (gateway + PII guard)")
    st.add_argument("--out", default="deploy")
    st.add_argument("--force", action="store_true")

    ks = gs.add_parser("keyspec", help="print the gateway key request (limits, models, tags) for an app")
    ks.add_argument("--app", required=True)
    ks.add_argument("--register", default=DEFAULT_REGISTER)


def run(args: argparse.Namespace, out: Optional[object] = None) -> int:
    stream = out or sys.stdout
    try:
        return _run(args, stream)
    except RegisterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _p(stream: object, text: str = "") -> None:
    print(text, file=stream)  # type: ignore[call-overload]


def _run(args: argparse.Namespace, stream: object) -> int:
    cmd = args.govern_cmd
    if cmd == "classify":
        from .classify import classify

        cl = classify(args.path)
        if args.json:
            _p(stream, json.dumps(cl.to_dict(), indent=2))
        else:
            _p(stream, f"Tier {cl.tier.value}: {cl.tier.label}")
            for r in cl.reasons:
                _p(stream, f"  - {r}")
        return 0

    if cmd == "init":
        from .scaffold import init

        res = init(
            args.path,
            app=args.app,
            owner=args.owner,
            tier=args.tier,
            description=args.description,
            use_cases=args.use_cases,
            data_classification=args.data_classification,
            model=args.model,
            register=args.register,
            ci=args.ci,
            gateway_url=args.gateway_url,
            tracing_url=args.tracing_url,
            force=args.force,
        )
        base = Path(args.path).resolve()
        _p(
            stream,
            f"Detected tier {res.classification.tier.value} ({res.classification.tier.label}); "
            f"registered {res.app.name} at tier {res.app.tier.value} in {res.register}",
        )
        for f in res.written:
            _p(stream, f"  wrote   {_rel(f, base)}")
        for f in res.skipped:
            _p(stream, f"  kept    {_rel(f, base)} (exists; --force to overwrite)")
        _p(
            stream,
            "\nNext: fill in the register entry, create the app's gateway key "
            f"(toolairlock govern keyspec --app {res.app.name}), then run "
            f"toolairlock govern check --app {res.app.name} --register {_rel(res.register, base)}",
        )
        return 0

    if cmd == "check":
        from .engine import LiveConfig, evaluate
        from .register import load

        reg = load(args.register)
        app = reg.app(args.app)
        live = LiveConfig.from_env(reg, args.gateway_key_env or app.key_env)
        if args.gateway_url:
            live.gateway_url = args.gateway_url
        if args.tracing_url:
            live.tracing_url = args.tracing_url
        report = evaluate(reg, args.app, offline=args.offline, live=live, audit_log=args.audit_log)
        text = json.dumps(report.to_dict(), indent=2) if args.format == "json" else report.to_markdown()
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            _p(stream, f"{report.app}: {report.score}/100, {report.verdict} -> {args.out}")
        else:
            _p(stream, text)
        if report.score < args.fail_under or (args.strict and report.verdict != "governed"):
            return 1
        return 0

    if cmd == "approve":
        from .register import approve

        ap = approve(args.register, args.app, args.reviewer)
        _p(
            stream,
            f"{args.app} approved by {ap.reviewer} on {ap.date} ({ap.digest}). "
            "Any later edit to the entry makes this approval stale.",
        )
        return 0

    if cmd == "controls":
        from .catalog import baseline
        from .model import Tier

        controls = baseline(Tier(args.tier))
        if args.json:
            _p(
                stream,
                json.dumps(
                    [
                        {
                            "id": c.id,
                            "title": c.title,
                            "tier": c.min_tier.value,
                            "pillar": c.pillar.value,
                            "severity": c.severity.value,
                            "evidence": c.evidence.value,
                            "owasp": c.owasp,
                            "nist": c.nist,
                        }
                        for c in controls
                    ],
                    indent=2,
                ),
            )
        else:
            for c in controls:
                refs = ", ".join(c.owasp + c.nist)
                _p(
                    stream,
                    f"{c.id:7} [{c.min_tier.value}] {c.severity.value:8} {c.evidence.value:8} {c.title}  ({refs})",
                )
        return 0

    if cmd == "stack":
        from .scaffold import stack

        written = stack(args.out, force=args.force)
        for f in written:
            _p(stream, f"  wrote   {f}")
        if not written:
            _p(stream, f"nothing written: files already exist in {args.out} (--force to overwrite)")
        return 0

    if cmd == "keyspec":
        from .scaffold import keyspec

        _p(stream, json.dumps(keyspec(args.register, args.app), indent=2))
        return 0
    raise AssertionError(cmd)  # pragma: no cover


def _rel(p: Path, base: Path) -> str:
    try:
        return str(p.relative_to(base))
    except ValueError:
        return str(p)
