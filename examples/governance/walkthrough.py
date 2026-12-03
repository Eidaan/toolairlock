"""From ungoverned to governed, end to end, offline.

    python examples/governance/walkthrough.py            # score cards
    python examples/governance/walkthrough.py --reports out/   # also write both full reports

A local fake gateway and tracing backend answer the same read endpoints as LiteLLM and Langfuse,
so the live controls run for real against HTTP, without any keys or containers.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

from toolairlock.govern import approve, classify, evaluate, load
from toolairlock.govern.engine import LiveConfig
from toolairlock.govern.report import Report
from toolairlock.govern.testing import FakeStack, FakeState, governed_state

HERE = Path(__file__).resolve().parent


def card(title: str, rep: Report) -> None:
    c = rep.counts()
    print(f"\n== {title} ==")
    print(
        f"{rep.app}: {rep.score}/100, {rep.verdict} (tier {rep.tier.value}; {c['pass']} pass, {c['warn']} warn, "
        f"{c['fail']} fail, {c['unverified']} unverified)"
    )
    for r in rep.blockers[:6]:
        print(f"  ! {r.control.id} {r.summary}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", help="directory to write the full Markdown reports to")
    args = ap.parse_args(argv)
    work = Path(tempfile.mkdtemp(prefix="govern-demo-"))
    try:
        shutil.copytree(HERE, work / "governance", ignore=shutil.ignore_patterns("__pycache__", "*.md"))
        reg_path = work / "governance" / "ai-register.yaml"

        print("== 1. What does the legacy agent really do? ==")
        cl = classify(work / "governance" / "support_desk_before")
        print(f"Tier {cl.tier.value} ({cl.tier.label}): {'; '.join(cl.reasons)}")
        print("The register says tier B. The code says otherwise.")

        # Legacy: someone made it a gateway key once, with no limits, and the app never used it.
        legacy = FakeState(key="sk-legacy", key_info={"key_alias": "support-desk-legacy", "models": []})
        with FakeStack(legacy) as url:
            live = LiveConfig(url, "sk-legacy", url, legacy.public_key, legacy.secret_key)
            before = evaluate(reg_path, "support-desk-legacy", live=live)
        card("2. Legacy agent, checked against live evidence", before)

        print("\n== 3. Governed version: thin integration, reviewer approves ==")
        ap_ = approve(reg_path, "support-desk", reviewer="Mansi")
        print(f"Approved by {ap_.reviewer}, bound to entry digest {ap_.digest}")

        state = governed_state("support-desk", "gpt-4o-mini-2024-07-18")
        with FakeStack(state) as url:
            live = LiveConfig(url, state.key, url, state.public_key, state.secret_key)
            after = evaluate(reg_path, "support-desk", live=live)
            card("4. Governed agent, checked against live evidence", after)

            print("\n== 5. Someone quietly adds a model after approval ==")
            data = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
            for a in data["apps"]:
                if a["name"] == "support-desk":
                    a["models"].append("claude-haiku-4-5-20251001")
            reg_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            drifted = evaluate(load(reg_path), "support-desk", live=live)
            stale = next(r for r in drifted.results if r.control.id == "INV-03")
            print(f"INV-03 {stale.status.value}: {stale.summary}")
            print(f"Score {after.score} -> {drifted.score}: the approval no longer covers what is registered.")

        if args.reports:
            out = Path(args.reports)
            out.mkdir(parents=True, exist_ok=True)
            (out / "before.md").write_text(before.to_markdown(), encoding="utf-8")
            (out / "after.md").write_text(after.to_markdown(), encoding="utf-8")
            print(f"\nFull reports: {out / 'before.md'}, {out / 'after.md'}")
        print("\n== Result ==")
        print(f"legacy {before.score}/100 ({before.verdict})  ->  governed {after.score}/100 ({after.verdict})")
        return 0 if after.verdict == "governed" and before.verdict == "ungoverned" else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
