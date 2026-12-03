"""Command line: ``toolairlock verify audit.jsonl``, ``toolairlock scan "text"``, ``toolairlock gateway ...`` and
``toolairlock govern ...``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from .audit import verify_chain
from .injection import scan


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "gateway":
        from .gateway.cli import main as gateway_main

        return gateway_main(argv[1:])
    parser = argparse.ArgumentParser(prog="toolairlock")
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify an audit log's hash chain")
    v.add_argument("path")
    s = sub.add_parser("scan", help="scan text (or stdin with -) for prompt injection")
    s.add_argument("text")
    sub.add_parser("gateway", help="MCP gateway: toolairlock gateway --help")
    from .govern.cli import add_parser as add_govern

    add_govern(sub)
    args = parser.parse_args(argv)

    if args.cmd == "govern":
        from .govern.cli import run as run_govern

        return run_govern(args)

    if args.cmd == "verify":
        report = verify_chain(args.path)
        if report.ok:
            print(f"OK: {report.records} records, chain intact")
            return 0
        print(f"BROKEN at line {report.broken_at}: {report.reason} ({report.records} good records before it)")
        return 1

    text = sys.stdin.read() if args.text == "-" else args.text
    rep = scan(text)
    print(json.dumps(rep.to_dict(), indent=2))
    return 2 if rep.risk.value == "high" else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
