"""Command line: ``python -m toolairlock verify audit.jsonl`` and ``python -m toolairlock scan "text"``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from .audit import verify_chain
from .injection import scan


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="toolairlock")
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify an audit log's hash chain")
    v.add_argument("path")
    s = sub.add_parser("scan", help="scan text (or stdin with -) for prompt injection")
    s.add_argument("text")
    args = parser.parse_args(argv)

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
