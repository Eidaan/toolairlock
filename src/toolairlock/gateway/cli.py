"""``toolairlock gateway``: run the MCP gateway, pin tools, and approve actions from a terminal."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

from .. import errors as E
from .._version import __version__
from ..types import Mode
from .config import GatewayConfig, load_config
from .core import Gateway, Session
from .http import read_runtime, start_console, start_mcp_http
from .jsonrpc import LineChannel

log = logging.getLogger("toolairlock.gateway")

RUNTIME_NAME = ".toolairlock-gateway.json"

STARTER_CONFIG = """\
# toolairlock gateway config. Docs: https://github.com/eidaan/toolairlock#mcp-gateway
[gateway]
mode = "dry_run"              # live | dry_run (preview only) | read_only. Switch to live when you trust the rules.
audit = "airlock-audit.jsonl" # hash-chained; check with: toolairlock verify airlock-audit.jsonl
state = "airlock-state.db"    # previews + idempotency survive restarts
lockfile = "airlock.lock.json"# tool definitions are pinned here; changes are blocked until reviewed
console_port = 8765           # approval console on http://127.0.0.1:8765

[policy]
default_effect = "external"   # tools no rule covers need a person to approve them
deny = []                     # globs of tools to hide and refuse, e.g. ["*__delete_repository"]

[[servers]]
name = "files"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/folder"]
trust_annotations = true      # let this server's readOnlyHint mark its reads as safe

# [[servers]]
# name = "remote"
# url = "https://example.com/mcp"
# headers = { Authorization = "Bearer ${REMOTE_TOKEN}" }

[[rules]]
match = "*write*"
effect = "write"              # runs without a person, but deduped, capped and audited

[[rules]]
match = "*delete*"
effect = "destructive"

[[limits]]
name = "hourly-writes"
match = "*"
max_calls = 200
per_seconds = 3600
"""


def _runtime_path(cfg: GatewayConfig) -> Path:
    return cfg.base_dir / RUNTIME_NAME


def _setup_logging(verbose: int) -> None:
    level = logging.WARNING if verbose == 0 else logging.INFO if verbose == 1 else logging.DEBUG
    logging.basicConfig(stream=sys.stderr, level=level, format="toolairlock %(levelname)s %(message)s")


def _eprint(*args: Any) -> None:
    print(*args, file=sys.stderr, flush=True)


def run_stdio(gateway: Gateway, stdin: Any = None, stdout: Any = None) -> int:
    """Serve one MCP client on stdin/stdout until it disconnects."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    holder: dict[str, LineChannel] = {}

    def request(method: str, params: dict[str, Any], timeout: float) -> Any:
        return holder["ch"].request(method, params, timeout=timeout)

    def notify(method: str, params: dict[str, Any]) -> None:
        holder["ch"].notify(method, params)

    session = Session(gateway.config.actor, request=request, notify=notify, transport="stdio")
    channel = LineChannel(
        stdin,
        stdout,
        name="client",
        on_request=lambda m, p: gateway.handle(session, m, p),
        on_notification=lambda m, p: gateway.handle_notification(session, m, p),
    )
    holder["ch"] = channel
    channel.start()
    channel.wait_closed()
    gateway.sessions.pop(session.id, None)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.mode:
        cfg.mode = Mode(args.mode)
    gateway = Gateway(cfg)
    runtime = _runtime_path(cfg)
    if cfg.console:
        start_console(gateway, runtime)
        _eprint(f"toolairlock {__version__}: console at {gateway.console_url}  (key in {runtime})")
    if cfg.mode is not Mode.LIVE:
        _eprint(f'toolairlock: mode is {cfg.mode.value}; side effects will not run. Set mode = "live" to allow them.')
    gateway.start()
    if args.http:
        host, _, port = args.http.rpartition(":")
        host = host or "127.0.0.1"
        httpd = start_mcp_http(gateway, host, int(port))
        _eprint(f"toolairlock: MCP over HTTP at http://{host}:{httpd.server_port}/mcp")
    try:
        if args.http and args.no_stdio:
            import threading

            threading.Event().wait()
            return 0
        return run_stdio(gateway)
    except KeyboardInterrupt:
        return 0
    finally:
        gateway.close()
        if runtime.exists():
            try:
                if read_runtime(runtime).get("pid") == os.getpid():
                    runtime.unlink()
            except (OSError, E.ConfigError, ValueError):
                pass


def cmd_pin(args: argparse.Namespace) -> int:
    """Connect to every server, compare tool definitions with the lockfile, and (unless --check) pin them."""
    cfg = load_config(args.config)
    if not cfg.lockfile:
        _eprint("set [gateway].lockfile in the config first")
        return 2
    cfg.console = False
    cfg.pin_changes = "block"
    cfg.pin_new_tools = "block"
    gateway = Gateway(cfg)
    try:
        gateway.start(wait=True)
        entries = gateway.refresh()
        problems = 0
        for e in sorted(entries.values(), key=lambda x: x.exposed):
            mark = {"ok": "ok", "hidden": "hidden", "denied": "denied"}.get(e.status, e.status.upper())
            print(f"{mark:12} {e.exposed:40} {e.effect.value:12} {e.reason}")
            if e.status in ("changed", "unpinned", "quarantined", "collision"):
                problems += 1
        for up in gateway.upstreams.values():
            if up.error:
                print(f"DOWN         {up.name}: {up.error}")
                problems += 1
        if args.check:
            print(f"\n{problems} tool(s) need review" if problems else "\nall tools match the lockfile")
            return 1 if problems else 0
        accepted = 0
        for e in entries.values():
            if e.status == "unpinned" or e.status == "changed" or (e.status == "quarantined" and args.accept_flagged):
                gateway.accept_tool(e.exposed, approver="cli:pin")
                accepted += 1
        print(f"\npinned {accepted} tool definition(s) in {cfg.path(cfg.lockfile)}")
        quarantined = [e.exposed for e in gateway.entries.values() if e.status == "quarantined"]
        if quarantined:
            print("still quarantined (descriptions look like injections; read them, then use --accept-flagged):")
            for name in quarantined:
                print(f"  {name}")
        return 0
    finally:
        gateway.close()


def _console_call(cfg: GatewayConfig, path: str, body: Optional[dict[str, Any]] = None) -> Any:
    rt = read_runtime(_runtime_path(cfg))
    url = str(rt["console_url"]).rstrip("/") + path
    headers = {"X-Airlock-Key": os.environ.get("TOOLAIRLOCK_CONSOLE_KEY") or str(rt["key"])}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if body is not None else "GET")  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - loopback URL from our own runtime file
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise E.ConfigError(f"console said {exc.code}: {detail}") from None
    except urllib.error.URLError as exc:
        raise E.ConfigError(f"cannot reach the gateway console ({exc.reason}); is the gateway running?") from None


def cmd_pending(args: argparse.Namespace) -> int:
    state = _console_call(load_config(args.config), "/api/state")
    if not state["pending"]:
        print("nothing is waiting for approval")
    for p in state["pending"]:
        done = len([a for a in p["approvals"] if a.get("approved")])
        print(f"{p['ref']}  {p['tool']}  ({p['effect']}, {done}/{p['required']} approvals, by {p['actor']})")
        print("    " + json.dumps(p["summary"], default=str)[:400])
    return 0


def cmd_decide(args: argparse.Namespace, approve: bool) -> int:
    cfg = load_config(args.config)
    approver = args.approver or os.environ.get("USER") or os.environ.get("USERNAME") or "cli-user"
    out = _console_call(
        cfg, "/api/decide", {"ref": args.ref, "approve": approve, "approver": approver, "reason": args.reason}
    )
    print(f"{'approved' if approve else 'rejected'} {out['tool']} as {out['approver']}")
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    out = _console_call(load_config(args.config), "/api/kill", {"engage": not args.release, "reason": args.reason})
    print(f"mode is now {out['mode']}" + (f" (kill switch: {out['kill_switch']})" if out.get("kill_switch") else ""))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    commands = {"run", "pin", "pending", "approve", "reject", "kill", "init"}
    if not argv or (argv[0] not in commands and argv[0] not in ("-h", "--help")):
        argv.insert(0, "run")
    parser = argparse.ArgumentParser(prog="toolairlock gateway", description="MCP gateway with toolairlock guards")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def with_config(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("--config", "-c", default=os.environ.get("TOOLAIRLOCK_GATEWAY_CONFIG", "airlock.toml"))
        return p

    run = with_config(sub.add_parser("run", help="serve MCP on stdio (default)"))
    run.add_argument("--http", metavar="HOST:PORT", help="also serve streamable HTTP at /mcp")
    run.add_argument("--no-stdio", action="store_true", help="with --http, do not read stdin")
    run.add_argument("--mode", choices=[m.value for m in Mode], help="override [gateway].mode")
    run.add_argument("-v", "--verbose", action="count", default=0)
    pin = with_config(sub.add_parser("pin", help="pin tool definitions in the lockfile (or --check for drift)"))
    pin.add_argument("--check", action="store_true", help="exit 1 if any tool changed or is new; change nothing")
    pin.add_argument("--accept-flagged", action="store_true", help="also pin tools whose descriptions were flagged")
    pin.add_argument("-v", "--verbose", action="count", default=0)
    with_config(sub.add_parser("pending", help="list actions waiting for approval"))
    for name in ("approve", "reject"):
        p = with_config(sub.add_parser(name, help=f"{name} a pending action by its ref"))
        p.add_argument("ref")
        p.add_argument("--as", dest="approver", help="your name in the audit log")
        p.add_argument("--reason")
    kill = with_config(sub.add_parser("kill", help="engage (or --release) the kill switch"))
    kill.add_argument("--release", action="store_true")
    kill.add_argument("--reason", default="cli")
    sub.add_parser("init", help="print a starter airlock.toml")

    args = parser.parse_args(argv)
    _setup_logging(getattr(args, "verbose", 0))
    try:
        if args.cmd == "run":
            return cmd_run(args)
        if args.cmd == "pin":
            return cmd_pin(args)
        if args.cmd == "pending":
            return cmd_pending(args)
        if args.cmd in ("approve", "reject"):
            return cmd_decide(args, args.cmd == "approve")
        if args.cmd == "kill":
            return cmd_kill(args)
        print(STARTER_CONFIG, end="")
        return 0
    except E.ConfigError as exc:
        _eprint(f"toolairlock gateway: {exc}")
        return 2
