"""Two small HTTP servers built on the standard library.

* The **console** (always on loopback): a page and a JSON API where a person approves or
  rejects pending actions, reviews changed tools and flips the kill switch. Every API call
  needs the console key in the ``X-Airlock-Key`` header. The key is never shown to the model,
  so an agent with a web-fetch tool cannot approve its own actions.
* The **MCP endpoint** (``--http``): streamable HTTP for clients that connect by URL. Replies
  are plain JSON, so in-client approval prompts are not available on this transport.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from .. import errors as E
from .core import Gateway, Session
from .jsonrpc import INVALID_REQUEST, PARSE_ERROR, RpcError, error_response, handle_request
from .ui import CONSOLE_HTML

log = logging.getLogger("toolairlock.gateway")

MAX_BODY = 4 * 1024 * 1024


class _Handler(BaseHTTPRequestHandler):
    server_version = "toolairlock"
    sys_version = ""
    gateway: Gateway
    role: str  # "console" | "mcp"

    def log_message(self, format: str, *args: Any) -> None:
        log.debug("%s %s", self.address_string(), format % args)

    # ------------------------------------------------------------------ helpers

    def _send(self, status: int, body: Any = None, *, ctype: str = "application/json", headers: Optional[dict] = None):
        data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body, default=str).encode())
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _body(self) -> Any:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b""
        return json.loads(raw) if raw else None

    def _host_ok(self) -> bool:
        """Refuse DNS-rebinding: on a loopback bind the Host header must be loopback too."""
        addr = self.server.server_address
        bound = str(addr[0]) if isinstance(addr, tuple) else str(addr)
        if bound not in ("127.0.0.1", "::1", "localhost"):
            return True
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in ("127.0.0.1", "localhost", "::1")

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = urlsplit(origin).hostname or ""
        return host in ("127.0.0.1", "localhost", "::1")

    def _key_ok(self) -> bool:
        given = self.headers.get("X-Airlock-Key") or ""
        if not given:
            auth = self.headers.get("Authorization") or ""
            given = auth[7:] if auth.lower().startswith("bearer ") else ""
        return bool(given) and hmac.compare_digest(given, self.gateway.console_key)

    # ------------------------------------------------------------------ routing

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        path = urlsplit(self.path).path
        if self.role == "mcp":
            return self._send(405, {"error": "this endpoint only accepts POST"}, headers={"Allow": "POST, DELETE"})
        if path in ("/", "/index.html"):
            return self._send(
                200,
                CONSOLE_HTML.encode(),
                ctype="text/html; charset=utf-8",
                headers={
                    "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; "
                    "script-src 'unsafe-inline'; frame-ancestors 'none'"
                },
            )
        if path == "/api/state":
            if not self._key_ok():
                return self._send(401, {"error": "console key required"})
            return self._send(200, self.gateway.state())
        if path == "/healthz":
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._host_ok() or not self._origin_ok():
            return self._send(403, {"error": "bad host or origin"})
        if self.role == "mcp":
            return self._mcp_post()
        if not self._key_ok():
            return self._send(401, {"error": "console key required"})
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._send(415, {"error": "send application/json"})
        try:
            body = self._body() or {}
        except (ValueError, json.JSONDecodeError) as exc:
            return self._send(400, {"error": str(exc)})
        path = urlsplit(self.path).path
        gw = self.gateway
        try:
            if path == "/api/decide":
                out = gw.decide(
                    str(body.get("ref", "")),
                    bool(body.get("approve")),
                    str(body.get("approver") or "console-user"),
                    body.get("reason"),
                )
                return self._send(200, out)
            if path == "/api/kill":
                gw.set_kill_switch(bool(body.get("engage", True)), str(body.get("reason") or "console"))
                return self._send(200, {"mode": gw.airlock.mode.value, "kill_switch": gw.airlock._kill_reason})
            if path == "/api/untaint":
                gw.airlock.clear_taint(str(body.get("actor", "")))
                gw._audit("taint_cleared", actor=body.get("actor"), approver=body.get("approver"))
                return self._send(200, {"tainted": gw.tainted_actors()})
            if path == "/api/accept-tool":
                entry = gw.accept_tool(str(body.get("tool", "")), str(body.get("approver") or "console-user"))
                return self._send(200, entry.to_dict())
            if path == "/api/refresh":
                gw.refresh()
                return self._send(200, {"tools": len(gw.entries)})
        except E.AirlockError as exc:
            return self._send(409, {"error": str(exc), "code": getattr(exc, "code", "error")})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self) -> None:
        if self.role != "mcp" or not self._host_ok():
            return self._send(405, {"error": "method not allowed"})
        if not self._mcp_auth_ok():
            return self._send(401, {"error": "unauthorized"})
        sid = self.headers.get("Mcp-Session-Id")
        if sid and sid in self.gateway.sessions:
            self.gateway.sessions.pop(sid, None)
            return self._send(204)
        return self._send(404, {"error": "unknown session"})

    # ------------------------------------------------------------------ MCP over HTTP

    def _mcp_auth_ok(self) -> bool:
        token = self.gateway.config.http_token
        if not token:
            return True
        auth = self.headers.get("Authorization") or ""
        return auth.lower().startswith("bearer ") and hmac.compare_digest(auth[7:], token)

    def _mcp_post(self) -> None:
        if not self._mcp_auth_ok():
            return self._send(401, {"error": "unauthorized"}, headers={"WWW-Authenticate": "Bearer"})
        try:
            msg = self._body()
        except (ValueError, json.JSONDecodeError) as exc:
            return self._send(400, error_response(None, RpcError(PARSE_ERROR, f"parse error: {exc}")))
        gw = self.gateway
        messages = msg if isinstance(msg, list) else [msg]
        sid = self.headers.get("Mcp-Session-Id")
        is_init = any(isinstance(m, dict) and m.get("method") == "initialize" for m in messages)
        session: Optional[Session]
        if is_init:
            session = Session(gw.config.actor, transport="http")
            session.id = secrets.token_urlsafe(18)
            session.actor = f"{gw.config.actor}:{session.id[:6]}"
        else:
            session = gw.sessions.get(sid or "")
            if session is None:
                status = 400 if not sid else 404
                return self._send(status, error_response(None, RpcError(INVALID_REQUEST, "unknown or missing session")))
        replies = []
        for m in messages:
            if not isinstance(m, dict):
                replies.append(error_response(None, RpcError(INVALID_REQUEST, "message must be an object")))
                continue
            if "method" in m and "id" in m:
                replies.append(handle_request(lambda method, params: gw.handle(session, method, params), m))
            elif "method" in m:
                gw.handle_notification(session, str(m["method"]), m.get("params") or {})
        headers = {"Mcp-Session-Id": session.id} if is_init else {}
        if not replies:
            return self._send(202, headers=headers)
        return self._send(200, replies if isinstance(msg, list) else replies[0], headers=headers)


def _serve(gateway: Gateway, role: str, host: str, port: int) -> ThreadingHTTPServer:
    handler = type(f"{role.title()}Handler", (_Handler,), {"gateway": gateway, "role": role})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, name=f"airlock-{role}-http", daemon=True).start()
    return httpd


def start_console(gateway: Gateway, runtime_file: Optional[Path] = None) -> ThreadingHTTPServer:
    """Start the approval console on loopback and record how to reach it (for the CLI)."""
    cfg = gateway.config
    httpd = _serve(gateway, "console", cfg.console_host, cfg.console_port)
    host = "localhost" if cfg.console_host == "localhost" else cfg.console_host
    if ":" in host:
        host = f"[{host}]"
    gateway.console_url = f"http://{host}:{httpd.server_address[1]}/"
    if runtime_file is not None:
        write_runtime(
            runtime_file, {"console_url": gateway.console_url, "key": gateway.console_key, "pid": os.getpid()}
        )
    return httpd


def start_mcp_http(gateway: Gateway, host: str, port: int) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1") and not gateway.config.http_token:
        raise E.ConfigError("serving MCP on a non-loopback address needs [gateway].http_token")
    return _serve(gateway, "mcp", host, port)


def write_runtime(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def read_runtime(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise E.ConfigError(f"no running gateway found ({path} is missing); is it running with this config?")
    return dict(json.loads(path.read_text(encoding="utf-8")))
