"""Clients for the MCP servers behind the gateway: a local command over stdio, or a URL over streamable HTTP.

Upstreams are initialised with an empty set of client capabilities, so a well-behaved server
never asks the gateway for sampling, roots or elicitation. If one asks anyway the gateway
answers ``method not found``: a server behind the airlock does not get to drive the model.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Optional

from .._version import USER_AGENT, __version__
from .config import ServerConfig
from .jsonrpc import CONNECTION_CLOSED, INTERNAL_ERROR, METHOD_NOT_FOUND, LineChannel, RpcError

log = logging.getLogger("toolairlock.gateway")

LATEST_PROTOCOL = "2025-06-18"
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

NotificationCallback = Callable[[str, str, dict[str, Any]], None]
"""``(server_name, method, params)``"""


class Upstream:
    """Common interface. Subclasses implement ``_connect``, ``request``, ``notify`` and ``close``."""

    def __init__(self, cfg: ServerConfig, on_notification: Optional[NotificationCallback] = None):
        self.cfg = cfg
        self.name = cfg.name
        self.on_notification = on_notification
        self.server_info: dict[str, Any] = {}
        self.capabilities: dict[str, Any] = {}
        self.instructions: str = ""
        self.protocol_version = LATEST_PROTOCOL
        self.ready = threading.Event()
        self.error: Optional[str] = None
        self._start_lock = threading.Lock()
        self._started = False

    # -- to implement
    def _connect(self) -> None:
        raise NotImplementedError

    def request(self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        raise NotImplementedError

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    # -- shared
    def _server_request(self, method: str, params: dict[str, Any]) -> Any:
        if method == "ping":
            return {}
        raise RpcError(METHOD_NOT_FOUND, f"{method} is not available through toolairlock")

    def _notification(self, method: str, params: dict[str, Any]) -> None:
        if self.on_notification is not None:
            self.on_notification(self.name, method, params)

    def start(self) -> None:
        """Connect and run the MCP handshake. Safe to call more than once."""
        with self._start_lock:
            if self._started:
                return
            self._started = True
        try:
            self._connect()
            result = self.request(
                "initialize",
                {
                    "protocolVersion": LATEST_PROTOCOL,
                    "capabilities": {},
                    "clientInfo": {"name": "toolairlock-gateway", "version": __version__},
                },
                timeout=self.cfg.startup_timeout,
            )
            if not isinstance(result, dict):
                raise RpcError(INTERNAL_ERROR, "initialize returned no result")
            self.protocol_version = str(result.get("protocolVersion") or LATEST_PROTOCOL)
            self.server_info = dict(result.get("serverInfo") or {})
            self.capabilities = dict(result.get("capabilities") or {})
            self.instructions = str(result.get("instructions") or "")
            self.notify("notifications/initialized")
            log.info("upstream %s ready (%s)", self.name, self.server_info.get("name", "?"))
        except Exception as exc:
            self.error = str(exc)
            log.error("upstream %s failed to start: %s", self.name, exc)
        finally:
            self.ready.set()

    def wait_ready(self, timeout: Optional[float] = None) -> bool:
        if not self.ready.wait(timeout if timeout is not None else self.cfg.startup_timeout):
            return False
        return self.error is None

    def _paged(self, method: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor: Optional[str] = None
        for _ in range(100):
            params = {"cursor": cursor} if cursor else {}
            result = self.request(method, params, timeout=self.cfg.timeout) or {}
            items.extend(x for x in result.get(key) or [] if isinstance(x, dict))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return items

    def list_tools(self) -> list[dict[str, Any]]:
        return self._paged("tools/list", "tools") if "tools" in self.capabilities else []

    def list_resources(self) -> list[dict[str, Any]]:
        return self._paged("resources/list", "resources") if "resources" in self.capabilities else []

    def list_resource_templates(self) -> list[dict[str, Any]]:
        if "resources" not in self.capabilities:
            return []
        try:
            return self._paged("resources/templates/list", "resourceTemplates")
        except RpcError:
            return []

    def list_prompts(self) -> list[dict[str, Any]]:
        return self._paged("prompts/list", "prompts") if "prompts" in self.capabilities else []

    def call_tool(self, name: str, arguments: dict[str, Any], meta: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta:
            params["_meta"] = meta
        result = self.request("tools/call", params, timeout=self.cfg.timeout)
        if not isinstance(result, dict):
            raise RpcError(INTERNAL_ERROR, f"{self.name}: tools/call returned no result")
        return result


class StdioUpstream(Upstream):
    """Runs the server as a child process and speaks newline-delimited JSON-RPC on its stdin/stdout.

    The child's stderr is passed through to the gateway's stderr, so its logs end up wherever
    the MCP client keeps the gateway's logs.
    """

    def __init__(self, cfg: ServerConfig, on_notification: Optional[NotificationCallback] = None):
        super().__init__(cfg, on_notification)
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.channel: Optional[LineChannel] = None

    def _connect(self) -> None:
        assert self.cfg.command is not None
        exe = shutil.which(self.cfg.command) or self.cfg.command
        env = {**os.environ, **self.cfg.env}
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
        self.proc = subprocess.Popen(  # noqa: S603 - the command comes from the operator's config
            [exe, *self.cfg.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            env=env,
            cwd=self.cfg.cwd,
            creationflags=creationflags,
        )
        assert self.proc.stdout is not None and self.proc.stdin is not None
        self.channel = LineChannel(
            self.proc.stdout,
            self.proc.stdin,
            name=f"upstream:{self.name}",
            on_request=self._server_request,
            on_notification=self._notification,
        ).start()

    def request(self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        if self.channel is None:
            raise RpcError(CONNECTION_CLOSED, f"{self.name} is not running")
        return self.channel.request(method, params, timeout=timeout or self.cfg.timeout)

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        if self.channel is not None:
            self.channel.notify(method, params)

    def close(self) -> None:
        if self.channel is not None:
            self.channel.close()
        if self.proc is not None and self.proc.poll() is None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()


Transport = Callable[[str, bytes, dict[str, str], float], tuple[int, dict[str, str], Any]]
"""``(url, body, headers, timeout) -> (status, lower-cased headers, binary response stream)``"""


def _urllib_transport(
    url: str, body: bytes, headers: dict[str, str], timeout: float
) -> tuple[int, dict[str, str], Any]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - scheme validated in config
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc
    return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp


class HttpUpstream(Upstream):
    """Streamable HTTP client (MCP 2025-03-26 and later). The old HTTP+SSE transport is not supported.

    Each request is a POST; the server answers with JSON or with an SSE stream that ends with
    our response. Notifications and server requests that arrive on that stream are handled too.
    """

    def __init__(
        self,
        cfg: ServerConfig,
        on_notification: Optional[NotificationCallback] = None,
        transport: Optional[Transport] = None,
    ):
        super().__init__(cfg, on_notification)
        self.transport = transport or _urllib_transport
        self.session_id: Optional[str] = None
        self._ids = 0
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> None:  # nothing to open; the first POST is initialize
        return None

    def _headers(self) -> dict[str, str]:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": USER_AGENT,
            **self.cfg.headers,
        }
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self._initialized:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    def _next_id(self) -> int:
        with self._lock:
            self._ids += 1
            return self._ids

    def _post(self, msg: dict[str, Any], timeout: float) -> tuple[int, dict[str, str], Any]:
        body = json.dumps(msg).encode()
        try:
            return self.transport(str(self.cfg.url), body, self._headers(), timeout)
        except (urllib.error.URLError, OSError) as exc:
            raise RpcError(CONNECTION_CLOSED, f"{self.name}: cannot reach {self.cfg.url} ({exc})") from None

    def _reply_to_server(self, msg: dict[str, Any]) -> None:
        try:
            result = self._server_request(str(msg.get("method")), msg.get("params") or {})
            reply: dict[str, Any] = {"jsonrpc": "2.0", "id": msg.get("id"), "result": result}
        except RpcError as exc:
            reply = {"jsonrpc": "2.0", "id": msg.get("id"), "error": exc.to_dict()}
        try:
            self._post(reply, 10.0)
        except RpcError:
            log.warning("%s: could not answer server request %s", self.name, msg.get("method"))

    def _consume(self, msg: Any, want_id: int) -> Optional[dict[str, Any]]:
        """Handle one message from the server; return it if it is the response we wait for."""
        if not isinstance(msg, dict):
            return None
        if "method" in msg:
            if "id" in msg:
                self._reply_to_server(msg)
            else:
                self._notification(str(msg["method"]), msg.get("params") or {})
            return None
        if msg.get("id") == want_id:
            return msg
        return None

    def _read_sse(self, stream: Any, want_id: int) -> Optional[dict[str, Any]]:
        data: list[str] = []
        for raw in stream:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("data:"):
                data.append(line[5:].lstrip(" "))
                continue
            if line == "" and data:
                payload = "\n".join(data)
                data = []
                try:
                    msg = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                for item in msg if isinstance(msg, list) else [msg]:
                    found = self._consume(item, want_id)
                    if found is not None:
                        return found
        if data:
            try:
                found = self._consume(json.loads("\n".join(data)), want_id)
                if found is not None:
                    return found
            except json.JSONDecodeError:
                pass
        return None

    def request(self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        timeout = timeout or self.cfg.timeout
        msg_id = self._next_id()
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        for attempt in (1, 2):
            status, headers, stream = self._post(msg, timeout)
            try:
                if status == 404 and self.session_id and method != "initialize" and attempt == 1:
                    # Session expired on the server: start a new one and retry once.
                    log.info("%s: session expired, reconnecting", self.name)
                    self.session_id = None
                    self._initialized = False
                    self._started = False
                    self.start()
                    continue
                if status >= 400:
                    text = stream.read(2000).decode("utf-8", "replace") if hasattr(stream, "read") else ""
                    raise RpcError(CONNECTION_CLOSED, f"{self.name}: HTTP {status} from upstream {text[:200]}")
                if method == "initialize":
                    self.session_id = headers.get("mcp-session-id") or self.session_id
                ctype = headers.get("content-type", "")
                if "text/event-stream" in ctype:
                    reply = self._read_sse(stream, msg_id)
                else:
                    raw = stream.read()
                    parsed = json.loads(raw) if raw else None
                    reply = None
                    for item in parsed if isinstance(parsed, list) else [parsed]:
                        found = self._consume(item, msg_id)
                        if found is not None:
                            reply = found
                if method == "initialize":
                    self._initialized = True
            finally:
                if hasattr(stream, "close"):
                    stream.close()
            if reply is None:
                raise RpcError(CONNECTION_CLOSED, f"{self.name}: no response to {method}")
            if "error" in reply:
                raise RpcError.from_dict(reply["error"])
            return reply.get("result")
        raise RpcError(CONNECTION_CLOSED, f"{self.name}: no response to {method}")

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        status, _, stream = self._post(msg, 10.0)
        if hasattr(stream, "close"):
            stream.close()
        if status >= 400:
            log.warning("%s: notification %s got HTTP %s", self.name, method, status)

    def close(self) -> None:
        if not self.session_id:
            return
        req = urllib.request.Request(  # noqa: S310
            str(self.cfg.url), headers=self._headers(), method="DELETE"
        )
        try:
            urllib.request.urlopen(req, timeout=5).close()  # noqa: S310
        except Exception:  # best effort; servers may not support DELETE
            log.debug("%s: session DELETE failed", self.name, exc_info=True)


def make_upstream(cfg: ServerConfig, on_notification: Optional[NotificationCallback] = None) -> Upstream:
    return HttpUpstream(cfg, on_notification) if cfg.url else StdioUpstream(cfg, on_notification)
