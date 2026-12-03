"""Newline-delimited JSON-RPC 2.0, the framing MCP uses over stdio.

:class:`LineChannel` is used on both sides of the gateway: towards the MCP client (we are
the server) and towards each stdio upstream (we are the client). It matches responses to
requests by id, hands incoming requests to a thread pool so a slow handler (for example one
waiting for a human to approve) never blocks the reader, and fails every waiting request
when the other side goes away.
"""

from __future__ import annotations

import itertools
import json
import logging
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import IO, Any, Optional

log = logging.getLogger("toolairlock.gateway")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
CONNECTION_CLOSED = -32000
REQUEST_TIMEOUT = -32001

RequestHandler = Callable[[str, dict[str, Any]], Any]
NotificationHandler = Callable[[str, dict[str, Any]], None]


class RpcError(Exception):
    """A JSON-RPC error, raised by handlers and by :meth:`LineChannel.request`."""

    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_dict(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err

    @classmethod
    def from_dict(cls, err: Any) -> RpcError:
        if not isinstance(err, dict):
            return cls(INTERNAL_ERROR, str(err))
        return cls(int(err.get("code", INTERNAL_ERROR)), str(err.get("message", "error")), err.get("data"))


def dumps(msg: dict[str, Any]) -> bytes:
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def response(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def error_response(msg_id: Any, err: RpcError) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": err.to_dict()}


def handle_request(handler: RequestHandler, msg: dict[str, Any]) -> dict[str, Any]:
    """Run one request through ``handler`` and build the response message."""
    msg_id = msg.get("id")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return error_response(msg_id, RpcError(INVALID_PARAMS, "params must be an object"))
    try:
        return response(msg_id, handler(str(msg["method"]), params))
    except RpcError as exc:
        return error_response(msg_id, exc)
    except Exception as exc:
        log.exception("handler for %s failed", msg.get("method"))
        return error_response(msg_id, RpcError(INTERNAL_ERROR, f"{type(exc).__name__}: {exc}"))


class LineChannel:
    """One JSON-RPC peer over a pair of binary streams (one JSON message per line)."""

    def __init__(
        self,
        reader: IO[bytes],
        writer: IO[bytes],
        *,
        name: str,
        on_request: Optional[RequestHandler] = None,
        on_notification: Optional[NotificationHandler] = None,
        on_close: Optional[Callable[[], None]] = None,
        workers: int = 8,
    ):
        self.name = name
        self._reader = reader
        self._writer = writer
        self._on_request = on_request
        self._on_notification = on_notification
        self._on_close = on_close
        self._write_lock = threading.Lock()
        self._pending: dict[Any, Future[Any]] = {}
        self._pending_lock = threading.Lock()
        self._ids = itertools.count(1)
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"airlock-{name}")
        self._thread: Optional[threading.Thread] = None
        self.closed = threading.Event()

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> LineChannel:
        self._thread = threading.Thread(target=self._loop, name=f"airlock-{self.name}-reader", daemon=True)
        self._thread.start()
        return self

    def wait_closed(self, timeout: Optional[float] = None) -> bool:
        return self.closed.wait(timeout)

    def close(self) -> None:
        self._fail_all(RpcError(CONNECTION_CLOSED, f"{self.name}: connection closed"))
        self.closed.set()
        self._pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------ sending

    def send(self, msg: dict[str, Any]) -> None:
        data = dumps(msg)
        with self._write_lock:
            try:
                self._writer.write(data)
                self._writer.flush()
            except (OSError, ValueError) as exc:
                raise RpcError(CONNECTION_CLOSED, f"{self.name}: cannot write ({exc})") from None

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)

    def request(self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = 60.0) -> Any:
        if self.closed.is_set():
            raise RpcError(CONNECTION_CLOSED, f"{self.name}: connection closed")
        msg_id = next(self._ids)
        fut: Future[Any] = Future()
        with self._pending_lock:
            self._pending[msg_id] = fut
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        try:
            self.send(msg)
            return fut.result(timeout=timeout)
        except FutureTimeout:  # not the builtin TimeoutError on Python 3.10
            raise RpcError(REQUEST_TIMEOUT, f"{self.name}: {method} timed out after {timeout:g}s") from None
        finally:
            with self._pending_lock:
                self._pending.pop(msg_id, None)

    # ------------------------------------------------------------------ receiving

    def _fail_all(self, err: RpcError) -> None:
        with self._pending_lock:
            waiting = list(self._pending.values())
            self._pending.clear()
        for fut in waiting:
            if not fut.done():
                fut.set_exception(err)

    def _dispatch_request(self, msg: dict[str, Any]) -> None:
        if self._on_request is None:
            reply = error_response(msg.get("id"), RpcError(METHOD_NOT_FOUND, f"{msg.get('method')} not supported"))
        else:
            reply = handle_request(self._on_request, msg)
        try:
            self.send(reply)
        except RpcError:
            log.warning("%s: could not send reply to %s", self.name, msg.get("method"))

    def _handle(self, msg: Any) -> None:
        if isinstance(msg, list):  # batches were removed from MCP in 2025-06-18; still answer them
            for item in msg:
                self._handle(item)
            return
        if not isinstance(msg, dict):
            self.send(error_response(None, RpcError(INVALID_REQUEST, "message must be an object")))
            return
        if "method" in msg:
            if "id" in msg:
                self._pool.submit(self._dispatch_request, msg)
            elif self._on_notification is not None:
                try:
                    self._on_notification(str(msg["method"]), msg.get("params") or {})
                except Exception:
                    log.exception("%s: notification handler failed", self.name)
            return
        if "id" in msg:
            with self._pending_lock:
                fut = self._pending.get(msg["id"])
            if fut is None or fut.done():
                return
            if "error" in msg:
                fut.set_exception(RpcError.from_dict(msg["error"]))
            else:
                fut.set_result(msg.get("result"))

    def _loop(self) -> None:
        try:
            for raw in iter(self._reader.readline, b""):
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    log.warning("%s: unparseable line (%s)", self.name, exc.msg)
                    try:
                        self.send(error_response(None, RpcError(PARSE_ERROR, f"parse error: {exc.msg}")))
                    except RpcError:
                        break
                    continue
                self._handle(msg)
        except (OSError, ValueError) as exc:
            log.debug("%s: reader stopped (%s)", self.name, exc)
        finally:
            self._fail_all(RpcError(CONNECTION_CLOSED, f"{self.name}: connection closed"))
            self.closed.set()
            if self._on_close is not None:
                try:
                    self._on_close()
                except Exception:
                    log.exception("%s: close handler failed", self.name)
