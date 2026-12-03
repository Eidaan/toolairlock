"""The newline-delimited JSON-RPC channel the gateway uses for stdio."""

from __future__ import annotations

import json
import os
import threading
from typing import Any

import pytest

from toolairlock.gateway.jsonrpc import (
    CONNECTION_CLOSED,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    REQUEST_TIMEOUT,
    LineChannel,
    RpcError,
    handle_request,
)


def pair(**a: Any) -> tuple[LineChannel, Any, Any]:
    """A channel plus the raw other end (read file, write file)."""
    r1, w1 = os.pipe()  # peer -> channel
    r2, w2 = os.pipe()  # channel -> peer
    ch = LineChannel(os.fdopen(r1, "rb"), os.fdopen(w2, "wb"), name="t", **a)
    ch.start()
    return ch, os.fdopen(r2, "rb"), os.fdopen(w1, "wb")


def send(fh: Any, obj: Any) -> None:
    fh.write((obj if isinstance(obj, bytes) else json.dumps(obj).encode()) + b"\n")
    fh.flush()


def recv(fh: Any) -> Any:
    return json.loads(fh.readline())


def test_handle_request_errors():
    def h(method: str, params: dict[str, Any]) -> Any:
        if method == "rpc":
            raise RpcError(-1, "nope", {"x": 1})
        raise ValueError("bad")

    assert handle_request(h, {"id": 1, "method": "m", "params": [1]})["error"]["code"] == INVALID_PARAMS
    assert handle_request(h, {"id": 1, "method": "rpc"})["error"] == {"code": -1, "message": "nope", "data": {"x": 1}}
    assert handle_request(h, {"id": 1, "method": "x"})["error"]["code"] == INTERNAL_ERROR
    assert RpcError.from_dict("weird").code == INTERNAL_ERROR


def test_channel_serves_requests_and_notifications():
    notes: list[str] = []
    closed = threading.Event()
    ch, peer_in, peer_out = pair(
        on_request=lambda m, p: {"echo": p},
        on_notification=lambda m, p: notes.append(m) or (_ for _ in ()).throw(RuntimeError("ignored")),
        on_close=closed.set,
    )
    send(peer_out, {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"a": 1}})
    assert recv(peer_in) == {"jsonrpc": "2.0", "id": 1, "result": {"echo": {"a": 1}}}
    send(peer_out, b"{not json")
    assert recv(peer_in)["error"]["code"] == PARSE_ERROR
    send(peer_out, [1])
    assert recv(peer_in)["error"]["code"] == INVALID_REQUEST
    send(peer_out, {"jsonrpc": "2.0", "method": "notifications/x"})
    send(peer_out, b"")
    send(peer_out, {"jsonrpc": "2.0", "id": 99, "result": "nobody waits for this"})
    send(peer_out, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert recv(peer_in)["id"] == 2
    assert notes == ["notifications/x"]
    peer_out.close()
    assert closed.wait(5)
    with pytest.raises(RpcError) as err:
        ch.request("x")
    assert err.value.code == CONNECTION_CLOSED


def test_channel_requests_and_timeouts():
    ch, peer_in, peer_out = pair()

    def peer() -> None:
        for _ in range(3):
            msg = recv(peer_in)
            if msg["method"] == "ok":
                send(peer_out, {"jsonrpc": "2.0", "id": msg["id"], "result": 42})
            elif msg["method"] == "fail":
                send(peer_out, {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": 7, "message": "no"}})
            elif msg["method"] == "srv":
                send(peer_out, {"jsonrpc": "2.0", "id": "s1", "method": "hello"})
                assert recv(peer_in)["error"]["code"] == METHOD_NOT_FOUND

    t = threading.Thread(target=peer, daemon=True)
    t.start()
    assert ch.request("ok", {}, timeout=5) == 42
    with pytest.raises(RpcError, match="no"):
        ch.request("fail", timeout=5)
    with pytest.raises(RpcError) as err:
        ch.request("srv", timeout=0.5)
    assert err.value.code == REQUEST_TIMEOUT
    t.join(5)
    ch.notify("bye")
    ch.close()
    peer_in.close()  # nobody reads any more: writes fail cleanly
    with pytest.raises(RpcError):
        ch.send({"jsonrpc": "2.0", "method": "after-close"})
