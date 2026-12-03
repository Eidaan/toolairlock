"""A fake gateway + tracing backend for tests and the offline demo.

It answers the same read endpoints as a LiteLLM proxy (``/health/liveliness``, ``/key/info``,
``/spend/logs/v2``, ``/guardrails/list``) and Langfuse's public API (``/api/public/health``,
``/api/public/traces``), with auth, on one local port.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import json
import math
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional


@dataclass
class FakeState:
    key: str = "sk-app-demo"
    key_info: dict[str, Any] = field(default_factory=dict)
    calls: list[dict[str, Any]] = field(default_factory=list)
    guardrails: list[dict[str, Any]] = field(default_factory=list)
    traces_by_tag: dict[str, int] = field(default_factory=dict)
    public_key: str = "pk-lf-demo"
    secret_key: str = "sk-lf-demo"  # noqa: S105 - fake local backend
    requests: list[str] = field(default_factory=list)


def make_calls(
    app: str,
    n: int,
    model: str,
    *,
    use_case: str = "general",
    tagged: bool = True,
    days: int = 3,
    refused: bool = False,
    now: Optional[dt.datetime] = None,
) -> list[dict[str, Any]]:
    """Spend-log rows shaped like LiteLLM's ``LiteLLM_SpendLogs``. ``refused`` rows mimic a call the
    gateway turned down (model not allowed, over budget): logged with ``status: failure``."""
    now = now or dt.datetime.now(dt.timezone.utc)
    rows: list[dict[str, Any]] = []
    for i in range(n):
        at = now - dt.timedelta(hours=(i * 24 * days) / max(n, 1))
        rows.append(
            {
                "request_id": f"req-{i}",
                "api_key": "hashed",
                "model": model,
                "model_group": "" if refused else model,
                "status": "failure" if refused else "success",
                "call_type": "acompletion",
                "spend": 0.0 if refused else 0.0004,
                "total_tokens": 420,
                "startTime": at.isoformat(),
                "endTime": at.isoformat(),
                "request_tags": [f"app:{app}", f"use-case:{use_case}"] if tagged else [],
                "metadata": {},
            }
        )
    return rows


def governed_state(app: str, model: str, n_calls: int = 120) -> FakeState:
    return FakeState(
        key_info={
            "key_alias": app,
            "models": [model],
            "max_budget": 50.0,
            "budget_duration": "30d",
            "rpm_limit": 60,
            "tpm_limit": 100000,
            "spend": 0.05,
            "blocked": None,
            "metadata": {"tags": [f"app:{app}"]},
        },
        calls=make_calls(app, n_calls, model, use_case="reply-draft"),
        guardrails=[
            {
                "guardrail_name": "pii-mask-input",
                "litellm_params": {"guardrail": "presidio", "mode": "pre_call", "default_on": True},
            },
            {
                "guardrail_name": "pii-mask-output",
                "litellm_params": {"guardrail": "presidio", "mode": "post_call", "default_on": True},
            },
        ],
        traces_by_tag={f"app:{app}": n_calls},
    )


class _Handler(BaseHTTPRequestHandler):
    state: FakeState

    def log_message(self, *args: Any) -> None:  # keep test output quiet
        pass

    def finish(self) -> None:
        with contextlib.suppress(OSError):  # client hung up first
            super().finish()

    def _send(self, code: int, body: Any) -> None:
        data = json.dumps(body).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):  # pragma: no cover - client gave up early
            pass

    def do_GET(self) -> None:
        url = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        s = self.state
        s.requests.append(url.path)
        auth = self.headers.get("Authorization", "")
        if url.path == "/health/liveliness":
            return self._send(200, "I'm alive!")
        if url.path == "/api/public/health":
            return self._send(200, {"status": "OK", "version": "fake"})
        if url.path.startswith("/api/public/"):
            want = "Basic " + base64.b64encode(f"{s.public_key}:{s.secret_key}".encode()).decode()
            if auth != want:
                return self._send(401, {"message": "unauthorized"})
            if url.path == "/api/public/traces":
                total = s.traces_by_tag.get(q.get("tags", ""), 0)
                limit = int(q.get("limit", 50))
                return self._send(
                    200,
                    {
                        "data": [{"id": f"t{i}"} for i in range(min(limit, total))],
                        "meta": {
                            "page": 1,
                            "limit": limit,
                            "totalItems": total,
                            "totalPages": math.ceil(total / limit),
                        },
                    },
                )
            return self._send(404, {"message": "not found"})
        if auth != f"Bearer {s.key}":
            return self._send(401, {"error": {"message": "Authentication Error"}})
        if url.path == "/key/info":
            return self._send(200, {"key": "hashed", "info": s.key_info})
        if url.path == "/guardrails/list":
            return self._send(200, {"guardrails": s.guardrails})
        if url.path == "/spend/logs/v2":
            page, size = int(q.get("page", 1)), int(q.get("page_size", 50))
            rows = s.calls[(page - 1) * size : page * size]
            pages = max(1, math.ceil(len(s.calls) / size))
            return self._send(
                200, {"data": rows, "total": len(s.calls), "page": page, "page_size": size, "total_pages": pages}
            )
        return self._send(404, {"error": "not found"})


class FakeStack:
    """``with FakeStack(state) as url: ...`` serves the fake gateway and tracing on ``url``."""

    def __init__(self, state: FakeState) -> None:
        handler = type("Handler", (_Handler,), {"state": state})
        self.state = state
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host!s}:{port}"

    def __enter__(self) -> str:
        self.thread.start()
        return self.url

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()
