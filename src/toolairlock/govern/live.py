"""Live evidence: read what really happened from the gateway and the tracing backend.

Only read endpoints are called. The gateway is queried with the app's own virtual key, so the
check needs no admin rights: a LiteLLM key can read its own ``/key/info`` and ``/spend/logs/v2``.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Optional

from .._version import USER_AGENT

Transport = Callable[[str, dict[str, str], float], Any]
"""``(url, headers, timeout) -> parsed JSON``. Raises on HTTP or network errors."""


class LiveError(RuntimeError):
    pass


def urllib_get(url: str, headers: dict[str, str], timeout: float) -> Any:
    if not url.startswith(("http://", "https://")):
        raise LiveError(f"refusing non-HTTP URL: {url}")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **headers}
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - scheme checked above
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked above
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        with contextlib.suppress(OSError):
            exc.read()
        exc.close()
        raise LiveError(f"HTTP {exc.code} from {_safe(url)}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise LiveError(f"cannot reach {_safe(url)} ({reason})") from None
    try:
        return json.loads(body) if body else {}
    except json.JSONDecodeError:
        raise LiveError(f"non-JSON response from {_safe(url)}") from None


def _safe(url: str) -> str:
    """Drop the query string so keys passed as parameters never reach logs or reports."""
    return url.split("?", 1)[0]


@dataclass
class GatewayEvidence:
    url: str
    reachable: bool = False
    error: str = ""
    key_info: Optional[dict[str, Any]] = None
    key_error: str = ""
    calls: list[dict[str, Any]] = field(default_factory=list)
    calls_total: int = 0
    calls_error: str = ""
    guardrails: Optional[list[dict[str, Any]]] = None
    guardrails_error: str = ""


@dataclass
class TracingEvidence:
    url: str
    reachable: bool = False
    error: str = ""
    traces_total: Optional[int] = None
    traces_error: str = ""


class LiteLLMGateway:
    """Reads a LiteLLM proxy. Other gateways can implement the same ``collect`` method."""

    def __init__(self, url: str, key: str, transport: Transport = urllib_get, timeout: float = 15.0) -> None:
        self.url = url.rstrip("/")
        self.key = key
        self.transport = transport
        self.timeout = timeout

    def _get(self, path: str, params: Optional[dict[str, Any]] = None, auth: bool = True) -> Any:
        url = self.url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {"Authorization": f"Bearer {self.key}"} if auth else {}
        return self.transport(url, headers, self.timeout)

    def collect(self, window_days: int, max_calls: int = 5000, now: Optional[dt.datetime] = None) -> GatewayEvidence:
        ev = GatewayEvidence(self.url)
        try:
            self._get("/health/liveliness", auth=False)
            ev.reachable = True
        except LiveError as exc:
            ev.error = str(exc)
            return ev
        if not self.key:
            ev.key_error = ev.calls_error = ev.guardrails_error = "no gateway key for this app"
            return ev
        try:
            data = self._get("/key/info")
            info = data.get("info") if isinstance(data, dict) else None
            ev.key_info = info if isinstance(info, dict) else {}
        except LiveError as exc:
            ev.key_error = str(exc)
        end = now or dt.datetime.now(dt.timezone.utc)
        start = end - dt.timedelta(days=window_days)
        fmt = "%Y-%m-%d %H:%M:%S"
        try:
            page = 1
            while True:
                data = self._get(
                    "/spend/logs/v2",
                    {"start_date": start.strftime(fmt), "end_date": end.strftime(fmt), "page": page, "page_size": 1000},
                )
                rows = data.get("data") or [] if isinstance(data, dict) else []
                ev.calls.extend(r for r in rows if isinstance(r, dict))
                ev.calls_total = int(data.get("total") or len(ev.calls)) if isinstance(data, dict) else len(ev.calls)
                pages = int(data.get("total_pages") or 1) if isinstance(data, dict) else 1
                if page >= pages or len(ev.calls) >= max_calls or not rows:
                    break
                page += 1
        except LiveError as exc:
            ev.calls_error = str(exc)
        del ev.calls[max_calls:]
        try:
            data = self._get("/guardrails/list")
            items = data.get("guardrails") if isinstance(data, dict) else None
            ev.guardrails = [g for g in items or [] if isinstance(g, dict)]
        except LiveError as exc:
            ev.guardrails_error = str(exc)
        return ev


class LangfuseTracing:
    """Reads a Langfuse project through its public API (basic auth with the project keys)."""

    def __init__(
        self, url: str, public_key: str, secret_key: str, transport: Transport = urllib_get, timeout: float = 15.0
    ) -> None:
        self.url = url.rstrip("/")
        token = base64.b64encode(f"{public_key}:{secret_key}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}"} if public_key and secret_key else {}
        self.transport = transport
        self.timeout = timeout

    def collect(self, tag: str, window_days: int, now: Optional[dt.datetime] = None) -> TracingEvidence:
        ev = TracingEvidence(self.url)
        try:
            self.transport(self.url + "/api/public/health", {}, self.timeout)
            ev.reachable = True
        except LiveError as exc:
            ev.error = str(exc)
            return ev
        if not self.headers:
            ev.traces_error = "no tracing keys (set LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY)"
            return ev
        end = now or dt.datetime.now(dt.timezone.utc)
        start = end - dt.timedelta(days=window_days)
        params = {"tags": tag, "fromTimestamp": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": 1, "page": 1}
        try:
            data = self.transport(
                self.url + "/api/public/traces?" + urllib.parse.urlencode(params), self.headers, self.timeout
            )
            meta = data.get("meta") if isinstance(data, dict) else None
            if isinstance(meta, dict) and "totalItems" in meta:
                ev.traces_total = int(meta["totalItems"])
            else:
                ev.traces_total = len(data.get("data") or []) if isinstance(data, dict) else 0
        except LiveError as exc:
            ev.traces_error = str(exc)
        return ev
