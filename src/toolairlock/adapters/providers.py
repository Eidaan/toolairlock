"""Zero-dependency chat clients and an agent loop for running a real model behind an Airlock.

Supported back ends:

* ``groq``: Groq's OpenAI-compatible API (``GROQ_API_KEY``).
* ``ollama``: Ollama's native ``/api/chat`` with tools (local, no key).
* ``ollama-openai``: Ollama's OpenAI-compatible ``/v1`` endpoint.
* ``openai``: OpenAI, or any OpenAI-compatible server via ``OPENAI_BASE_URL``.
* ``anthropic``: Anthropic's Messages API (``ANTHROPIC_API_KEY``).

Everything goes through :mod:`urllib`, so toolairlock keeps zero runtime dependencies.
Pass ``transport=`` to swap the HTTP layer (tests, proxies, your own retry logic).
The model never gets to run a side effect directly: tool calls go through a
:class:`~toolairlock.adapters.tool_calling.ToolDispatcher`, so it sees previews, must call
``airlock_commit``, and every step is approved, deduped, capped and audited.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

from .._version import USER_AGENT
from ..errors import AirlockError
from .tool_calling import Format, ParsedCall, ToolDispatcher, ToolResult, parse_tool_call, tool_definitions

log = logging.getLogger("toolairlock.providers")

Transport = Callable[[str, dict[str, str], dict[str, Any], float], dict[str, Any]]
"""``(url, headers, json_payload, timeout) -> parsed JSON response``."""

_RETRYABLE = {408, 409, 429, 500, 502, 503, 504}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ProviderError(RuntimeError):
    """The model API failed (bad key, model missing, server down, unexpected response).

    When raised out of :meth:`AgentLoop.run`, ``partial`` holds what the loop had done so far.
    """

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status
        self.partial: Optional[LoopResult] = None


# Markers providers use when *they* reject the model's own tool call before returning it:
# Groq "tool_use_failed", OpenAI-compatible servers "tool call validation failed", Ollama
# "error parsing tool call", vLLM / others "failed to parse" or "invalid tool call".
_TOOL_CALL_ERROR_MARKERS = (
    "tool_use_failed",
    "tool call validation failed",
    "error parsing tool call",
    "failed to call a function",
    "invalid tool call",
    "failed to parse tool call",
)


def is_tool_call_error(exc: ProviderError) -> bool:
    """True when the API refused the model's malformed tool call (the model's mistake, not ours)."""
    if exc.status not in (400, 422, 500):
        return False
    text = str(exc).lower()
    return any(m in text for m in _TOOL_CALL_ERROR_MARKERS)


def _tool_error_summary(exc: ProviderError, limit: int = 240) -> str:
    """The API's own message, without the echoed generation (which can be long or hostile)."""
    text = str(exc)
    body = re.split(r" -> HTTP \d+: ", text, maxsplit=1)[-1]
    try:
        data = json.loads(body)
        msg = str(data.get("error", {}).get("message") or data.get("error") or body)
    except (ValueError, AttributeError):
        msg = body.split('"failed_generation"', 1)[0]
    msg = " ".join(msg.split())
    return msg[:limit] + ("..." if len(msg) > limit else "")


def _check_url(url: str, *, sends_key: bool) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ProviderError(f"base URL must be http(s)://host, got {url!r}")
    if parsed.scheme == "http" and sends_key and parsed.hostname not in _LOCAL_HOSTS:
        log.warning("sending an API key over plain http to %s", parsed.hostname)
    return url.rstrip("/")


def _merge_headers(headers: dict[str, str]) -> dict[str, str]:
    """Defaults first, caller's headers win (matched case-insensitively)."""
    merged = {"content-type": "application/json", "accept": "application/json", "user-agent": USER_AGENT}
    merged.update({k.lower(): v for k, v in headers.items()})
    return merged


def urllib_transport(url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    """POST JSON and return the decoded JSON body. Raises :class:`ProviderError`."""
    body = json.dumps(payload).encode()
    req = urllib.request.Request(  # noqa: S310 - scheme checked by _check_url
        url, data=body, method="POST", headers=_merge_headers(headers)
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise ProviderError(f"POST {url} -> HTTP {exc.code}: {detail}", status=exc.code) from None
    except urllib.error.URLError as exc:
        raise ProviderError(f"POST {url} failed: {exc.reason}") from None
    except TimeoutError:
        raise ProviderError(f"POST {url} timed out after {timeout}s", status=408) from None
    try:
        out = json.loads(data)
    except json.JSONDecodeError:
        raise ProviderError(f"POST {url} returned non-JSON: {data[:200]!r}") from None
    if not isinstance(out, dict):
        raise ProviderError(f"POST {url} returned {type(out).__name__}, expected an object")
    return out


@dataclass
class Turn:
    """One model response."""

    text: str
    tool_calls: list[Any]
    message: dict[str, Any]
    """The assistant message to append to the history, in the provider's own shape."""
    usage: dict[str, Any] = field(default_factory=dict)


class ChatProvider(Protocol):
    name: str
    model: str
    tool_format: Format

    def complete(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn: ...

    def tool_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]: ...


class _HTTPProvider:
    name = "http"
    tool_format: Format = "openai"

    def __init__(
        self,
        model: str,
        *,
        base_url: str,
        api_key: str = "",
        timeout: float = 120.0,
        max_retries: int = 2,
        temperature: Optional[float] = 0.0,
        transport: Optional[Transport] = None,
    ):
        if not model:
            raise ProviderError(f"{self.name}: no model given")
        self.model = model
        self.base_url = _check_url(base_url, sends_key=bool(api_key))
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.temperature = temperature
        self.transport = transport or urllib_transport

    def _headers(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        for attempt in range(self.max_retries + 1):
            try:
                return self.transport(url, self._headers(), payload, self.timeout)
            except ProviderError as exc:
                if exc.status not in _RETRYABLE or attempt == self.max_retries:
                    raise
                delay = min(2.0**attempt, 8.0)
                log.warning("%s: %s, retrying in %.0fs", self.name, exc, delay)
                time.sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    def __repr__(self) -> str:
        return f"{type(self).__name__}(model={self.model!r}, base_url={self.base_url!r})"


class OpenAICompatibleChat(_HTTPProvider):
    """Chat Completions with tools: OpenAI, Groq, Ollama ``/v1``, vLLM, LM Studio and friends."""

    name = "openai-compatible"
    tool_format: Format = "openai"

    def __init__(self, model: str, *, base_url: str, name: Optional[str] = None, **kw: Any):
        if name:
            self.name = name
        super().__init__(model, base_url=base_url, **kw)

    def complete(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": ([{"role": "system", "content": system}] if system else []) + messages,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        resp = self._post("/chat/completions", payload)
        try:
            msg = resp["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise ProviderError(f"{self.name}: unexpected response shape: {str(resp)[:300]}") from None
        calls = list(msg.get("tool_calls") or [])
        history: dict[str, Any] = {"role": "assistant", "content": msg.get("content") or ""}
        if calls:
            history["tool_calls"] = calls
        return Turn(msg.get("content") or "", calls, history, dict(resp.get("usage") or {}))

    def tool_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]:
        return [r.as_openai_message() for r in results]


class OllamaChat(_HTTPProvider):
    """Ollama's native ``/api/chat`` endpoint. Tool arguments arrive as objects and calls have no ids."""

    name = "ollama"
    tool_format: Format = "openai"

    def __init__(self, model: str, *, base_url: Optional[str] = None, **kw: Any):
        super().__init__(model, base_url=base_url or ollama_host(), **kw)

    def complete(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": ([{"role": "system", "content": system}] if system else []) + messages,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
        if self.temperature is not None:
            payload["options"] = {"temperature": self.temperature}
        resp = self._post("/api/chat", payload)
        msg = resp.get("message")
        if not isinstance(msg, dict):
            raise ProviderError(f"ollama: unexpected response shape: {str(resp)[:300]}")
        calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            tc = dict(tc)
            tc.setdefault("id", f"ollama_{i}")
            calls.append(tc)
        history: dict[str, Any] = {"role": "assistant", "content": msg.get("content") or ""}
        if calls:
            history["tool_calls"] = calls
        usage: dict[str, Any] = {k: resp[k] for k in ("prompt_eval_count", "eval_count") if k in resp}
        return Turn(msg.get("content") or "", calls, history, usage)

    def tool_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]:
        return [r.as_ollama_message() for r in results]


class AnthropicChat(_HTTPProvider):
    """Anthropic's Messages API with ``tool_use`` / ``tool_result`` blocks."""

    name = "anthropic"
    tool_format: Format = "anthropic"

    def __init__(self, model: str, *, api_key: str, base_url: str = "https://api.anthropic.com", **kw: Any):
        self.max_tokens = int(kw.pop("max_tokens", 1024))
        kw.setdefault("temperature", None)  # some models reject a custom temperature
        super().__init__(model, base_url=base_url, api_key=api_key, **kw)

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}

    def complete(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn:
        payload: dict[str, Any] = {"model": self.model, "max_tokens": self.max_tokens, "messages": messages}
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = tools
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        resp = self._post("/v1/messages", payload)
        blocks = resp.get("content")
        if not isinstance(blocks, list):
            raise ProviderError(f"anthropic: unexpected response shape: {str(resp)[:300]}")
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        calls = [b for b in blocks if b.get("type") == "tool_use"]
        return Turn(text, calls, {"role": "assistant", "content": blocks}, dict(resp.get("usage") or {}))

    def tool_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]:
        return [{"role": "user", "content": [r.as_anthropic_block() for r in results]}] if results else []


# ----------------------------------------------------------------------------- factories


def ollama_host() -> str:
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434").strip()
    if "://" not in host:
        host = "http://" + host
    if host.startswith("http://0.0.0.0"):
        host = host.replace("0.0.0.0", "localhost", 1)  # noqa: S104 - client side, rewrite bind-all to loopback
    return host.rstrip("/")


def _need(env: str, what: str) -> str:
    value = os.environ.get(env, "").strip()
    if not value:
        raise ProviderError(f"set {env} ({what})")
    return value


PROVIDERS = ("groq", "ollama", "ollama-openai", "openai", "anthropic")


def make_provider(name: str, model: Optional[str] = None, **kw: Any) -> ChatProvider:
    """Build a provider from environment variables.

    ============== ============================ ==================================================
    name           model (or ``model=``)        other settings
    ============== ============================ ==================================================
    groq           ``GROQ_MODEL``               ``GROQ_API_KEY``
    ollama         ``OLLAMA_MODEL``             ``OLLAMA_HOST`` (default http://localhost:11434)
    ollama-openai  ``OLLAMA_MODEL``             ``OLLAMA_HOST``
    openai         ``OPENAI_MODEL``             ``OPENAI_API_KEY``, ``OPENAI_BASE_URL``
    anthropic      ``ANTHROPIC_MODEL``          ``ANTHROPIC_API_KEY``
    ============== ============================ ==================================================
    """
    name = name.lower()
    if name == "groq":
        return OpenAICompatibleChat(
            model or _need("GROQ_MODEL", "a Groq model id that supports tool use"),
            base_url=os.environ.get("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
            api_key=_need("GROQ_API_KEY", "your Groq API key"),
            name="groq",
            **kw,
        )
    if name in ("ollama", "ollama-openai"):
        model = model or _need("OLLAMA_MODEL", "a pulled model with tool support, see `ollama list`")
        if name == "ollama":
            return OllamaChat(model, **kw)
        return OpenAICompatibleChat(model, base_url=ollama_host() + "/v1", name="ollama-openai", **kw)
    if name == "openai":
        return OpenAICompatibleChat(
            model or _need("OPENAI_MODEL", "a model id that supports tool calling"),
            base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
            api_key=_need("OPENAI_API_KEY", "your OpenAI API key"),
            name="openai",
            **{"temperature": None, **kw},  # reasoning models reject a custom temperature
        )
    if name == "anthropic":
        return AnthropicChat(
            model or _need("ANTHROPIC_MODEL", "a Claude model id"),
            api_key=_need("ANTHROPIC_API_KEY", "your Anthropic API key"),
            **kw,
        )
    raise ProviderError(f"unknown provider {name!r}; choose from {', '.join(PROVIDERS)}")


# ----------------------------------------------------------------------------- agent loop

EventHook = Callable[[str, Any], None]
"""Called with ``("model_text", str)``, ``("tool_call", ParsedCall)`` or ``("tool_result", ToolResult)``."""


@dataclass
class LoopResult:
    text: str
    steps: int
    stopped: str
    """``"done"`` when the model answered without tools, ``"max_steps"`` when the loop was cut off,
    ``"tool_call_errors"`` when the model kept producing tool calls the API rejected."""
    messages: list[dict[str, Any]]
    results: list[ToolResult]
    tool_call_errors: int = 0
    """How many of the model's tool calls the API rejected (and the loop fed back) in this run."""


class AgentLoop:
    """Minimal tool-calling loop: model -> tools (through the airlock) -> model, until it answers.

    When the API rejects the model's own malformed tool call (Groq's ``tool_use_failed`` and the
    like), the loop tells the model what went wrong and asks again, up to ``max_tool_call_errors``
    times in a row, then stops with ``stopped="tool_call_errors"``. Nothing runs for a rejected
    call. Other API errors raise :class:`ProviderError` with ``partial`` set.

    With ``trust_prompts=True`` (default) each user prompt is recorded with
    :meth:`Airlock.record_trusted`, so a value the user typed (an invoice id, a recipient)
    isn't treated as lifted from an email. Turn it off if prompts can carry pasted outside text.
    """

    def __init__(
        self,
        provider: ChatProvider,
        dispatcher: ToolDispatcher,
        *,
        system: str = "",
        max_steps: int = 10,
        on_event: Optional[EventHook] = None,
        trust_prompts: bool = True,
        max_tool_call_errors: int = 2,
    ):
        self.provider = provider
        self.dispatcher = dispatcher
        self.system = system
        self.max_steps = max_steps
        self.on_event = on_event or (lambda kind, data: None)
        self.trust_prompts = trust_prompts
        self.max_tool_call_errors = max_tool_call_errors

    def _user(self, text: str) -> dict[str, Any]:
        return {"role": "user", "content": text}

    def run(self, prompt: str, history: Optional[list[dict[str, Any]]] = None) -> LoopResult:
        messages = [*(history or []), self._user(prompt)]
        if self.trust_prompts:
            self.dispatcher.airlock.record_trusted(prompt, actor=self.dispatcher.actor, source="user")
        tools = tool_definitions(self.dispatcher.airlock, self.provider.tool_format)
        results: list[ToolResult] = []
        text = ""
        errors = streak = 0
        for step in range(1, self.max_steps + 1):
            try:
                turn = self.provider.complete(self.system, messages, tools)
            except ProviderError as exc:
                if not is_tool_call_error(exc):
                    exc.partial = LoopResult(text, step - 1, "error", messages, results, errors)
                    raise
                errors += 1
                streak += 1
                why = _tool_error_summary(exc)
                self.on_event("tool_call_error", why)
                if streak > self.max_tool_call_errors:
                    return LoopResult(text, step, "tool_call_errors", messages, results, errors)
                messages.append(
                    self._user(
                        "[toolairlock] The API rejected your last tool call before it ran, so nothing happened: "
                        f"{why} Call the tool again with arguments that match its JSON schema, "
                        "or answer without tools."
                    )
                )
                continue
            streak = 0
            messages.append(turn.message)
            text = turn.text
            if text:
                self.on_event("model_text", text)
            if not turn.tool_calls:
                return LoopResult(text, step, "done", messages, results, errors)
            batch = []
            for raw in turn.tool_calls:
                try:
                    self.on_event("tool_call", parse_tool_call(raw))
                except AirlockError:  # the dispatcher reports the bad call back to the model
                    self.on_event("tool_call", ParsedCall("", "?", {}))
                res = self.dispatcher.handle(raw)
                self.on_event("tool_result", res)
                batch.append(res)
            results.extend(batch)
            messages.extend(self.provider.tool_messages(batch))
        return LoopResult(text, self.max_steps, "max_steps", messages, results, errors)
