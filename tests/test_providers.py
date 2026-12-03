"""Groq, Ollama, OpenAI and Anthropic clients plus the agent loop, against scripted HTTP."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from toolairlock import __version__
from toolairlock._version import USER_AGENT
from toolairlock.adapters import (
    AgentLoop,
    AnthropicChat,
    OllamaChat,
    OpenAICompatibleChat,
    ProviderError,
    ToolDispatcher,
    make_provider,
)
from toolairlock.adapters import providers as P


class FakeHTTP:
    """Records requests and replays canned JSON responses (or raises ProviderError)."""

    def __init__(self, *responses: Any):
        self.responses = list(responses)
        self.requests: list[dict[str, Any]] = []

    def __call__(self, url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        self.requests.append({"url": url, "headers": headers, "payload": json.loads(json.dumps(payload))})
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def openai_tool_reply(*calls: tuple[str, str, dict[str, Any]]) -> dict[str, Any]:
    tcs = [{"id": i, "type": "function", "function": {"name": n, "arguments": json.dumps(a)}} for i, n, a in calls]
    return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": tcs}}], "usage": {"t": 1}}


def openai_text(text: str) -> dict[str, Any]:
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}


def token_from(req: dict[str, Any]) -> str:
    """Pull the preview token out of the last tool message the client sent."""
    for msg in reversed(req["payload"]["messages"]):
        content = msg.get("content")
        if msg.get("role") == "tool":
            return json.loads(content)["token"]
        if isinstance(content, list):
            for block in content:
                if block.get("type") == "tool_result":
                    return json.loads(block["content"])["token"]
    raise AssertionError("no preview in history")


class TokenAwareHTTP(FakeHTTP):
    """Like FakeHTTP, but a response can be a callable that sees the request (to echo the token back)."""

    def __call__(self, url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        self.requests.append({"url": url, "headers": headers, "payload": json.loads(json.dumps(payload))})
        nxt = self.responses.pop(0)
        return nxt(self.requests[-1]) if callable(nxt) else nxt


@pytest.fixture
def events() -> list[tuple[str, Any]]:
    return []


def loop_for(provider: Any, airlock: Any, events: list[tuple[str, Any]], **kw: Any) -> AgentLoop:
    return AgentLoop(
        provider, ToolDispatcher(airlock), system="be careful", on_event=lambda k, d: events.append((k, d)), **kw
    )


# ----------------------------------------------------------------------------- Groq / OpenAI-compatible


def test_groq_full_preview_commit_cycle(monkeypatch, airlock, world, events):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test")
    http = TokenAwareHTTP(
        openai_tool_reply(("c1", "pay_invoice", {"invoice_id": "INV-1", "amount": 20})),
        lambda req: openai_tool_reply(("c2", "airlock_commit", {"token": token_from(req)})),
        openai_text("Paid INV-1."),
    )
    groq = make_provider("groq", "some-groq-model", transport=http)
    out = loop_for(groq, airlock, events).run("pay INV-1")

    assert out.stopped == "done" and out.text == "Paid INV-1." and out.steps == 3
    assert world.paid == [{"invoice_id": "INV-1", "amount": 20}]
    first = http.requests[0]
    assert first["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert first["headers"] == {"authorization": "Bearer gsk_test"}
    assert first["payload"]["model"] == "some-groq-model" and first["payload"]["tool_choice"] == "auto"
    assert first["payload"]["messages"][0] == {"role": "system", "content": "be careful"}
    names = {t["function"]["name"] for t in first["payload"]["tools"]}
    assert {"pay_invoice", "airlock_commit", "list_files"} <= names
    assert [r.status for r in out.results] == ["preview", "committed"]
    assert [k for k, _ in events].count("tool_call") == 2


def test_model_cannot_skip_the_preview(monkeypatch, airlock, world):
    monkeypatch.setenv("GROQ_API_KEY", "k")
    http = FakeHTTP(
        openai_tool_reply(("c1", "airlock_commit", {"token": "alk_made_up"})),
        openai_text("ok"),
    )
    out = AgentLoop(make_provider("groq", "m", transport=http), ToolDispatcher(airlock)).run("pay")
    assert out.results[0].is_error and world.paid == []


def test_loop_stops_at_max_steps(airlock, events):
    http = FakeHTTP(*[openai_tool_reply((f"c{i}", "list_files", {})) for i in range(3)])
    chat = OpenAICompatibleChat("m", base_url="http://localhost:1234/v1", transport=http)
    out = loop_for(chat, airlock, events, max_steps=3).run("loop forever")
    assert out.stopped == "max_steps" and len(out.results) == 3


def test_bad_tool_call_is_reported_not_raised(airlock, events):
    bad = {"choices": [{"message": {"tool_calls": [{"id": "x", "function": {"name": "", "arguments": "{"}}]}}]}
    http = FakeHTTP(bad, openai_text("sorry"))
    chat = OpenAICompatibleChat("m", base_url="http://localhost:1/v1", transport=http)
    out = loop_for(chat, airlock, events).run("go")
    assert out.results[0].is_error and out.text == "sorry"
    assert ("tool_call", P.ParsedCall("", "?", {})) in events


GROQ_TOOL_USE_FAILED = (
    '{"error":{"message":"tool call validation failed: parameters for tool read_file did not match schema: '
    'errors: [missing properties: \'path\']","type":"invalid_request_error","code":"tool_use_failed",'
    '"failed_generation":"<tool_call>\\n<function=read_file>\\n<Cat path=\\"contracts/acme.pdf\\n"}}'
)


def groq_400(body: str = GROQ_TOOL_USE_FAILED) -> ProviderError:
    url = "https://api.groq.com/openai/v1/chat/completions"
    return ProviderError(f"POST {url} -> HTTP 400: {body}", status=400)


def test_malformed_tool_call_is_fed_back_and_retried(airlock, world, events):
    http = FakeHTTP(groq_400(), openai_tool_reply(("c1", "list_files", {})), openai_text("3 files"))
    chat = OpenAICompatibleChat("m", base_url="http://localhost:1/v1", transport=http)
    out = loop_for(chat, airlock, events).run("look around")
    assert out.stopped == "done" and out.text == "3 files" and out.tool_call_errors == 1
    assert [r.status for r in out.results] == ["ok"]
    retry = http.requests[1]["payload"]["messages"][-1]
    assert retry["role"] == "user" and retry["content"].startswith("[toolairlock] The API rejected your last tool call")
    assert "missing properties: 'path'" in retry["content"]
    assert "failed_generation" not in retry["content"] and "<tool_call>" not in retry["content"]
    assert ("tool_call_error", P._tool_error_summary(groq_400())) in events


def test_repeated_malformed_tool_calls_end_cleanly(airlock, world, events):
    http = FakeHTTP(groq_400(), groq_400(), groq_400(), openai_text("never reached"))
    chat = OpenAICompatibleChat("m", base_url="http://localhost:1/v1", transport=http)
    out = loop_for(chat, airlock, events, max_tool_call_errors=2).run("go")
    assert out.stopped == "tool_call_errors" and out.tool_call_errors == 3 and out.results == []
    assert len(http.requests) == 3 and world.sent == [] and world.paid == []


def test_streak_resets_after_a_good_turn(airlock, events):
    http = FakeHTTP(
        groq_400(),
        openai_tool_reply(("c1", "list_files", {})),
        groq_400(),
        openai_text("done"),
    )
    chat = OpenAICompatibleChat("m", base_url="http://localhost:1/v1", transport=http)
    out = loop_for(chat, airlock, events, max_tool_call_errors=1).run("go")
    assert out.stopped == "done" and out.tool_call_errors == 2


def test_other_api_errors_raise_with_partial_result(airlock, events):
    http = FakeHTTP(openai_tool_reply(("c1", "list_files", {})), ProviderError("HTTP 401: bad key", status=401))
    chat = OpenAICompatibleChat("m", base_url="http://localhost:1/v1", transport=http)
    with pytest.raises(ProviderError) as ei:
        loop_for(chat, airlock, events).run("go")
    part = ei.value.partial
    assert part is not None and part.stopped == "error" and part.steps == 1
    assert [r.status for r in part.results] == ["ok"]


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (groq_400(), True),
        (ProviderError("HTTP 500: error parsing tool call: raw='{'", status=500), True),
        (ProviderError("HTTP 422: Invalid tool call arguments", status=422), True),
        (ProviderError("HTTP 400: context length exceeded", status=400), False),
        (ProviderError("HTTP 401: tool_use_failed", status=401), False),
        (ProviderError("timed out"), False),
    ],
)
def test_is_tool_call_error(exc, expected):
    assert P.is_tool_call_error(exc) is expected


def test_tool_error_summary_handles_plain_and_long_bodies():
    assert P._tool_error_summary(ProviderError("HTTP 500: error parsing tool call")) == (
        "HTTP 500: error parsing tool call"
    )
    long = ProviderError("POST u -> HTTP 400: " + '{"error": "tool_use_failed ' + "x" * 400 + '"}', status=400)
    out = P._tool_error_summary(long)
    assert out.endswith("...") and len(out) == 243
    plain = ProviderError('POST u -> HTTP 400: tool_use_failed, "failed_generation": "<evil>"', status=400)
    assert "<evil>" not in P._tool_error_summary(plain)


def test_retries_then_succeeds(monkeypatch):
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    http = FakeHTTP(ProviderError("busy", status=429), ProviderError("oops", status=503), openai_text("hi"))
    chat = OpenAICompatibleChat("m", base_url="https://api.example.com/v1", api_key="k", transport=http)
    assert chat.complete("", [{"role": "user", "content": "x"}], []).text == "hi"
    assert len(http.requests) == 3 and "tools" not in http.requests[0]["payload"]


def test_does_not_retry_auth_errors(monkeypatch):
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    http = FakeHTTP(ProviderError("bad key", status=401))
    chat = OpenAICompatibleChat("m", base_url="https://api.example.com/v1", transport=http)
    with pytest.raises(ProviderError, match="bad key"):
        chat.complete("", [], [])
    assert len(http.requests) == 1


def test_unexpected_shape_raises():
    chat = OpenAICompatibleChat("m", base_url="https://x.example/v1", transport=FakeHTTP({"error": "?"}))
    with pytest.raises(ProviderError, match="unexpected response"):
        chat.complete("", [], [])


# ----------------------------------------------------------------------------- Ollama


def test_ollama_native_object_arguments_and_tool_name(monkeypatch, airlock, world, events):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def commit(req: dict[str, Any]) -> dict[str, Any]:
        tool_msg = req["payload"]["messages"][-1]
        assert tool_msg["role"] == "tool" and tool_msg["tool_name"] == "send_email"
        tok = json.loads(tool_msg["content"])["token"]
        return {"message": {"role": "assistant", "content": "", "tool_calls": [_ollama_call("airlock_commit", tok)]}}

    http = TokenAwareHTTP(
        {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"function": {"name": "send_email", "arguments": EMAIL_ARGS}}],
            },
            "eval_count": 7,
        },
        commit,
        {"message": {"role": "assistant", "content": "Sent."}},
    )
    out = loop_for(OllamaChat("qwen-test", transport=http), airlock, events).run("email a")
    assert out.text == "Sent." and [m["to"] for m in world.sent] == ["a@x.example"]
    req = http.requests[0]
    assert req["url"] == "http://localhost:11434/api/chat" and req["headers"] == {}
    assert req["payload"]["stream"] is False and req["payload"]["options"] == {"temperature": 0.0}


EMAIL_ARGS = {"to": "a@x.example", "subject": "hi"}


def _ollama_call(name: str, token: str) -> dict[str, Any]:
    return {"function": {"name": name, "arguments": {"token": token}}}


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ("0.0.0.0:11434", "http://localhost:11434"),
        ("http://gpu-box.lan:11434/", "http://gpu-box.lan:11434"),
        ("https://ollama.example.com", "https://ollama.example.com"),
    ],
)
def test_ollama_host(monkeypatch, env, expected):
    monkeypatch.setenv("OLLAMA_HOST", env)
    assert P.ollama_host() == expected


def test_ollama_openai_endpoint(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "llama-test")
    monkeypatch.setenv("OLLAMA_HOST", "localhost:11434")
    http = FakeHTTP(openai_text("hi"))
    prov = make_provider("ollama-openai", transport=http)
    prov.complete("", [], [])
    assert http.requests[0]["url"] == "http://localhost:11434/v1/chat/completions"
    assert prov.name == "ollama-openai" and prov.model == "llama-test"


def test_ollama_bad_shape():
    with pytest.raises(ProviderError):
        OllamaChat("m", base_url="http://localhost:1", transport=FakeHTTP({"error": "model not found"})).complete(
            "", [], []
        )


# ----------------------------------------------------------------------------- Anthropic


def test_anthropic_tool_use_blocks(monkeypatch, airlock, world, events):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-test")

    def commit(req: dict[str, Any]) -> dict[str, Any]:
        return {
            "content": [
                {"type": "text", "text": "Committing."},
                {"type": "tool_use", "id": "t2", "name": "airlock_commit", "input": {"token": token_from(req)}},
            ]
        }

    http = TokenAwareHTTP(
        {"content": [{"type": "tool_use", "id": "t1", "name": "delete_file", "input": {"path": "a.txt"}}]},
        commit,
        {"content": [{"type": "text", "text": "Deleted a.txt."}], "usage": {"input_tokens": 3}},
    )
    out = loop_for(make_provider("anthropic", transport=http), airlock, events).run("delete a.txt")
    assert out.text == "Deleted a.txt." and "a.txt" not in world.files
    req = http.requests[0]
    assert req["url"] == "https://api.anthropic.com/v1/messages"
    assert req["headers"]["x-api-key"] == "sk-ant-test" and "anthropic-version" in req["headers"]
    assert req["payload"]["system"] == "be careful" and "temperature" not in req["payload"]
    assert {t["name"] for t in req["payload"]["tools"]} >= {"delete_file", "airlock_commit"}
    assert http.requests[1]["payload"]["messages"][-1]["content"][0]["type"] == "tool_result"
    assert ("model_text", "Committing.") in events


def test_anthropic_bad_shape():
    chat = AnthropicChat("m", api_key="k", transport=FakeHTTP({"type": "error"}))
    with pytest.raises(ProviderError):
        chat.complete("", [], [])
    assert chat.tool_messages([]) == []


# ----------------------------------------------------------------------------- factory and config


@pytest.mark.parametrize("name", ["groq", "openai", "anthropic", "ollama"])
def test_missing_env_is_a_clear_error(monkeypatch, name):
    for var in ("GROQ_API_KEY", "GROQ_MODEL", "OPENAI_API_KEY", "OPENAI_MODEL", "ANTHROPIC_API_KEY", "OLLAMA_MODEL"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(ProviderError, match="set "):
        make_provider(name)


def test_openai_provider_honours_base_url(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://gateway.example.com/v1/")
    http = FakeHTTP(openai_text("ok"))
    prov = make_provider("openai", "gpt-test", transport=http)
    prov.complete("", [], [])
    assert http.requests[0]["url"] == "https://gateway.example.com/v1/chat/completions"
    assert "temperature" not in http.requests[0]["payload"]
    assert "gateway.example.com" in repr(prov)


def test_unknown_provider_and_bad_urls():
    with pytest.raises(ProviderError, match="unknown provider"):
        make_provider("mystery")
    with pytest.raises(ProviderError, match="http"):
        OpenAICompatibleChat("m", base_url="file:///etc/passwd")
    with pytest.raises(ProviderError, match="no model"):
        OpenAICompatibleChat("", base_url="https://x.example")


def test_warns_on_key_over_plain_http(caplog):
    OpenAICompatibleChat("m", base_url="http://gpu-box.lan:8000/v1", api_key="k")
    assert "plain http" in caplog.text


# ----------------------------------------------------------------------------- real HTTP on loopback


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if self.path.endswith("/boom"):
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"server exploded")
            return
        if self.path.endswith("/html"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>")
            return
        out = json.dumps(
            {
                "echo": body,
                "auth": self.headers.get("authorization"),
                "ua": self.headers.get("user-agent"),
                "accept": self.headers.get("accept"),
            }
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a: Any) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_urllib_transport_round_trip(server):
    out = P.urllib_transport(server + "/ok", {"authorization": "Bearer x"}, {"a": 1}, 5)
    assert out == {"echo": {"a": 1}, "auth": "Bearer x", "ua": USER_AGENT, "accept": "application/json"}


def test_user_agent_is_never_python_urllib(server):
    """Groq's Cloudflare front answers Python-urllib with HTTP 403 'error code: 1010'."""
    assert USER_AGENT.startswith(f"toolairlock/{__version__}")
    out = P.urllib_transport(server + "/ok", {}, {}, 5)
    assert "urllib" not in out["ua"].lower()


def test_caller_can_override_user_agent(server):
    out = P.urllib_transport(server + "/ok", {"User-Agent": "my-app/2.0"}, {}, 5)
    assert out["ua"] == "my-app/2.0"


def test_urllib_transport_errors(server):
    with pytest.raises(ProviderError) as info:
        P.urllib_transport(server + "/boom", {}, {}, 5)
    assert info.value.status == 500 and "server exploded" in str(info.value)
    with pytest.raises(ProviderError, match="non-JSON"):
        P.urllib_transport(server + "/html", {}, {}, 5)
    with pytest.raises(ProviderError, match="failed"):
        P.urllib_transport("http://127.0.0.1:1/none", {}, {}, 2)


def test_installed_version_matches_package():
    from importlib.metadata import version

    assert version("toolairlock") == __version__
