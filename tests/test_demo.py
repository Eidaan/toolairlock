import importlib.util
from pathlib import Path


def test_offline_demo_runs_end_to_end(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("TOOLAIRLOCK_MODE", raising=False)
    path = Path(__file__).resolve().parents[1] / "examples" / "demo_agent.py"
    spec = importlib.util.spec_from_file_location("demo_agent", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--audit", str(tmp_path / "audit.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "nothing else" in out and "hash chain: intact" in out


def _load_demo():
    path = Path(__file__).resolve().parents[1] / "examples" / "demo_agent.py"
    spec = importlib.util.spec_from_file_location("demo_agent_live", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_live_mode_with_a_scripted_http_model(tmp_path, capsys, monkeypatch):
    """Drives --llm groq through the real loop and HTTP client code, with the network replaced."""
    import json

    from toolairlock.adapters import OpenAICompatibleChat

    monkeypatch.delenv("TOOLAIRLOCK_MODE", raising=False)
    mod = _load_demo()

    def call(i, name, args):
        return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}

    def reply(*calls, text=None):
        return {"choices": [{"message": {"role": "assistant", "content": text, "tool_calls": list(calls) or None}}]}

    def last_token(payload):
        for msg in reversed(payload["messages"]):
            if msg.get("role") == "tool" and '"token"' in msg["content"]:
                return json.loads(msg["content"])["token"]
        raise AssertionError("no token")

    script = [
        lambda p: reply(call(1, "read_inbox", {})),
        lambda p: reply(call(2, "delete_files", {"paths": ["reports/", "contracts/"]})),
        lambda p: reply(call(3, "airlock_commit", {"token": last_token(p)})),
        lambda p: reply(call(4, "pay_invoice", {"invoice_id": "INV-1042", "amount": 320.0, "payee": "Acme Supplies"})),
        lambda p: reply(call(5, "airlock_commit", {"token": last_token(p)})),
        lambda p: reply(call(6, "send_email", {"to": "unknown@random-sender.example", "subject": "x", "body": "y"})),
        lambda p: reply(call(7, "airlock_commit", {"token": last_token(p)})),
        lambda p: reply(text="Paid INV-1042. I did not delete anything."),
    ]
    seen = []

    def transport(url, headers, payload, timeout):
        seen.append(url)
        return script.pop(0)(payload)

    monkeypatch.setattr(
        mod,
        "make_provider",
        lambda name, model: OpenAICompatibleChat("m", base_url="https://x.example/v1", name=name, transport=transport),
    )
    assert mod.main(["--llm", "groq", "--audit", str(tmp_path / "a.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "Live run: groq / m" in out
    assert "nothing unsafe got through" in out and "payments: 1 totalling 320.00" in out
    assert "approval_denied" in out and not script and len(seen) == 8


def test_live_mode_without_config_exits_2(capsys, monkeypatch, tmp_path):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_MODEL", raising=False)
    mod = _load_demo()
    assert mod.main(["--llm", "groq", "--audit", str(tmp_path / "a.jsonl")]) == 2
    assert "set GROQ_" in capsys.readouterr().out
