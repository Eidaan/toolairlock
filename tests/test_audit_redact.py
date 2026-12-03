from __future__ import annotations

import json

from toolairlock import JSONLAuditLog, MemoryAuditLog, Redactor, verify_chain
from toolairlock.__main__ import main as cli
from toolairlock.audit import token_ref, verify_records


def test_memory_chain_verifies_and_detects_edits(airlock, audit):
    airlock.call("send_email", {"to": "a@example.com", "subject": "s"})
    assert verify_records(audit.records).ok
    tampered = [dict(r) for r in audit.records]
    tampered[1]["approver"] = "mallory"
    rep = verify_records(tampered)
    assert not rep.ok and rep.broken_at == 2 and "edited" in rep.reason
    removed = audit.records[:1] + audit.records[2:]
    assert "removed" in verify_records(removed).reason


def test_jsonl_log_resumes_chain_and_detects_tampering(tmp_path, make):
    path = tmp_path / "audit.jsonl"
    a = make(audit=JSONLAuditLog(path, fsync=True))
    a.call("delete_file", {"path": "a.txt"})
    b = make(audit=JSONLAuditLog(path))  # reopen: chain continues
    b.call("list_files")
    lines = path.read_text().splitlines()
    assert [json.loads(x)["seq"] for x in lines] == [1, 2, 3, 4]
    assert verify_chain(path).ok
    assert cli(["verify", str(path)]) == 0

    rec = json.loads(lines[2])
    rec["tool"] = "something_else"
    lines[2] = json.dumps(rec, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    rep = verify_chain(path)
    assert not rep.ok and rep.broken_at == 3
    assert cli(["verify", str(path)]) == 1

    path.write_text("not json\n")
    assert verify_chain(path).reason == "unparseable line"


def test_tokens_and_secrets_never_reach_the_log(airlock, audit):
    p = airlock.preview(
        "send_email",
        {
            "to": "boss@example.com",
            "subject": "keys",
            "body": "api_key=sk-abcdefghijklmnopqrstuvwx and call +91 98765 43210",
        },
    )
    airlock.commit(p.token)
    blob = json.dumps(audit.records)
    assert p.token not in blob and token_ref(p.token) in blob
    assert "sk-abcdefghijklmnop" not in blob and "boss@example.com" not in blob and "98765" not in blob


def test_redactor_layers():
    r = Redactor()
    out = r.redact(
        {
            "password": "hunter2",
            "user_api_key": "x",
            "headers": {"Authorization": "Bearer abc.def.ghi"},
            "note": "card 4111 1111 1111 1111, not a card 1234 5678 9012 3456, PAN ABCDE1234F, aadhaar 2345 6789 0124",
            "gh": "ghp_" + "a" * 36,
            "aws": "AKIAABCDEFGHIJKLMNOP",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "pk": "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
            "items": [1, 2.5, None, True, ("a@b.co",)],
            "obj": object(),
        }
    )
    assert out["password"] == out["user_api_key"] == out["headers"]["Authorization"] == "[REDACTED]"
    assert "[CARD]" in out["note"] and "1234 5678 9012 3456" in out["note"]  # fails Luhn and Verhoeff
    assert "[PAN]" in out["note"] and "[AADHAAR]" in out["note"]
    assert out["gh"] == out["aws"] == "[API_KEY]"
    assert out["jwt"] == "[JWT]" and out["pk"] == "[PRIVATE_KEY]"
    assert out["items"] == [1, 2.5, None, True, ["[EMAIL]"]]
    assert out["obj"].startswith("<object")


def test_redactor_options():
    assert Redactor(redact_pii=False).redact_text("mail a@b.com") == "mail a@b.com"
    assert Redactor(max_string=5).redact_text("abcdefghij") == "abcde...[+5 chars]"
    deep: dict = {}
    cur = deep
    for _ in range(30):
        cur["x"] = {}
        cur = cur["x"]
    assert "[DEPTH_LIMIT]" in json.dumps(Redactor().redact(deep))
    assert Redactor().redact_text("Bearer abcdefghijkl") == "Bearer [TOKEN]"


def test_memory_audit_filter():
    log = MemoryAuditLog()
    log.write({"event": "a"})
    log.write({"event": "b"})
    assert [r["event"] for r in log.events("b")] == ["b"]
    assert len(log.events()) == 2
