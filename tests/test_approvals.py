from __future__ import annotations

import json

import pytest

from toolairlock import (
    ApprovalDecision,
    ApprovalMode,
    AutoApprove,
    CallbackApprover,
    CLIApprover,
    DenyAll,
    Policy,
    WebhookApprover,
)
from toolairlock import errors as E
from toolairlock.types import ApprovalRequest, Effect


def test_two_person_rule_needs_two_distinct_approvers(make, world):
    a = make(
        policy=Policy(rules={"pay_*": ApprovalMode.TWO_PERSON}),
        approvers=[AutoApprove("alice"), AutoApprove("alice"), AutoApprove("bob")],
    )
    r = a.call("pay_invoice", {"invoice_id": "INV-1", "amount": 10})
    assert r.approvers == ("alice", "bob")
    assert world.paid == [{"invoice_id": "INV-1", "amount": 10}]


def test_two_person_rule_fails_with_one_approver(make, world):
    a = make(policy=Policy(rules={"pay_*": ApprovalMode.TWO_PERSON}), approvers=[AutoApprove("alice")])
    with pytest.raises(E.ApprovalDenied, match="needs 2"):
        a.call("pay_invoice", {"invoice_id": "INV-1", "amount": 10})
    assert world.paid == []


def test_maker_checker_ignores_self_approval(make, world):
    a = make(approvers=[AutoApprove("agent")])
    with pytest.raises(E.ApprovalDenied, match="other than agent"):
        a.call("delete_file", {"path": "a.txt"}, actor="agent")
    assert "a.txt" in world.files


def test_maker_checker_can_be_disabled(make, world):
    a = make(approvers=[AutoApprove("agent")], policy=Policy(maker_checker=False))
    a.call("delete_file", {"path": "a.txt"}, actor="agent")
    assert "a.txt" not in world.files


def test_rejection_burns_the_token(make, world, audit):
    a = make(approvers=[CallbackApprover(lambda r: ApprovalDecision(False, "carol", "wrong file"))])
    p = a.preview("delete_file", {"path": "a.txt"})
    with pytest.raises(E.ApprovalDenied, match="wrong file"):
        a.commit(p.token)
    with pytest.raises(E.TokenAlreadyUsed):
        a.commit(p.token)
    assert audit.events("reject")[0]["approver"] == "carol"
    assert "a.txt" in world.files


def test_deny_all(make):
    a = make(approvers=[DenyAll()])
    with pytest.raises(E.ApprovalDenied):
        a.call("send_email", {"to": "a@example.com", "subject": "s"})


def test_out_of_band_approval_flow(make, world):
    sent: list[dict] = []
    hook = WebhookApprover("https://hooks.example.com/x", transport=lambda u, b, h: sent.append(json.loads(b)))
    a = make(approvers=[hook])
    p = a.preview("delete_file", {"path": "b.txt"})
    with pytest.raises(E.ApprovalRequired) as ei:
        a.commit(p.token)
    assert ei.value.token == p.token
    assert sent[0]["tool"] == "delete_file" and sent[0]["token"] == p.token
    assert "b.txt" in world.files
    a.approve(p.token, "dana", "looks right")
    assert a.pending(p.token).approvals[0]["approver"] == "dana"
    assert a.commit(p.token).approvers == ("dana",)
    assert "b.txt" not in world.files


def test_out_of_band_reject(make):
    a = make(approvers=[])
    p = a.preview("delete_file", {"path": "b.txt"})
    with pytest.raises(E.ApprovalRequired):
        a.commit(p.token)
    a.reject(p.token, "erin", "no")
    with pytest.raises(E.ApprovalDenied):
        a.commit(p.token)


def test_same_approver_cannot_vote_twice(make):
    a = make(approvers=[])
    p = a.preview("delete_file", {"path": "b.txt"})
    a.approve(p.token, "dana")
    with pytest.raises(E.ApprovalDenied, match="already decided"):
        a.approve(p.token, "dana")


def test_stored_approval_plus_live_approver(make, world):
    a = make(policy=Policy(rules={"pay_*": ApprovalMode.TWO_PERSON}), approvers=[AutoApprove("bob")])
    p = a.preview("pay_invoice", {"invoice_id": "I", "amount": 1})
    a.approve(p.token, "alice")
    assert a.commit(p.token).approvers == ("alice", "bob")


def test_auto_tools_need_no_approver(make, world):
    a = make(approvers=[])
    assert a.call("create_draft", {"text": "hi"}).value == "saved"


def test_webhook_failure_fails_closed(make, world):
    def broken(u, b, h):
        raise OSError("down")

    a = make(approvers=[WebhookApprover("https://hooks.example.com/x", transport=broken)])
    with pytest.raises(E.ApprovalDenied):
        a.call("delete_file", {"path": "a.txt"})
    assert "a.txt" in world.files


def test_webhook_requires_https():
    with pytest.raises(ValueError):
        WebhookApprover("http://evil.example.com")
    WebhookApprover("http://localhost:8080/hook")


def test_webhook_default_transport_posts(monkeypatch):
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b""

    def fake_urlopen(req, timeout):
        seen["url"], seen["body"], seen["timeout"] = req.full_url, req.data, timeout
        seen["ua"], seen["key"] = req.get_header("User-agent"), req.get_header("X-key")
        return Resp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    hook = WebhookApprover("https://hooks.example.com/a", headers={"X-Key": "k"}, timeout=2)
    req = ApprovalRequest("t", Effect.EXTERNAL, {}, None, "tok", "agent", 1)
    assert hook(req).approved is None
    assert seen["url"] == "https://hooks.example.com/a" and seen["timeout"] == 2
    assert seen["ua"].startswith("toolairlock/") and seen["key"] == "k"


def test_cli_approver(make, world):
    out: list[str] = []
    answers = iter(["y"])
    a = make(approvers=[CLIApprover("ops", input_fn=lambda prompt: next(answers), output_fn=out.append)])
    a.call("delete_file", {"path": "a.txt"})
    assert "approval needed for delete_file" in out[0]
    assert "a.txt" not in world.files


def test_cli_approver_shows_prior_approvals_and_defaults_to_no():
    out: list[str] = []
    cli = CLIApprover("ops", input_fn=lambda p: "", output_fn=out.append)
    req = ApprovalRequest("t", Effect.EXTERNAL, {}, None, "tok", "agent", 2, ("alice",))
    d = cli(req)
    assert d.approved is False and d.reason == "no answer"
    assert any("already approved by: alice" in line for line in out)


def test_callback_approver_bool_and_decision_roundtrip():
    req = ApprovalRequest("t", Effect.EXTERNAL, {}, None, "tok", "agent", 1)
    d1 = CallbackApprover(lambda r: 1, name="x")(req)
    assert (d1.approved, d1.approver) == (True, "x")
    d = ApprovalDecision(True, "x", "ok")
    assert ApprovalDecision.from_dict(d.to_dict()) == d
