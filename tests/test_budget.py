from __future__ import annotations

import pytest

from toolairlock import Limit
from toolairlock import errors as E
from toolairlock.budget import BudgetLedger


def test_cost_cap_blocks_overspend(make, world, audit):
    a = make(limits=[Limit("payments", match="pay_*", max_cost=100)])
    a.call("pay_invoice", {"invoice_id": "A", "amount": 60})
    with pytest.raises(E.BudgetExceeded, match="cap is 100"):
        a.call("pay_invoice", {"invoice_id": "B", "amount": 50})
    a.call("pay_invoice", {"invoice_id": "C", "amount": 40})
    assert [p["invoice_id"] for p in world.paid] == ["A", "C"]
    assert any(r.get("code") == "budget_exceeded" for r in audit.events("blocked"))


def test_rate_limit_on_reads(make):
    a = make(limits=[Limit("reads", match="list_*", max_calls=2, per_seconds=60)])
    a.call("list_files")
    a.call("list_files")
    with pytest.raises(E.RateLimited):
        a.call("list_files")


def test_sliding_window_expires():
    now = [0.0]
    ledger = BudgetLedger([Limit("w", max_calls=1, per_seconds=10)], clock=lambda: now[0])
    ledger.reserve("x", 0)
    with pytest.raises(E.RateLimited):
        ledger.reserve("x", 0)
    now[0] = 11
    ledger.reserve("x", 0)
    assert ledger.usage("w") == (1, 0)


def test_failed_call_is_refunded(make, world):
    a = make(limits=[Limit("mail", match="send_email", max_calls=1)])
    world.fail_next_send = True
    with pytest.raises(ConnectionError):
        a.call("send_email", {"to": "a@example.com", "subject": "s"})
    a.call("send_email", {"to": "a@example.com", "subject": "s"})
    assert len(world.sent) == 1


def test_budget_block_releases_idempotency_claim(make, world):
    a = make(limits=[Limit("pay", match="pay_invoice", max_cost=5)])
    with pytest.raises(E.BudgetExceeded):
        a.call("pay_invoice", {"invoice_id": "A", "amount": 10})
    a.budget.limits[0] = Limit("pay", match="pay_invoice", max_cost=50)
    assert a.call("pay_invoice", {"invoice_id": "A", "amount": 10}).replayed is False


def test_limit_needs_a_cap():
    with pytest.raises(E.ConfigError):
        Limit("empty")


def test_replay_does_not_spend(make, world):
    a = make(limits=[Limit("mail", match="send_email", max_calls=1)])
    a.call("send_email", {"to": "a@example.com", "subject": "s"})
    assert a.call("send_email", {"to": "a@example.com", "subject": "s"}).replayed
