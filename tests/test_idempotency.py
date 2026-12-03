from __future__ import annotations

import threading
import time

import pytest

from toolairlock import AutoApprove, MemoryStore, SQLiteStore
from toolairlock import errors as E
from toolairlock.guard import derive_key
from toolairlock.store import PendingCall


def test_retry_with_same_args_replays_instead_of_resending(airlock, world, audit):
    first = airlock.call("send_email", {"to": "a@example.com", "subject": "Invoice"})
    second = airlock.call("send_email", {"to": "a@example.com", "subject": "Invoice"})
    assert len(world.sent) == 1
    assert second.replayed and second.value == first.value
    assert len(audit.events("replay")) == 1


def test_explicit_idempotency_key_allows_intentional_repeat(airlock, world):
    airlock.call("send_email", {"to": "a@example.com", "subject": "Ping"}, idempotency_key="ping-1")
    airlock.call("send_email", {"to": "a@example.com", "subject": "Ping"}, idempotency_key="ping-2")
    airlock.call("send_email", {"to": "a@example.com", "subject": "Ping"}, idempotency_key="ping-2")
    assert len(world.sent) == 2


def test_idempotent_tools_skip_the_store(make, world):
    a = make()
    runs = []
    a.register(lambda name: runs.append(name) or "ok", name="upsert", effect="write", idempotent=True)
    a.call("upsert", {"name": "x"})
    a.call("upsert", {"name": "x"})
    assert runs == ["x", "x"]


def test_key_derivation_is_order_independent():
    assert derive_key("t", {"a": 1, "b": 2}) == derive_key("t", {"b": 2, "a": 1})
    assert derive_key("t", {"a": 1}) != derive_key("u", {"a": 1})
    assert derive_key("t", {"a": 1}, "k") != derive_key("t", {"a": 1})


def test_in_flight_duplicate_is_blocked(make, world):
    started, release = threading.Event(), threading.Event()
    a = make(approvers=[AutoApprove("ops")])

    def slow_send(to: str) -> str:
        started.set()
        release.wait(2)
        return "sent"

    a.register(slow_send, name="slow_send", effect="external")
    results: list = []
    t = threading.Thread(target=lambda: results.append(a.call("slow_send", {"to": "x"})))
    t.start()
    started.wait(2)
    with pytest.raises(E.DuplicateInFlight):
        a.call("slow_send", {"to": "x"})
    release.set()
    t.join()
    assert results[0].value == "sent"


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_store_contract(kind, tmp_path):
    store = MemoryStore() if kind == "memory" else SQLiteStore(tmp_path / "s.db")
    call = PendingCall("tok", "t", {"a": 1}, "agent", "k", 0.0, 10.0, {"s": 1})
    store.put_preview(call)
    got = store.get_preview("tok")
    assert got is not None and got.args == {"a": 1} and not got.used
    got.approvals.append({"approver": "x", "approved": True})
    store.update_preview(got)
    assert store.get_preview("tok").approvals[0]["approver"] == "x"
    assert store.consume_preview("tok") is True
    assert store.consume_preview("tok") is False
    assert store.consume_preview("missing") is False
    assert store.get_preview("missing") is None
    assert store.claim("k").state == "claimed"
    assert store.claim("k").state == "in_flight"
    store.complete("k", {"ok": True})
    c = store.claim("k")
    assert c.state == "done" and c.result == {"ok": True}
    store.release("k")
    assert store.claim("k").state == "claimed"
    getattr(store, "close", lambda: None)()


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_store_ttl(kind, tmp_path):
    store = MemoryStore(idempotency_ttl=0.01) if kind == "memory" else SQLiteStore(tmp_path / "s.db", 0.01)
    store.claim("k")
    store.complete("k", 1)
    time.sleep(0.03)
    assert store.claim("k").state == "claimed"
    getattr(store, "close", lambda: None)()


def test_sqlite_store_survives_restart(tmp_path, world, make):
    db = tmp_path / "airlock.db"
    a1 = make(store=SQLiteStore(db))
    a1.call("send_email", {"to": "a@example.com", "subject": "once"})
    p = a1.preview("delete_file", {"path": "a.txt"})
    a1.store.close()  # simulate crash/restart

    a2 = make(store=SQLiteStore(db), approvers=[AutoApprove("ops")])
    assert a2.call("send_email", {"to": "a@example.com", "subject": "once"}).replayed
    a2.commit(p.token)
    assert len(world.sent) == 1 and "a.txt" not in world.files
    a2.store.close()


def test_sqlite_claim_rolls_back_on_error(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "s.db")
    conn = store._conn()

    class Boom:
        def __getattr__(self, name):
            return getattr(conn, name)

        def execute(self, sql, *a):
            if sql.startswith("SELECT"):
                raise RuntimeError("disk")
            return conn.execute(sql, *a)

    monkeypatch.setattr(store, "_conn", lambda: Boom())
    with pytest.raises(RuntimeError):
        store.claim("k")
    monkeypatch.undo()
    with store:
        assert store.claim("k").state == "claimed"


def test_duplicate_is_flagged_at_preview_and_replays_without_bothering_approvers(make, world, audit):
    asked: list[str] = []

    def approver(req):
        asked.append(req.tool)
        return True

    from toolairlock import CallbackApprover

    a = make(approvers=[CallbackApprover(approver, "ops")])
    a.call("send_email", {"to": "a@example.com", "subject": "s"})
    p = a.preview("send_email", {"to": "a@example.com", "subject": "s"})
    assert p.already_done and p.to_dict()["already_done"] is True
    r = a.commit(p.token)
    assert r.replayed and asked == ["send_email"] and len(world.sent) == 1
    with pytest.raises(E.TokenAlreadyUsed):
        a.commit(p.token)


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_peek(kind, tmp_path):
    store = MemoryStore(idempotency_ttl=60) if kind == "memory" else SQLiteStore(tmp_path / "p.db", 60)
    assert store.peek("k") is None
    store.claim("k")
    assert store.peek("k").state == "in_flight"
    store.complete("k", [1])
    assert store.peek("k").result == [1]
    getattr(store, "close", lambda: None)()
