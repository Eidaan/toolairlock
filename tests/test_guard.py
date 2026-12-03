from __future__ import annotations

import asyncio

import pytest

from toolairlock import Airlock, ApprovalDecision, ApprovalMode
from toolairlock import errors as E
from toolairlock.types import Effect, Mode


def test_read_tool_runs_directly_and_is_audited(airlock, audit):
    assert airlock.call("list_files").value == ["a.txt", "b.txt", "report.pdf"]
    assert [r["event"] for r in audit.records] == ["read"]


def test_preview_runs_nothing_and_commit_runs_once(airlock, world, audit):
    p = airlock.preview("delete_file", {"path": "a.txt"})
    assert p.summary == {"will_delete": "a.txt", "exists": True}
    assert p.approval is ApprovalMode.HUMAN
    assert "a.txt" in world.files
    r = airlock.commit(p.token)
    assert r.value == "deleted a.txt" and r.approvers == ("alice",)
    assert "a.txt" not in world.files
    with pytest.raises(E.TokenAlreadyUsed):
        airlock.commit(p.token)
    assert [x["event"] for x in audit.records] == ["preview", "approve", "commit"]


def test_default_summary_when_tool_has_no_preview_fn(airlock):
    p = airlock.preview(
        "send_email", {"to": "x@example.com", "subject": "hi", "body": "key sk-live-abcdefghijklmnop12"}
    )
    # reviewers must see the recipient; secrets stay hidden
    assert p.summary == {
        "would_call": "send_email",
        "with": {"to": "x@example.com", "subject": "hi", "body": "key [API_KEY]"},
    }
    rec = airlock.audit.events("preview")[-1]
    assert rec["args"]["to"] == "[EMAIL]" and "sk-live" not in str(rec)
    assert p.to_dict()["tool"] == "send_email"


def test_args_are_frozen_at_preview(airlock, world):
    p = airlock.preview("send_email", {"to": "a@example.com", "subject": "s"})
    airlock.store.get_preview(p.token).args["to"] = "evil@example.com"  # a copy, not the stored record
    airlock.commit(p.token)
    assert world.sent[0]["to"] == "a@example.com"


def test_invalid_and_expired_tokens(airlock, clock):
    with pytest.raises(E.InvalidToken):
        airlock.commit("alk_nope")
    p = airlock.preview("send_email", {"to": "a@example.com", "subject": "s"}, ttl=10)
    clock.advance(11)
    with pytest.raises(E.TokenExpired):
        airlock.commit(p.token)


def test_default_mode_is_dry_run(world, audit, clock, make):
    assert Airlock().mode is Mode.DRY_RUN
    a = make(mode=Mode.DRY_RUN)
    p = a.preview("delete_file", {"path": "a.txt"})
    with pytest.raises(E.DryRunBlocked) as ei:
        a.commit(p.token)
    assert ei.value.details["preview"]["will_delete"] == "a.txt"
    assert "a.txt" in world.files
    assert a.call("list_files").value  # reads still work


def test_env_can_only_tighten(make, monkeypatch):
    a = make(mode="live")
    monkeypatch.setenv("TOOLAIRLOCK_MODE", "read_only")
    assert a.mode is Mode.READ_ONLY
    with pytest.raises(E.KillSwitchEngaged):
        a.preview("delete_file", {"path": "a.txt"})
    monkeypatch.setenv("TOOLAIRLOCK_MODE", "live")
    b = make(mode="dry_run")
    assert b.mode is Mode.DRY_RUN
    monkeypatch.setenv("TOOLAIRLOCK_MODE", "bogus")
    assert b.mode is Mode.READ_ONLY


def test_kill_switch_blocks_pending_commits(airlock, world, audit):
    p = airlock.preview("delete_file", {"path": "a.txt"})
    airlock.engage_kill_switch("incident 42")
    with pytest.raises(E.KillSwitchEngaged, match="incident 42"):
        airlock.commit(p.token)
    assert "a.txt" in world.files
    assert airlock.call("list_files").value
    airlock.release_kill_switch()
    airlock.commit(p.token)
    assert "a.txt" not in world.files
    states = [r.get("state") for r in audit.events("kill_switch")]
    assert states == ["engaged", "released"]


def test_invalid_arguments_and_unknown_tool(airlock):
    with pytest.raises(E.InvalidArguments):
        airlock.preview("send_email", {"to": "a@example.com"})
    with pytest.raises(E.InvalidArguments):
        airlock.preview("send_email", {"to": "a", "subject": "b", "cc": "c"})
    with pytest.raises(E.InvalidArguments):
        airlock.call("list_files", "not a dict")  # type: ignore[arg-type]
    with pytest.raises(E.UnknownTool):
        airlock.call("format_disk")


def test_preview_of_read_tool_is_a_config_error(airlock):
    with pytest.raises(E.ConfigError):
        airlock.preview("list_files")


def test_duplicate_registration(airlock):
    with pytest.raises(E.ConfigError):
        airlock.register(lambda: None, name="list_files")


def test_failing_preview_fn(make):
    a = make()

    def boom(x: str) -> None:
        raise ValueError("nope")

    a.register(lambda x: x, name="t", effect=Effect.EXTERNAL, preview=boom)
    with pytest.raises(E.InvalidArguments, match="preview failed"):
        a.preview("t", {"x": "1"})


def test_decorated_function_routes_through_airlock(world, audit, clock):
    a = Airlock(mode="live", audit=audit, clock=clock, approvers=[lambda r: ApprovalDecision(True, "bob")])

    @a.tool(effect="external")
    def notify(channel: str, text: str) -> str:
        return f"{channel}:{text}"

    assert notify("ops", "hi") == "ops:hi"
    assert notify.__airlock_spec__.effect is Effect.EXTERNAL
    assert [r["event"] for r in audit.records] == ["preview", "approve", "commit"]


def test_tool_error_is_audited_and_reraised(airlock, world, audit):
    world.fail_next_send = True
    with pytest.raises(ConnectionError):
        airlock.call("send_email", {"to": "a@example.com", "subject": "s"})
    err = audit.events("error")[0]
    assert "smtp down" in err["error"]
    r = airlock.call("send_email", {"to": "a@example.com", "subject": "s"})
    assert not r.replayed and len(world.sent) == 1


def test_sync_call_of_async_tool_is_refused(make):
    a = make()

    async def fetch() -> str:
        return "x"

    async def push(x: str) -> str:
        return x

    a.register(fetch, name="fetch")
    a.register(push, name="push", effect="write")
    with pytest.raises(E.ConfigError):
        a.call("fetch")
    with pytest.raises(E.ConfigError):
        a.call("push", {"x": "1"})


def test_async_tools(make, audit):
    a = make()

    @a.tool
    async def fetch(url: str) -> str:
        await asyncio.sleep(0)
        return f"got {url}"

    @a.tool(effect="external")
    async def post(url: str) -> str:
        await asyncio.sleep(0)
        return f"posted {url}"

    async def run() -> None:
        assert await fetch("u") == "got u"
        assert await post("u") == "posted u"
        r = await a.acall("post", {"url": "u"})
        assert r.replayed
        assert (await a.acall("list_files")).value

    asyncio.run(run())


def test_async_tool_failure_releases_key(make):
    a = make()
    calls = {"n": 0}

    async def flaky(x: str) -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("first try fails")
        return "ok"

    async def bad_read() -> str:
        raise RuntimeError("read fails")

    a.register(flaky, name="flaky", effect="external")
    a.register(bad_read, name="bad_read")

    async def run() -> None:
        with pytest.raises(RuntimeError):
            await a.acall("flaky", {"x": "1"})
        assert (await a.acall("flaky", {"x": "1"})).value == "ok"
        with pytest.raises(RuntimeError):
            await a.acall("bad_read")

    asyncio.run(run())


def test_read_failure_refunds_budget(make):
    from toolairlock import Limit

    a = make(limits=[Limit("reads", match="boom", max_calls=1)])

    def boom() -> None:
        raise RuntimeError("x")

    a.register(boom, name="boom")
    for _ in range(3):
        with pytest.raises(RuntimeError):
            a.call("boom")


def test_tools_property_and_spec(airlock):
    assert set(airlock.tools) == {"list_files", "delete_file", "send_email", "pay_invoice", "create_draft"}
    assert airlock.spec("pay_invoice").estimate_cost({"amount": 12.5}) == 12.5
    assert airlock.spec("delete_file").needs_preview
