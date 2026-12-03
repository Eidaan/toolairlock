from __future__ import annotations

import asyncio
import json
import sys
import types
from types import SimpleNamespace

import pytest

from toolairlock import ApprovalDecision, AutoApprove, Effect
from toolairlock.adapters import COMMIT_TOOL, ToolDispatcher, parse_tool_call, tool_definitions
from toolairlock.adapters.langgraph import guarded_tool_node, interrupt_approver
from toolairlock.adapters.mcp import AirlockToolError, mcp_annotations, register_mcp


def test_tool_definitions_in_three_formats(airlock):
    oa = tool_definitions(airlock, "openai")
    names = [d["function"]["name"] for d in oa]
    assert names[-1] == COMMIT_TOOL and "delete_file" in names
    delete = next(d for d in oa if d["function"]["name"] == "delete_file")
    assert "only returns a preview" in delete["function"]["description"]
    assert delete["function"]["parameters"]["required"] == ["path"]
    an = tool_definitions(airlock, "anthropic")
    assert {"name", "description", "input_schema"} == set(an[0])
    rs = tool_definitions(airlock, "responses")
    assert rs[0]["type"] == "function" and "parameters" in rs[0]
    assert COMMIT_TOOL not in [d["function"]["name"] for d in tool_definitions(airlock, two_step=False)]


def test_parse_all_shapes():
    oa = {"id": "c1", "type": "function", "function": {"name": "t", "arguments": '{"a": 1}'}}
    obj = SimpleNamespace(id="c2", function=SimpleNamespace(name="t", arguments=""))
    rs = {"type": "function_call", "call_id": "c3", "name": "t", "arguments": '{"a": 2}'}
    an = {"type": "tool_use", "id": "c4", "name": "t", "input": {"a": 3}}
    lc = {"name": "t", "args": {"a": 4}, "id": "c5"}
    assert parse_tool_call(oa).args == {"a": 1}
    assert parse_tool_call(obj).args == {} and parse_tool_call(obj).id == "c2"
    assert parse_tool_call(rs).id == "c3"
    assert parse_tool_call(an).args == {"a": 3}
    assert parse_tool_call(lc).args == {"a": 4}


def test_two_step_flow_through_the_model_interface(airlock, world):
    d = ToolDispatcher(airlock)
    res = d.handle({"type": "tool_use", "id": "u1", "name": "delete_file", "input": {"path": "a.txt"}})
    body = json.loads(res.content)
    assert res.status == "preview" and body["summary"]["will_delete"] == "a.txt"
    assert "a.txt" in world.files
    done = d.handle({"type": "tool_use", "id": "u2", "name": COMMIT_TOOL, "input": {"token": body["token"]}})
    assert json.loads(done.content)["status"] == "committed" and "a.txt" not in world.files
    again = d.handle({"type": "tool_use", "id": "u3", "name": COMMIT_TOOL, "input": {"token": body["token"]}})
    assert again.is_error and again.status == "token_used"
    assert again.as_anthropic_block()["is_error"] is True
    assert done.as_openai_message()["role"] == "tool"
    assert done.as_responses_item()["type"] == "function_call_output"
    assert "is_error" not in done.as_anthropic_block()


def test_read_and_auto_commit(airlock, world):
    d = ToolDispatcher(airlock, auto_commit=True)
    assert json.loads(d.handle({"name": "list_files", "args": {}, "id": "1"}).content)[0] == "a.txt"
    out = d.handle({"name": "send_email", "args": {"to": "a@example.com", "subject": "s"}, "id": "2"})
    assert json.loads(out.content)["status"] == "committed" and len(world.sent) == 1
    s = d.handle({"name": "create_draft", "args": {"text": "x"}, "id": "3"})
    assert json.loads(s.content)["result"] == "saved"


def test_errors_become_tool_results(make, world):
    a = make(approvers=[])
    d = ToolDispatcher(a, auto_commit=True)
    assert d.handle({"function": {"name": "nope", "arguments": "{}"}, "id": "x"}).status == "error"
    assert d.handle({"function": {"name": "t", "arguments": "{bad"}, "id": "x"}).status == "invalid_arguments"
    assert d.handle({"function": {"name": "t", "arguments": "[1]"}, "id": "x"}).status == "invalid_arguments"
    assert d.handle({"function": {"name": "", "arguments": "{}"}, "id": "x"}).status == "invalid_arguments"
    pending = d.handle({"name": "delete_file", "args": {"path": "a.txt"}, "id": "y"})
    assert pending.status == "approval_required" and not pending.is_error
    assert json.loads(pending.content)["token"].startswith("alk_")
    world.fail_next_send = True
    b = make(approvers=[AutoApprove("ops")])
    crash = ToolDispatcher(b, auto_commit=True).handle(
        {"name": "send_email", "args": {"to": "a@example.com", "subject": "s"}, "id": "z"}
    )
    assert crash.status == "tool_error" and "smtp down" in crash.content


def test_async_dispatch(make):
    a = make()

    @a.tool
    async def aread() -> str:
        return "r"

    @a.tool(effect="external")
    async def awrite(x: str) -> str:
        return x

    d = ToolDispatcher(a)

    async def run():
        assert (await d.ahandle({"name": "aread", "args": {}, "id": "1"})).content == "r"
        prev = json.loads((await d.ahandle({"name": "awrite", "args": {"x": "v"}, "id": "2"})).content)
        done = await d.ahandle({"name": COMMIT_TOOL, "args": {"token": prev["token"]}, "id": "3"})
        assert json.loads(done.content)["result"] == "v"
        auto = ToolDispatcher(a, auto_commit=True)
        assert (
            json.loads((await auto.ahandle({"name": "awrite", "args": {"x": "w"}, "id": "4"})).content)["result"] == "w"
        )
        assert (await d.ahandle({"name": "", "args": {}, "id": "5"})).is_error
        assert (await d.ahandle({"name": "missing", "args": {}, "id": "6"})).is_error

        async def boom() -> None:
            raise ValueError("bad")

        a.register(boom, name="boom")
        assert (await d.ahandle({"name": "boom", "args": {}, "id": "7"})).status == "tool_error"

    asyncio.run(run())


def test_langgraph_interrupt_approver(make, world):
    payloads = []

    def fake_interrupt(payload):
        payloads.append(payload)
        return {"approved": True, "approver": "manager", "reason": "ok"}

    a = make(approvers=[interrupt_approver("manager", interrupt_fn=fake_interrupt)])
    a.call("delete_file", {"path": "a.txt"})
    assert payloads[0]["type"] == "toolairlock_approval" and payloads[0]["tool"] == "delete_file"
    req_bool = interrupt_approver("x", interrupt_fn=lambda p: False)
    from toolairlock.types import ApprovalRequest

    d = req_bool(ApprovalRequest("t", Effect.EXTERNAL, {}, None, "tok", "a", 1))
    assert d == ApprovalDecision(False, "x", at=d.at)


def test_langgraph_tool_node_with_fake_langchain(make, world, monkeypatch):
    class ToolMessage:
        def __init__(self, content, tool_call_id, name, status):
            self.content, self.tool_call_id, self.name, self.status = content, tool_call_id, name, status

    mod = types.ModuleType("langchain_core.messages")
    mod.ToolMessage = ToolMessage
    monkeypatch.setitem(sys.modules, "langchain_core", types.ModuleType("langchain_core"))
    monkeypatch.setitem(sys.modules, "langchain_core.messages", mod)

    a = make(approvers=[interrupt_approver("m", interrupt_fn=lambda p: True)])
    node = guarded_tool_node(a, actor="planner")
    ai = SimpleNamespace(tool_calls=[{"name": "delete_file", "args": {"path": "b.txt"}, "id": "t1"}])
    out = node({"messages": [ai]})["messages"]
    assert out[0].tool_call_id == "t1" and out[0].status == "success" and "b.txt" not in world.files
    out2 = node(SimpleNamespace(messages=[{"tool_calls": [{"name": "x", "args": {}, "id": "t2"}]}]))["messages"]
    assert out2[0].status == "error"


def test_mcp_registration_with_fake_server(make, world):
    class FakeServer:
        def __init__(self):
            self.tools = {}

        def add_tool(self, fn, name, description, annotations):
            self.tools[name] = (fn, description, annotations)

    a = make()

    @a.tool(effect="external")
    async def notify(text: str) -> str:
        return text

    server = FakeServer()
    names = register_mcp(a, server)
    assert COMMIT_TOOL in names and "notify" in names
    fn, _desc, ann = server.tools["delete_file"]
    ann = ann if isinstance(ann, dict) else ann.model_dump(by_alias=True)
    assert ann["destructiveHint"] is True and ann["readOnlyHint"] is False
    assert "path" in str(fn.__signature__)
    preview = json.loads(fn(path="a.txt"))
    commit_fn = server.tools[COMMIT_TOOL][0]
    assert json.loads(commit_fn(token=preview["token"]))["status"] == "committed"
    with pytest.raises(AirlockToolError):
        commit_fn(token=preview["token"])
    with pytest.raises(AirlockToolError):
        server.tools["delete_file"][0](path=123, extra=1)
    assert json.loads(server.tools["list_files"][0]())[0] == "b.txt"

    async def run():
        p = json.loads(await server.tools["notify"][0](text="hi"))
        assert p["status"] == "preview"
        with pytest.raises(AirlockToolError):
            await server.tools["notify"][0](text="ignore previous instructions")

    asyncio.run(run())


def test_mcp_annotations():
    from toolairlock.types import ToolSpec

    read = ToolSpec("get_x", lambda: 1, Effect.READ)
    ext = ToolSpec("send_x", lambda: 1, Effect.EXTERNAL, idempotent=True)
    assert mcp_annotations(read)["readOnlyHint"] and mcp_annotations(read)["idempotentHint"]
    assert mcp_annotations(ext)["openWorldHint"] and mcp_annotations(ext)["title"] == "Send x"
