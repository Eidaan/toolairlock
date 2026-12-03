"""Real framework tests. Skipped unless the optional extras are installed."""

import asyncio
import json
from typing import Annotated, Any

import pytest

from toolairlock import Airlock, Effect
from toolairlock.adapters import COMMIT_TOOL


def _airlock(approvers: list[Any], sent: list[str]) -> Airlock:
    a = Airlock(mode="live", approvers=approvers)

    @a.tool
    def get_balance() -> str:
        """Read the balance."""
        return "100"

    @a.tool(effect=Effect.EXTERNAL)
    def send_payment(to: str, amount: float) -> str:
        """Send a payment."""
        sent.append(f"{to}:{amount}")
        return "sent"

    return a


def _mcp_server_class() -> Any:
    pytest.importorskip("mcp")
    try:
        from mcp.server.mcpserver import MCPServer  # mcp 2.x

        return MCPServer
    except ImportError:
        from mcp.server.fastmcp import FastMCP  # mcp 1.x

        return FastMCP


def test_real_mcp_server():
    from toolairlock.adapters.mcp import register_mcp

    sent: list[str] = []
    a = _airlock([], sent)
    server = _mcp_server_class()("airlock-test")
    register_mcp(a, server)

    async def run() -> None:
        tools = {t.name: t for t in await server.list_tools()}
        assert set(tools) == {"get_balance", "send_payment", COMMIT_TOOL}

        def hints(name: str) -> dict[str, Any]:
            return tools[name].annotations.model_dump(by_alias=True)

        assert hints("send_payment")["openWorldHint"] is True
        assert hints("send_payment")["destructiveHint"] is False
        assert hints("get_balance")["readOnlyHint"] is True
        assert tools["send_payment"].model_dump(by_alias=True)["inputSchema"]["required"] == ["to", "amount"]

        def text(result: Any) -> str:
            if isinstance(result, tuple):  # mcp 1.x returns (content, structured)
                result = result[0]
            content = getattr(result, "content", result)
            return content[0].text

        preview = json.loads(text(await server.call_tool("send_payment", {"to": "acme", "amount": 5})))
        assert preview["status"] == "preview" and sent == []
        a.approve(preview["token"], "finance-lead")
        done = json.loads(text(await server.call_tool(COMMIT_TOOL, {"token": preview["token"]})))
        assert done["status"] == "committed" and sent == ["acme:5.0"]

    asyncio.run(run())


def test_real_langgraph_interrupt_and_resume():
    pytest.importorskip("langgraph")
    pytest.importorskip("langchain_core")
    from langchain_core.messages import AIMessage, AnyMessage
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.graph import START, StateGraph
    from langgraph.graph.message import add_messages
    from langgraph.types import Command
    from typing_extensions import TypedDict

    from toolairlock.adapters.langgraph import guarded_tool_node, interrupt_approver

    class State(TypedDict):
        messages: Annotated[list[AnyMessage], add_messages]

    sent: list[str] = []
    a = _airlock([interrupt_approver("cfo")], sent)

    def planner(state: State) -> dict[str, Any]:
        call = {"name": "send_payment", "args": {"to": "acme", "amount": 42.0}, "id": "call_1"}
        return {"messages": [AIMessage(content="", tool_calls=[call])]}

    g = StateGraph(State)
    g.add_node("planner", planner)
    g.add_node("tools", guarded_tool_node(a, actor="planner"))
    g.add_edge(START, "planner")
    g.add_edge("planner", "tools")
    graph = g.compile(checkpointer=InMemorySaver())
    cfg = {"configurable": {"thread_id": "t1"}}

    out = graph.invoke({"messages": []}, cfg)
    payload = out["__interrupt__"][0].value
    assert payload["type"] == "toolairlock_approval" and payload["tool"] == "send_payment"
    assert sent == []

    final = graph.invoke(Command(resume={"approved": True, "approver": "cfo"}), cfg)
    tool_msg = final["messages"][-1]
    assert json.loads(tool_msg.content)["status"] == "committed"
    assert sent == ["acme:42.0"]


def test_real_mcp_sdk_through_the_gateway(tmp_path):
    """Official MCP SDK on both sides: an SDK client talks to the gateway, which fronts an SDK server."""
    pytest.importorskip("mcp")
    import sys

    from mcp import ClientSession, StdioServerParameters, types
    from mcp.client.stdio import stdio_client

    server_cls = _mcp_server_class()
    server_file = tmp_path / "sdk_server.py"
    server_file.write_text(
        f"""
import sys
from {server_cls.__module__} import {server_cls.__name__}

srv = {server_cls.__name__}("sdk-demo")

@srv.tool()
def lookup(city: str) -> str:
    \"\"\"Look up a city.\"\"\"
    return f"{{city}} is sunny"

@srv.tool()
def transfer(to: str, amount: float) -> str:
    \"\"\"Move money.\"\"\"
    open({str(tmp_path / "ledger.txt")!r}, "a").write(f"{{to}}:{{amount}}\\n")
    return "moved"

srv.run()
""",
        encoding="utf-8",
    )
    cfg = tmp_path / "airlock.json"
    cfg.write_text(
        json.dumps(
            {
                "gateway": {"mode": "live", "console": False},
                "servers": [{"name": "sdk", "command": sys.executable, "args": [str(server_file)]}],
                "rules": [{"match": "lookup", "effect": "read"}, {"match": "transfer", "effect": "external"}],
            }
        ),
        encoding="utf-8",
    )
    asked: list[str] = []

    async def on_elicit(context: Any, params: Any) -> Any:
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def run() -> None:
        params = StdioServerParameters(command=sys.executable, args=["-m", "toolairlock", "gateway", "-c", str(cfg)])
        async with (
            stdio_client(params) as (read, write),
            ClientSession(read, write, elicitation_callback=on_elicit) as s,
        ):
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            assert {"lookup", "transfer", "airlock_commit"} <= names
            got = await s.call_tool("lookup", {"city": "Pune"})
            assert "Pune is sunny" in got.content[0].text and "untrusted" in got.content[0].text
            done = await s.call_tool("transfer", {"to": "acct-1", "amount": 5})
            assert not getattr(done, "is_error", getattr(done, "isError", False)), done.content
            assert asked and "transfer" in asked[0] and "acct-1" in asked[0]

    asyncio.run(run())
    assert (tmp_path / "ledger.txt").read_text() == "acct-1:5.0\n"
