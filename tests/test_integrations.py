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
