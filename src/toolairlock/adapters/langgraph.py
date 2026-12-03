"""LangGraph integration: human approval through ``interrupt()``.

``langgraph`` is optional and imported lazily. Typical use::

    airlock = Airlock(mode="live", approvers=[interrupt_approver("manager")])
    tools_node = guarded_tool_node(airlock, actor="planner")
    graph.add_node("tools", tools_node)

When a call needs approval the node pauses with an interrupt payload of type
``toolairlock_approval``. Resume the graph with ``Command(resume=True)`` or
``Command(resume={"approved": False, "approver": "asha", "reason": "wrong vendor"})``.
LangGraph re-runs the node on resume; the airlock's idempotency store makes that safe.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Optional

from ..guard import Airlock
from ..types import ApprovalDecision, ApprovalRequest
from .tool_calling import ToolDispatcher, ToolResult


def _default_interrupt() -> Callable[[Any], Any]:
    try:
        from langgraph.types import interrupt
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("install the extra: pip install 'toolairlock[langgraph]'") from exc
    return interrupt


def _interrupt_types() -> tuple[type[BaseException], ...]:
    """LangGraph pauses a graph by raising; those exceptions must reach the runtime."""
    try:
        from langgraph.errors import GraphBubbleUp
    except ImportError:
        return ()
    return (GraphBubbleUp,)


def interrupt_approver(name: str = "human", interrupt_fn: Optional[Callable[[Any], Any]] = None):
    """An approver that pauses the graph and waits for a human to resume it."""

    def approver(request: ApprovalRequest) -> ApprovalDecision:
        fn = interrupt_fn or _default_interrupt()
        answer = fn(
            {
                "type": "toolairlock_approval",
                "approver": name,
                "tool": request.tool,
                "effect": request.effect.value,
                "args": request.args,
                "preview": request.preview,
                "actor": request.actor,
                "required_approvals": request.required,
                "already_approved_by": list(request.already_approved_by),
            }
        )
        if isinstance(answer, dict):
            return ApprovalDecision(
                bool(answer.get("approved")), str(answer.get("approver") or name), answer.get("reason")
            )
        return ApprovalDecision(bool(answer), name)

    return approver


def guarded_tool_node(airlock: Airlock, *, actor: str = "agent", messages_key: str = "messages"):
    """A LangGraph node that runs the last AI message's tool calls through the airlock.

    Returns ``{"messages": [ToolMessage, ...]}``. Requires ``langchain-core``.
    """
    dispatcher = ToolDispatcher(airlock, actor=actor, auto_commit=True, passthrough=_interrupt_types())

    def _to_message(result: ToolResult) -> Any:
        try:
            from langchain_core.messages import ToolMessage
        except ImportError as exc:  # pragma: no cover
            raise ImportError("install the extra: pip install 'toolairlock[langgraph]'") from exc
        return ToolMessage(
            content=result.content,
            tool_call_id=result.call_id,
            name=result.name,
            status="error" if result.is_error else "success",
        )

    def node(state: Any) -> dict[str, Any]:
        msgs = state[messages_key] if isinstance(state, dict) else getattr(state, messages_key)
        last = msgs[-1]
        calls = getattr(last, "tool_calls", None) or (last.get("tool_calls") if isinstance(last, dict) else None) or []
        return {messages_key: [_to_message(r) for r in dispatcher.handle_all(list(calls))]}

    return node
