"""Support desk agent, governed.

Same job as ../support_desk_before/app.py. The differences are all thin:
- model calls go through the central gateway with this app's own key and tags (governance/llm.py)
- PII is masked before prompts leave and replies are checked (governance/pii_guard.py)
- refunds and emails need a human approval, run at most once, count against limits and are
  written to a hash-chained audit log (governance/action_guard.py, which is toolairlock)
- the system prompt is versioned (prompts/system.yaml) and evals run in CI (evals/)
"""

from __future__ import annotations

from pathlib import Path

import yaml
from governance.action_guard import Effect, airlock
from governance.llm import chat, reply_text

from toolairlock import Limit
from toolairlock.adapters import ToolDispatcher, tool_definitions

SYSTEM = yaml.safe_load((Path(__file__).parent / "prompts" / "system.yaml").read_text(encoding="utf-8"))["text"]

airlock.budget.limits.append(Limit("refunds", match="issue_refund", max_cost=200.0, per_seconds=86_400))


@airlock.tool
def search_orders(email: str) -> list[dict]:
    """Find a customer's orders by email."""
    return [{"order_id": "A-1001", "email": email, "total": 42.0, "status": "delivered"}]


@airlock.tool(
    effect=Effect.EXTERNAL,
    cost=lambda a: a["amount"],
    preview=lambda order_id, amount: f"Refund {amount:.2f} on order {order_id}",
)
def issue_refund(order_id: str, amount: float) -> dict:
    """Refund an order."""
    return {"order_id": order_id, "refunded": amount}


@airlock.tool(effect=Effect.EXTERNAL, preview=lambda to, subject, body: f"Email {to}: {subject}")
def send_email(to: str, subject: str, body: str) -> dict:
    """Email the customer."""
    return {"sent_to": to}


dispatcher = ToolDispatcher(airlock, actor="support-desk", auto_commit=True)


def handle(ticket: str) -> str:
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": ticket}]
    tools = tool_definitions(airlock, two_step=False)
    for _ in range(6):
        resp = chat(messages, use_case="refund", tools=tools)
        msg = resp.choices[0].message
        if not msg.tool_calls:
            return reply_text(resp)
        messages.append(msg.model_dump())
        for result in dispatcher.handle_all(msg.tool_calls):  # previews, approvals, limits, audit
            messages.append(result.as_openai_message())
    return "gave up"


if __name__ == "__main__":
    print(handle("Hi, I'm Mansi (mansi@example.com). Order A-1001 arrived broken, please refund me."))
