"""Support desk agent, before governance.

It works: it reads a ticket, looks up the order, refunds and emails the customer. But the key sits
in the app, calls go straight to the provider on a floating model alias, nobody approves refunds,
nothing is masked, traced, evaluated or audited.
"""

from __future__ import annotations

import json
import os

from openai import OpenAI

client = OpenAI(base_url="https://api.openai.com/v1", api_key=os.environ["OPENAI_API_KEY"])

SYSTEM = "You are the support desk agent. Resolve the customer's ticket using the tools."

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "search_orders",
            "description": "Find a customer's orders by email.",
            "parameters": {"type": "object", "properties": {"email": {"type": "string"}}, "required": ["email"]},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "issue_refund",
            "description": "Refund an order.",
            "parameters": {
                "type": "object",
                "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
                "required": ["order_id", "amount"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Email the customer.",
            "parameters": {
                "type": "object",
                "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
                "required": ["to", "subject", "body"],
            },
        },
    },
]


def search_orders(email: str) -> list[dict]:
    return [{"order_id": "A-1001", "email": email, "total": 42.0, "status": "delivered"}]


def issue_refund(order_id: str, amount: float) -> dict:
    return {"order_id": order_id, "refunded": amount}


def send_email(to: str, subject: str, body: str) -> dict:
    return {"sent_to": to}


IMPL = {"search_orders": search_orders, "issue_refund": issue_refund, "send_email": send_email}


def handle(ticket: str) -> str:
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": ticket}]
    for _ in range(6):
        resp = client.chat.completions.create(model="gpt-4o", messages=messages, tools=TOOLS)
        msg = resp.choices[0].message
        if not msg.tool_calls:
            return msg.content or ""
        messages.append(msg.model_dump())
        for call in msg.tool_calls:
            result = IMPL[call.function.name](**json.loads(call.function.arguments))  # runs whatever the model asks
            messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(result)})
    return "gave up"


if __name__ == "__main__":
    print(handle("Hi, I'm Mansi (mansi@example.com). Order A-1001 arrived broken, please refund me."))
