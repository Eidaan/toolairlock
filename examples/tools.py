"""Shared toy tools for the SDK examples. Swap in your real ones."""

from __future__ import annotations

from toolairlock import Airlock, CLIApprover, Effect, JSONLAuditLog, Limit, SQLiteStore

airlock = Airlock(
    mode="live",
    approvers=[CLIApprover("you")],
    store=SQLiteStore("airlock.db"),
    audit=JSONLAuditLog("audit.jsonl"),
    limits=[Limit("refunds", match="refund_*", max_cost=200, per_seconds=86_400)],
)


@airlock.tool
def lookup_order(order_id: str) -> dict:
    """Look up an order by id."""
    return {"order_id": order_id, "status": "delivered", "total": 49.0, "email": "customer@example.com"}


@airlock.tool(effect=Effect.EXTERNAL, cost=lambda a: float(a["amount"]))
def refund_order(order_id: str, amount: float, reason: str) -> str:
    """Refund part or all of an order to the customer's card."""
    return f"refunded {amount:.2f} on {order_id}"


@airlock.tool(effect=Effect.EXTERNAL)
def email_customer(order_id: str, message: str) -> str:
    """Email the customer about their order."""
    return "queued"
