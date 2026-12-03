from __future__ import annotations

from typing import Any

import pytest

from toolairlock import Airlock, CallbackApprover, Effect, Limit, MemoryAuditLog, Mode


class Clock:
    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


class World:
    """Fake side effects, so tests can count what really happened."""

    def __init__(self) -> None:
        self.files = {"a.txt": "hello", "b.txt": "world", "report.pdf": "%PDF"}
        self.sent: list[dict[str, Any]] = []
        self.paid: list[dict[str, Any]] = []
        self.fail_next_send = False


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def audit() -> MemoryAuditLog:
    return MemoryAuditLog()


def build(world: World, audit: MemoryAuditLog, clock: Clock, **kw: Any) -> Airlock:
    kw.setdefault("mode", Mode.LIVE)
    kw.setdefault("approvers", [CallbackApprover(lambda r: True, name="alice")])
    airlock = Airlock(audit=audit, clock=clock, **kw)

    @airlock.tool
    def list_files() -> list[str]:
        """List files in the workspace."""
        return sorted(world.files)

    @airlock.tool(effect=Effect.DESTRUCTIVE, preview=lambda path: {"will_delete": path, "exists": path in world.files})
    def delete_file(path: str) -> str:
        """Delete one file."""
        del world.files[path]
        return f"deleted {path}"

    @airlock.tool(effect=Effect.EXTERNAL)
    def send_email(to: str, subject: str, body: str = "") -> dict[str, Any]:
        """Send an email."""
        if world.fail_next_send:
            world.fail_next_send = False
            raise ConnectionError("smtp down")
        msg = {"to": to, "subject": subject, "body": body, "id": len(world.sent) + 1}
        world.sent.append(msg)
        return {"message_id": msg["id"]}

    @airlock.tool(effect="external", cost=lambda a: float(a["amount"]))
    def pay_invoice(invoice_id: str, amount: float) -> str:
        """Pay an invoice."""
        world.paid.append({"invoice_id": invoice_id, "amount": amount})
        return f"paid {invoice_id}"

    @airlock.tool(effect="write")
    def create_draft(text: str) -> str:
        """Save a draft."""
        world.files[f"draft{len(world.files)}.txt"] = text
        return "saved"

    return airlock


@pytest.fixture
def airlock(world: World, audit: MemoryAuditLog, clock: Clock) -> Airlock:
    return build(world, audit, clock)


@pytest.fixture
def make(world: World, audit: MemoryAuditLog, clock: Clock):
    def _make(**kw: Any) -> Airlock:
        return build(world, kw.pop("audit", audit), clock, **kw)

    return _make


__all__ = ["Clock", "Limit", "World", "build"]
