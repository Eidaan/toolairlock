"""State the airlock must not lose: pending previews and idempotency records.

Two implementations ship: :class:`MemoryStore` for tests and single-process agents, and
:class:`SQLiteStore` for anything that restarts or runs several workers on one host.
Both make ``claim`` and ``consume_preview`` atomic, which is what stops double execution.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Optional, Protocol, Union

ClaimState = Literal["claimed", "done", "in_flight"]


@dataclass
class PendingCall:
    token: str
    tool: str
    args: dict[str, Any]
    actor: str
    idempotency_key: str
    created_at: float
    expires_at: float
    summary: Any = None
    used: bool = False
    approvals: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(self.__dict__, default=str, sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> PendingCall:
        return cls(**json.loads(raw))


@dataclass
class Claim:
    state: ClaimState
    result: Any = None


class Store(Protocol):
    def put_preview(self, call: PendingCall) -> None: ...
    def get_preview(self, token: str) -> Optional[PendingCall]: ...
    def update_preview(self, call: PendingCall) -> None: ...
    def consume_preview(self, token: str) -> bool:
        """Mark the token used. Returns False if it was already used (atomic)."""
        ...

    def claim(self, key: str) -> Claim:
        """Atomically claim an idempotency key before executing."""
        ...

    def peek(self, key: str) -> Optional[Claim]:
        """Read an idempotency record without claiming it."""
        ...

    def complete(self, key: str, result: Any) -> None: ...
    def release(self, key: str) -> None:
        """Forget a failed attempt so it can be retried."""
        ...


class MemoryStore:
    """Thread-safe in-process store."""

    def __init__(self, idempotency_ttl: Optional[float] = None):
        self._lock = threading.RLock()
        self._previews: dict[str, PendingCall] = {}
        self._keys: dict[str, tuple[str, Any, float]] = {}
        self.idempotency_ttl = idempotency_ttl

    def put_preview(self, call: PendingCall) -> None:
        with self._lock:
            self._previews[call.token] = call

    def get_preview(self, token: str) -> Optional[PendingCall]:
        with self._lock:
            call = self._previews.get(token)
            return None if call is None else PendingCall.from_json(call.to_json())

    def update_preview(self, call: PendingCall) -> None:
        with self._lock:
            if call.token in self._previews:
                self._previews[call.token] = call

    def consume_preview(self, token: str) -> bool:
        with self._lock:
            call = self._previews.get(token)
            if call is None or call.used:
                return False
            call.used = True
            return True

    def _expired(self, at: float) -> bool:
        return self.idempotency_ttl is not None and time.time() - at > self.idempotency_ttl

    def claim(self, key: str) -> Claim:
        with self._lock:
            existing = self._keys.get(key)
            if existing and not self._expired(existing[2]):
                state, result, _ = existing
                return Claim("done", result) if state == "done" else Claim("in_flight")
            self._keys[key] = ("in_flight", None, time.time())
            return Claim("claimed")

    def peek(self, key: str) -> Optional[Claim]:
        with self._lock:
            existing = self._keys.get(key)
            if not existing or self._expired(existing[2]):
                return None
            return Claim("done", existing[1]) if existing[0] == "done" else Claim("in_flight")

    def complete(self, key: str, result: Any) -> None:
        with self._lock:
            self._keys[key] = ("done", result, time.time())

    def release(self, key: str) -> None:
        with self._lock:
            self._keys.pop(key, None)


class SQLiteStore:
    """Durable store backed by one SQLite file. Safe across threads and processes on one host."""

    def __init__(self, path: Union[str, Path], idempotency_ttl: Optional[float] = None):
        self.path = str(path)
        self.idempotency_ttl = idempotency_ttl
        self._local = threading.local()
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute(
                "CREATE TABLE IF NOT EXISTS previews "
                "(token TEXT PRIMARY KEY, body TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS idem "
                "(key TEXT PRIMARY KEY, state TEXT NOT NULL, result TEXT, at REAL NOT NULL)"
            )

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            self._local.conn = conn
        return conn

    def close(self) -> None:
        """Close this thread's connection. Other threads close theirs on exit."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def put_preview(self, call: PendingCall) -> None:
        self._conn().execute(
            "INSERT OR REPLACE INTO previews (token, body, used) VALUES (?, ?, ?)",
            (call.token, call.to_json(), int(call.used)),
        )

    def get_preview(self, token: str) -> Optional[PendingCall]:
        row = self._conn().execute("SELECT body, used FROM previews WHERE token = ?", (token,)).fetchone()
        if row is None:
            return None
        call = PendingCall.from_json(row[0])
        call.used = bool(row[1])
        return call

    def update_preview(self, call: PendingCall) -> None:
        self._conn().execute("UPDATE previews SET body = ? WHERE token = ?", (call.to_json(), call.token))

    def consume_preview(self, token: str) -> bool:
        cur = self._conn().execute("UPDATE previews SET used = 1 WHERE token = ? AND used = 0", (token,))
        return cur.rowcount == 1

    def claim(self, key: str) -> Claim:
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT state, result, at FROM idem WHERE key = ?", (key,)).fetchone()
            expired = (
                row is not None and self.idempotency_ttl is not None and time.time() - row[2] > self.idempotency_ttl
            )
            if row is not None and not expired:
                conn.execute("COMMIT")
                if row[0] == "done":
                    return Claim("done", json.loads(row[1]) if row[1] is not None else None)
                return Claim("in_flight")
            conn.execute(
                "INSERT OR REPLACE INTO idem (key, state, result, at) VALUES (?, 'in_flight', NULL, ?)",
                (key, time.time()),
            )
            conn.execute("COMMIT")
            return Claim("claimed")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def peek(self, key: str) -> Optional[Claim]:
        row = self._conn().execute("SELECT state, result, at FROM idem WHERE key = ?", (key,)).fetchone()
        if row is None or (self.idempotency_ttl is not None and time.time() - row[2] > self.idempotency_ttl):
            return None
        if row[0] == "done":
            return Claim("done", json.loads(row[1]) if row[1] is not None else None)
        return Claim("in_flight")

    def complete(self, key: str, result: Any) -> None:
        self._conn().execute(
            "UPDATE idem SET state = 'done', result = ?, at = ? WHERE key = ?",
            (json.dumps(result, default=str), time.time(), key),
        )

    def release(self, key: str) -> None:
        self._conn().execute("DELETE FROM idem WHERE key = ?", (key,))
