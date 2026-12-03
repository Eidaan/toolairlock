"""Spend caps and rate limits.

A :class:`Limit` matches tools by glob and caps calls and/or cost over a sliding window
(or for the life of the airlock when ``per_seconds`` is ``None``). Capacity is *reserved*
before a call runs and refunded if it fails, so concurrent calls can't overshoot a cap.
"""

from __future__ import annotations

import fnmatch
import itertools
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

from .errors import BudgetExceeded, ConfigError, RateLimited


@dataclass(frozen=True)
class Limit:
    name: str
    match: str = "*"
    max_calls: Optional[int] = None
    max_cost: Optional[float] = None
    per_seconds: Optional[float] = None

    def __post_init__(self) -> None:
        if self.max_calls is None and self.max_cost is None:
            raise ConfigError(f"limit {self.name!r} needs max_calls or max_cost")

    def applies_to(self, tool: str) -> bool:
        return fnmatch.fnmatchcase(tool, self.match)


@dataclass
class _Entry:
    id: int
    at: float
    cost: float


@dataclass
class Reservation:
    id: int
    entries: list[tuple[str, int]] = field(default_factory=list)


class BudgetLedger:
    def __init__(self, limits: Optional[list[Limit]] = None, clock=time.monotonic):
        self.limits = list(limits or [])
        self._clock = clock
        self._lock = threading.Lock()
        self._events: dict[str, deque[_Entry]] = {lim.name: deque() for lim in self.limits}
        self._ids = itertools.count(1)

    def _prune(self, lim: Limit, now: float) -> deque[_Entry]:
        q = self._events[lim.name]
        if lim.per_seconds is not None:
            while q and now - q[0].at > lim.per_seconds:
                q.popleft()
        return q

    def usage(self, name: str) -> tuple[int, float]:
        lim = next(lim for lim in self.limits if lim.name == name)
        with self._lock:
            q = self._prune(lim, self._clock())
            return len(q), sum(e.cost for e in q)

    def reserve(self, tool: str, cost: float) -> Reservation:
        """Reserve one call of ``cost`` against every matching limit, or raise."""
        with self._lock:
            now = self._clock()
            applicable = [lim for lim in self.limits if lim.applies_to(tool)]
            for lim in applicable:
                q = self._prune(lim, now)
                window = f" per {lim.per_seconds:g}s" if lim.per_seconds else ""
                if lim.max_calls is not None and len(q) + 1 > lim.max_calls:
                    raise RateLimited(
                        f"limit {lim.name!r}: {lim.max_calls} calls{window} reached",
                        tool=tool,
                        details={"limit": lim.name},
                    )
                spent = sum(e.cost for e in q)
                if lim.max_cost is not None and spent + cost > lim.max_cost:
                    raise BudgetExceeded(
                        f"limit {lim.name!r}: cost {cost:g} would take spend to {spent + cost:g}, "
                        f"cap is {lim.max_cost:g}{window}",
                        tool=tool,
                        details={"limit": lim.name, "spent": spent, "cost": cost, "cap": lim.max_cost},
                    )
            res = Reservation(next(self._ids))
            for lim in applicable:
                self._events[lim.name].append(_Entry(res.id, now, cost))
                res.entries.append((lim.name, res.id))
            return res

    def refund(self, res: Reservation) -> None:
        with self._lock:
            for name, rid in res.entries:
                q = self._events[name]
                for e in list(q):
                    if e.id == rid:
                        q.remove(e)
                        break
