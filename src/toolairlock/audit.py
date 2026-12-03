"""Append-only, tamper-evident audit log.

Each record carries the SHA-256 of the previous record, so editing or deleting any line
breaks the chain and :func:`verify_chain` reports where. Arguments and results are passed
through a :class:`~toolairlock.redact.Redactor` first; preview tokens are logged as a short
hash, never in full, because a token is a capability.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Protocol, Union

GENESIS = "0" * 64


def token_ref(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def _digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


class AuditSink(Protocol):
    def write(self, event: dict[str, Any]) -> dict[str, Any]: ...


class _ChainedSink:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0

    def _chain(self, event: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        record = {"seq": self._seq, "ts": round(time.time(), 6), **event, "prev": self._prev}
        record["hash"] = _digest(record)
        self._prev = record["hash"]
        return record


class MemoryAuditLog(_ChainedSink):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict[str, Any]] = []

    def write(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rec = self._chain(event)
            self.records.append(rec)
            return rec

    def events(self, kind: Optional[str] = None) -> list[dict[str, Any]]:
        return [r for r in self.records if kind is None or r["event"] == kind]


class JSONLAuditLog(_ChainedSink):
    """Appends one JSON object per line. Resumes the chain from an existing file."""

    def __init__(self, path: Union[str, Path], fsync: bool = False):
        super().__init__()
        self.path = Path(path)
        self.fsync = fsync
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            last = None
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        last = line
            if last:
                rec = json.loads(last)
                self._prev, self._seq = rec["hash"], int(rec["seq"])

    def write(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rec = self._chain(event)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True, default=str) + "\n")
                if self.fsync:
                    fh.flush()
                    os.fsync(fh.fileno())
            return rec


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    records: int
    broken_at: Optional[int] = None
    reason: str = ""


def verify_records(records: list[dict[str, Any]]) -> ChainReport:
    prev = GENESIS
    for i, rec in enumerate(records, start=1):
        if rec.get("prev") != prev:
            return ChainReport(False, i - 1, i, "previous-hash mismatch (line removed or reordered)")
        if _digest(rec) != rec.get("hash"):
            return ChainReport(False, i - 1, i, "hash mismatch (line edited)")
        prev = rec["hash"]
    return ChainReport(True, len(records))


def verify_chain(path: Union[str, Path]) -> ChainReport:
    """Check a JSONL audit file end to end."""
    records = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                return ChainReport(False, len(records), n, "unparseable line")
    return verify_records(records)
