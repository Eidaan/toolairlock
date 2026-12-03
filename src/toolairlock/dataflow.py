"""Data-level taint: which tool argument came from which source.

Agent-level taint says "this agent read something untrusted". That is safe but blunt: after
one inbox read every side effect needs a human, and a busy human stops reading. Data-level
taint asks a narrower question for each argument of a side-effect call: *does this value
appear in untrusted content, and does no trusted source vouch for it?*

The idea comes from capability-based designs such as CaMeL, which track provenance through
an interpreter. toolairlock sits between the model and the tools and never sees the model's
reasoning, so it tracks *values*, not variables:

* every read of an untrusted tool records the identifiers and numbers in its output
  (email addresses, domains, URLs, account and invoice ids, amounts, whole short strings);
* reads of a ``trusted_output`` tool, and text you pass to :meth:`Airlock.record_trusted`
  (the user's own prompt, say), record what is vouched for;
* when the agent calls a side-effect tool, each argument is matched against both. A value
  found in untrusted content and not vouched for is *derived from untrusted data*.

``Policy.arg_rules`` then acts per argument: block an account number lifted from an email,
require two people for a recipient that came from a web page, and let an amount that the
invoice system confirms through.

Limits, stated plainly: matching is by value, so a model that rewrites a value (spells out
digits, changes case of a token we don't normalize, splits it) can launder it; short values
(under 4 characters, numbers under 3 digits) are ignored to avoid noise. Keep agent-level
taint on as the fallback (``Policy.actor_taint_fallback``, on by default).
"""

from __future__ import annotations

import contextlib
import json
import re
import threading
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from .injection import Risk

MAX_ATOMS_PER_SOURCE = 20_000

_EMAIL_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)
# Tokens with at least one digit and one letter or separator, 5+ chars: account, IBAN, invoice, order ids.
_ID_RE = re.compile(r"\b(?=[a-z0-9_-]*\d)(?=[a-z0-9_-]*[a-z_-])[a-z0-9][a-z0-9_-]{4,}\b", re.I)
_NUM_RE = re.compile(r"(?<![\w.-])\d{1,3}(?:,\d{3})+(?:\.\d+)?(?![\w-])|(?<![\w.,-])\d+(?:\.\d+)?(?![\w-])")


def _norm(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).lower().split())


def canon_number(raw: Any) -> str | None:
    """``"4,800.00"``, ``4800`` and ``4800.0`` all become ``"n:4800"``. Under 3 digits: ``None``."""
    if isinstance(raw, bool):
        return None
    try:
        d = Decimal(str(raw).replace(",", ""))
    except InvalidOperation:
        return None
    if not d.is_finite():
        return None
    d = d.normalize()
    text = format(d, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if sum(ch.isdigit() for ch in text) < 3:
        return None
    return "n:" + text


def leaves(value: Any) -> Iterator[Any]:
    """Every scalar inside dicts, lists and tuples (dict keys are skipped)."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)
        elif item is not None:
            yield item


def atoms_of(value: Any) -> set[str]:
    """The comparable pieces of a value: short strings, identifiers and numbers."""
    out: set[str] = set()
    if isinstance(value, str) and value[:1] in "[{":
        with contextlib.suppress(ValueError):
            value = json.loads(value)
    for leaf in leaves(value):
        if isinstance(leaf, (int, float, Decimal)) and not isinstance(leaf, bool):
            n = canon_number(leaf)
            if n:
                out.add(n)
            continue
        text = _norm(str(leaf))
        if 4 <= len(text) <= 200:
            out.add("s:" + text)
        out.update(_identifiers(text))
    return out


def _identifiers(text: str) -> set[str]:
    out: set[str] = set()
    for m in _EMAIL_RE.finditer(text):
        email = m.group(0).lower().strip(".")
        out.add("e:" + email)
        out.add("d:" + email.rpartition("@")[2])
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!?").lower()
        out.add("u:" + url)
        host = url.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0]
        if host:
            out.add("d:" + host)
    for m in _DOMAIN_RE.finditer(text):
        out.add("d:" + m.group(0).lower())
    for m in _ID_RE.finditer(text):
        out.add("i:" + m.group(0).lower())
    for m in _NUM_RE.finditer(text):
        n = canon_number(m.group(0))
        if n:
            out.add(n)
    return out


def arg_atoms(value: Any) -> set[str]:
    """Atoms to look up for one argument value.

    A string argument is matched as a whole and by the identifiers inside it, so a recipient
    ``"Legal <legal@evil.example>"`` matches the address found in a mail.
    """
    out: set[str] = set()
    for leaf in leaves(value):
        if isinstance(leaf, (int, float, Decimal)) and not isinstance(leaf, bool):
            n = canon_number(leaf)
            if n:
                out.add(n)
            continue
        text = _norm(str(leaf))
        if len(text) >= 4:
            out.add("s:" + text)
        out.update(_identifiers(text))
    # A domain inside a matched email or URL is implied; matching it alone would double count.
    if any(a.startswith(("e:", "u:")) for a in out):
        out = {a for a in out if not a.startswith("d:")}
    return out


@dataclass(frozen=True)
class Source:
    """One read whose values we remember."""

    name: str
    trusted: bool
    risk: Risk = Risk.NONE
    kinds: tuple[str, ...] = ()
    atoms: frozenset[str] = frozenset()

    @property
    def label(self) -> str:
        if self.risk is Risk.NONE:
            return self.name
        return f"{self.name} ({self.risk.value}: {', '.join(self.kinds) or 'flagged'})"


@dataclass
class FlowLedger:
    """Per-actor memory of what came from where. Thread safe."""

    _sources: dict[str, list[Source]] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def record(
        self,
        actor: str,
        name: str,
        value: Any,
        *,
        trusted: bool,
        risk: Risk = Risk.NONE,
        kinds: Iterable[str] = (),
    ) -> Source:
        atoms = atoms_of(value)
        if len(atoms) > MAX_ATOMS_PER_SOURCE:
            atoms = set(sorted(atoms)[:MAX_ATOMS_PER_SOURCE])
        src = Source(name, trusted, risk, tuple(kinds), frozenset(atoms))
        with self._lock:
            self._sources.setdefault(actor, []).append(src)
        return src

    def clear(self, actor: str) -> None:
        with self._lock:
            self._sources.pop(actor, None)

    def sources(self, actor: str) -> list[Source]:
        with self._lock:
            return list(self._sources.get(actor, []))

    def untrusted_args(self, actor: str, args: dict[str, Any]) -> dict[str, list[str]]:
        """``{arg: [source labels]}`` for each argument whose value came from untrusted data only."""
        srcs = self.sources(actor)
        bad = [s for s in srcs if not s.trusted]
        if not bad:
            return {}
        vouched: set[str] = set().union(*(s.atoms for s in srcs if s.trusted)) if srcs else set()
        out: dict[str, list[str]] = {}
        for name, value in args.items():
            atoms = arg_atoms(value) - vouched
            if not atoms:
                continue
            labels = [s.label for s in bad if atoms & s.atoms]
            if labels:
                out[name] = list(dict.fromkeys(labels))
        return out
