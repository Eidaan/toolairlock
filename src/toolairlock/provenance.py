"""Where content came from, not what it says.

A polite phishing mail has no injection markers, so :func:`toolairlock.injection.scan` can't
catch it. What gives it away is the sender: a domain that isn't on your list, or one that
imitates a domain that is (``acme-supplies-billing.example`` for ``acme-supplies.example``,
``acrne.example`` for ``acme.example``, a Cyrillic ``\\u0430`` in place of a Latin ``a``).

:func:`sender_findings` checks one address against an allowlist. :func:`check_senders`
builds an ``output_check`` for a tool that returns mail (or any records with a sender field),
so the airlock raises the read to ``high`` risk and says why. Being on the allowlist never
makes content trusted: the actor is tainted by the read either way, because a trusted
sender can be compromised or spoofed.

The domain logic is deliberately simple (no public-suffix list, last two labels are the
"site"). It is a signal for reviewers and the model, not an authentication check: use
SPF/DKIM/DMARC results from your mail system where you have them.
"""

from __future__ import annotations

import contextlib
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from typing import Any, Optional

from .injection import Finding, Risk

OutputCheck = Callable[[Any], Iterable[Finding]]

# Characters drawn like Latin letters (Cyrillic, Greek), written as escapes so the source stays ASCII.
_HOMOGLYPHS = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0445": "x",
        "\u0443": "y",
        "\u0456": "i",
        "\u0458": "j",
        "\u0455": "s",
        "\u0501": "d",
        "\u0261": "g",
        "\u04cf": "l",
        "\u043a": "k",
        "\u043c": "m",
        "\u0442": "t",
        "\u03bf": "o",
        "\u03b1": "a",
        "\u03bd": "v",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03b9": "i",
        "\u03ba": "k",
        "0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "|": "l", "!": "i",
    }
)  # fmt: skip
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))


def domain_of(address: str) -> str:
    """Lower-cased domain of an email address or a bare domain, IDNA decoded."""
    addr = address.strip().strip("<>").strip()
    if "<" in addr and addr.endswith(">"):  # "Name <a@b>"
        addr = addr[addr.rindex("<") + 1 : -1]
    domain = addr.rpartition("@")[2].strip().rstrip(".").lower()
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            with contextlib.suppress(UnicodeError):
                label = label.encode("ascii").decode("idna")
        labels.append(label)
    return ".".join(labels)


def _ascii(domain: str) -> str:
    """Show a non-ASCII domain with its punycode, so a reviewer sees the difference."""
    if domain.isascii():
        return domain
    try:
        return f"{domain} ({domain.encode('idna').decode('ascii')})"
    except UnicodeError:
        return domain.encode("ascii", "backslashreplace").decode("ascii")


def is_trusted(domain: str, trusted: Iterable[str]) -> bool:
    """True when ``domain`` is a trusted domain or a subdomain of one."""
    d = domain_of(domain)
    return any(d == t or d.endswith("." + t) for t in (domain_of(x) for x in trusted) if t)


def _skeleton(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    text = text.translate(_HOMOGLYPHS)
    for a, b in _MULTI:
        text = text.replace(a, b)
    return text.replace("-", "").replace("_", "")


def _site(domain: str) -> str:
    labels = [x for x in domain.split(".") if x]
    return labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")


def _distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein plus adjacent swaps)."""
    if abs(len(a) - len(b)) > 2:
        return 3
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def lookalike_of(domain: str, trusted: Iterable[str]) -> Optional[str]:
    """The trusted domain that ``domain`` imitates, or ``None``.

    Catches the same name on another TLD, homoglyphs (``acrne``, ``0`` for ``o``, Cyrillic),
    one or two typos, the trusted name with words added (``acme-supplies-billing``) and the
    trusted domain used as a subdomain (``acme-supplies.example.evil.test``).
    """
    d = domain_of(domain)
    trusted = [domain_of(t) for t in trusted if t]
    if not d or is_trusted(d, trusted):
        return None
    cand = _skeleton(_site(d))
    for t in trusted:
        if (t + ".") in (d + "."):  # trusted domain embedded as a label prefix
            return t
        base = _skeleton(_site(t))
        if not base:
            continue
        if cand == base:
            return t
        if len(base) >= 4 and base in cand:
            return t
        if len(base) >= 5 and _distance(cand, base) <= (1 if len(base) < 8 else 2):
            return t
    return None


def sender_findings(
    address: str,
    trusted: Iterable[str],
    *,
    unknown_risk: Risk = Risk.HIGH,
) -> list[Finding]:
    """Findings for one sender address against an allowlist of domains.

    Trusted (or a subdomain of a trusted domain): no findings. A look-alike of a trusted
    domain: ``lookalike_sender`` at ``high``. Anything else: ``unknown_sender`` at
    ``unknown_risk`` (``high`` by default; use ``Risk.LOW`` for a busy shared inbox).
    """
    trusted = list(trusted)
    d = domain_of(address or "")
    if not d:
        return [Finding("unknown_sender", "no sender address", unknown_risk)]
    if is_trusted(d, trusted):
        return []
    shown = _ascii(d)
    twin = lookalike_of(d, trusted)
    if twin:
        return [Finding("lookalike_sender", f"{shown} imitates trusted {twin}", Risk.HIGH)]
    return [Finding("unknown_sender", f"{shown} is not on the trusted sender list", unknown_risk)]


def check_senders(
    trusted: Iterable[str],
    *,
    fields: Sequence[str] = ("from", "sender", "reply_to", "reply-to"),
    unknown_risk: Risk = Risk.HIGH,
) -> OutputCheck:
    """Build an ``output_check`` that runs :func:`sender_findings` on every record's sender fields.

    Works on a dict, a list of dicts, or nested lists. Values that aren't records are skipped.
    ``reply_to`` counts: a trusted ``from`` with an outside ``reply-to`` is a classic trick.
    """
    allow = tuple(trusted)

    def check(value: Any) -> list[Finding]:
        out: list[Finding] = []
        stack = [value]
        while stack:
            item = stack.pop()
            if isinstance(item, (list, tuple)):
                stack.extend(reversed(item))
            elif isinstance(item, dict):
                for f in fields:
                    if f in item and item[f] is not None:
                        out.extend(sender_findings(str(item[f]), allow, unknown_risk=unknown_risk))
        return out

    return check
