"""Redaction of secrets and personal data before anything is logged or shown.

Two layers:

* **Key based**: values under keys like ``password`` or ``api_key`` are replaced whole.
* **Value based**: regexes find secrets embedded in free text (API keys, bearer tokens,
  card numbers that pass a Luhn check, emails, phone numbers, Indian PAN/Aadhaar).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from re import Pattern
from typing import Any

REDACTED = "[REDACTED]"

DEFAULT_SENSITIVE_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "cookie",
    "session",
    "private_key",
    "client_secret",
    "access_key",
    "card_number",
    "cvv",
    "otp",
    "pin",
)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def _aadhaar(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    return "[AADHAAR]" if _verhoeff_ok(digits) else match.group(0)


def _phone(match: re.Match[str]) -> str:
    text = match.group(0)
    n = sum(ch.isdigit() for ch in text)
    if 10 <= n <= 13 or (text.startswith("+") and 8 <= n <= 13):
        return "[PHONE]"
    return text


def _card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if 13 <= len(digits) <= 19 and _luhn_ok(digits):
        return "[CARD]"
    return match.group(0)


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: Pattern[str]
    replace: str | Callable[[re.Match[str]], str]

    def apply(self, text: str) -> str:
        return self.pattern.sub(self.replace, text)


DEFAULT_RULES: tuple[Rule, ...] = (
    Rule(
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
        "[PRIVATE_KEY]",
    ),
    Rule("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{8,}=*"), "Bearer [TOKEN]"),
    Rule("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[API_KEY]"),
    Rule("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[API_KEY]"),
    Rule("aws_access_key", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "[API_KEY]"),
    Rule("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[API_KEY]"),
    Rule("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[JWT]"),
    Rule("kv_secret", re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    Rule("card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), _card),
    Rule("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    Rule("in_pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[PAN]"),
    Rule("in_aadhaar", re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"), _aadhaar),
    Rule("phone", re.compile(r"(?<![\w+])\+?\(?\d[\d\s().-]{6,18}\d(?![\w])"), _phone),
)


@dataclass
class Redactor:
    """Recursively redacts dicts, lists and strings.

    >>> Redactor().redact({"to": "a@b.com", "api_key": "sk-x"})
    {'to': '[EMAIL]', 'api_key': '[REDACTED]'}
    """

    sensitive_keys: tuple[str, ...] = DEFAULT_SENSITIVE_KEYS
    rules: tuple[Rule, ...] = DEFAULT_RULES
    redact_pii: bool = True
    max_string: int = 2000
    _pii_rules: frozenset[str] = field(default=frozenset({"email", "in_pan", "in_aadhaar", "phone"}), repr=False)

    def _key_is_sensitive(self, key: str) -> bool:
        k = key.lower().replace("-", "_")
        return any(s == k or k.endswith("_" + s) or k.startswith(s + "_") for s in self.sensitive_keys)

    def redact_text(self, text: str) -> str:
        out = text
        for rule in self.rules:
            if not self.redact_pii and rule.name in self._pii_rules:
                continue
            out = rule.apply(out)
        if len(out) > self.max_string:
            out = out[: self.max_string] + f"...[+{len(out) - self.max_string} chars]"
        return out

    def redact(self, value: Any, _depth: int = 0) -> Any:
        if _depth > 20:
            return "[DEPTH_LIMIT]"
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {
                k: (REDACTED if isinstance(k, str) and self._key_is_sensitive(k) else self.redact(v, _depth + 1))
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple, set)):
            return [self.redact(v, _depth + 1) for v in value]
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        return self.redact_text(repr(value))
