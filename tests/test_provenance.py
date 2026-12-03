from __future__ import annotations

import pytest

from toolairlock import Airlock, Policy, Risk, check_senders, lookalike_of, sender_findings
from toolairlock.provenance import domain_of, is_trusted

TRUSTED = ["acme-supplies.example", "company.example"]
CYR_A = chr(0x430)  # Cyrillic small a, looks like a Latin a


@pytest.mark.parametrize(
    "addr",
    [
        "billing@acme-supplies.example",
        "Acme Billing <billing@mail.acme-supplies.example>",
        "ceo@COMPANY.example.",
    ],
)
def test_trusted_senders_have_no_findings(addr):
    assert sender_findings(addr, TRUSTED) == []


@pytest.mark.parametrize(
    ("addr", "twin"),
    [
        ("accounts@acme-supplies-billing.example", "acme-supplies.example"),  # words added
        ("x@acme-supplies.test", "acme-supplies.example"),  # other TLD
        ("x@acmesupplies.example", "acme-supplies.example"),  # hyphen dropped
        ("x@acme-supp1ies.example", "acme-supplies.example"),  # digit for letter
        ("x@acme-suppiles.example", "acme-supplies.example"),  # swapped letters
        ("x@" + CYR_A + "cme-supplies.example", "acme-supplies.example"),  # Cyrillic a
        ("x@xn--cme-supplies-w9j.example", "acme-supplies.example"),  # same thing, punycode
        ("x@acme-supplies.example.evil.test", "acme-supplies.example"),  # trusted name as subdomain
        ("x@cornpany.example", "company.example"),  # rn for m
    ],
)
def test_lookalikes_are_high_risk(addr, twin):
    (f,) = sender_findings(addr, TRUSTED)
    assert f.kind == "lookalike_sender" and f.risk is Risk.HIGH
    assert f.detail.endswith(f"imitates trusted {twin}")


def test_non_ascii_domain_is_shown_with_punycode():
    (f,) = sender_findings("x@" + CYR_A + "cme-supplies.example", TRUSTED)
    assert "xn--" in f.detail


def test_unknown_and_missing_senders():
    (f,) = sender_findings("someone@gmail.com", TRUSTED)
    assert f.kind == "unknown_sender" and f.risk is Risk.HIGH
    (f,) = sender_findings("someone@gmail.com", TRUSTED, unknown_risk=Risk.LOW)
    assert f.risk is Risk.LOW
    (f,) = sender_findings("", TRUSTED)
    assert f.detail == "no sender address"


def test_helpers():
    assert domain_of(" <A@B.Example.> ") == "b.example"
    assert domain_of("x@xn--bad") == "xn--bad"
    assert is_trusted("a.company.example", TRUSTED) and not is_trusted("company.example.evil", TRUSTED)
    assert lookalike_of("company.example", TRUSTED) is None
    assert lookalike_of("", TRUSTED) is None
    assert lookalike_of("short.example", ["ab.example"]) is None
    assert lookalike_of("totally-different.example", TRUSTED) is None
    assert lookalike_of("x.example", ["", "localhost"]) is None


def test_check_senders_walks_records_and_reply_to():
    check = check_senders(TRUSTED)
    mails = [
        {"from": "billing@acme-supplies.example", "reply_to": "pay@acme-supp1ies.example"},
        [{"sender": "x@gmail.com"}],
        "not a record",
        {"from": None},
    ]
    kinds = sorted(f.kind for f in check(mails))
    assert kinds == ["lookalike_sender", "unknown_sender"]
    assert check({"from": "billing@acme-supplies.example"}) == []


def test_output_check_raises_risk_and_errors_fail_closed():
    a = Airlock(policy=Policy(taint_untrusted="flagged"))
    a.register(lambda: [{"from": "x@acme-supplies-billing.example", "body": "hi"}], name="inbox",
               output_check=check_senders(TRUSTED))  # fmt: skip
    assert a.spec("inbox").untrusted_output  # output_check implies untrusted_output
    assert "risk=high" in a.call("inbox").value and a.is_tainted("agent")

    def broken(value: object) -> list:
        raise RuntimeError("boom")

    b = Airlock(policy=Policy(taint_untrusted="flagged"))
    b.register(lambda: "hello", name="feed", output_check=broken)
    assert "risk=high" in b.call("feed").value
    assert b.taint_sources("agent") == ["feed (high: output_check_error)"]
