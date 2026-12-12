"""Several sites behind one gate (SPEC.md section 11, "Several sites: STILEBASE_DOMAINS"): the shared cases, and both
gates against a fake Stilebase serving two gateways."""

from __future__ import annotations

import dataclasses
import time
from typing import Any

import pytest

from stilebase_sdk.gate import GateOptions, Hold, Pass, Respond, SyncGate
from stilebase_sdk.gate._core import Capture
from stilebase_sdk.gate._install import Primary, listed_domain, parse_domains, read_enroll_answer, site_for
from tests.fake_stilebase import (
    API,
    GATEWAY_ID,
    GPTBOT,
    INSTALL_KEY,
    KEY,
    PAYMENT,
    REMEMBER,
    REQUIRED_402,
    SETTLE_AFTER,
    VECTORS,
    FakeStilebase,
)
from tests.test_install import KINDS, Harness, at

# The shared cases


@pytest.mark.parametrize("case", VECTORS["install_hosts"]["domains_setting"])
def test_reads_the_domains_list(case: dict[str, Any]) -> None:
    assert parse_domains(case["value"]) == (case["domains"], case["ignored"])


@pytest.mark.parametrize("case", VECTORS["install_hosts"]["listed"]["cases"])
def test_finds_a_hosts_listed_domain(case: dict[str, Any]) -> None:
    assert listed_domain(case["host"], VECTORS["install_hosts"]["listed"]["domains"]) == case["listed"]


@pytest.mark.parametrize("case", VECTORS["enroll_sites"])
def test_takes_the_sites_an_answer_names(case: dict[str, Any]) -> None:
    sites = read_enroll_answer(case["answer"]).sites
    found = {d: site.gateway_id for d in case["domains"] if (site := site_for(sites, d)) is not None}
    assert found == case["sites"]


# The gates

B = "11111111-2222-4333-8444-555555555555"
SECRET_B = "sbsec_" + "12" * 32
KEY_B = f"sbk_{B.replace('-', '')}_{'12' * 32}"
SITE_A = {"host": "a.com", "gateway_id": GATEWAY_ID, "site_key": KEY}
SITE_B = {"host": "b.com", "gateway_id": B, "site_key": KEY_B}


def two_sites(enroll: dict[str, Any], **fields: Any) -> FakeStilebase:
    """A's answers are the fake's own; B answers 402 to agents unless told otherwise."""
    fake = FakeStilebase(enroll=(200, {"retry_seconds": 3600, **enroll}), other_secrets={B: SECRET_B}, **fields)
    fake.other_decide.setdefault(B, (200, REQUIRED_402))
    return fake


def to_b(stilebase: FakeStilebase, name: str) -> list[Any]:
    return stilebase.to(name, B)


def to_a(stilebase: FakeStilebase, name: str) -> list[Any]:
    return stilebase.to(name, GATEWAY_ID)


@KINDS
async def test_decides_each_listed_domain_with_its_own_site(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "retry_seconds": 30, "primary": SITE_A, "sites": [SITE_A, SITE_B]})
    h = Harness(kind, stilebase, domains="a.com, b.com")
    decision = await h.check(at("b.com", "/page", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402
    first = h.enrolled()[0]
    expected = {"host": "b.com", "source": "domain", "domains": ["a.com", "b.com"]}
    assert {k: v for k, v in first.items() if k != "nonce"} == expected
    assert len(to_b(stilebase, "decide")) == 1 and not to_a(stilebase, "decide")
    await h.check(at("www.a.com", "/x", GPTBOT))  # its twin
    assert to_a(stilebase, "decide")[0].body["request"]["host"] == "a.com"
    assert len(to_b(stilebase, "decide")) == 1


@KINDS
async def test_never_decides_a_listed_domain_without_a_site_with_the_primary(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "retry_seconds": 30, "primary": SITE_A, "sites": [SITE_A]})
    h = Harness(kind, stilebase, domains=["a.com", "b.com"])
    assert await h.check(at("b.com", "/", GPTBOT)) == Pass()
    assert not stilebase.to("decide")
    h.clock.at += 30
    await h.check(at("b.com", "/", GPTBOT))
    await h.settled()
    assert [(e["host"], e["source"]) for e in h.enrolled()] == [("b.com", "domain"), ("b.com", "domain")]


@KINDS
async def test_lets_hosts_it_doesnt_list_through_never_reporting_them(kind: str) -> None:
    stilebase = two_sites({"status": "ready", "gateway_id": GATEWAY_ID, "site_key": KEY, "primary": SITE_A, "sites": [SITE_B]})
    stilebase.decide = (200, REQUIRED_402)
    h = Harness(kind, stilebase, domains="b.com")
    assert await h.check(at("other.com", "/", GPTBOT)) == Pass()
    await h.settled()
    h.clock.at += 10
    assert await h.check(at("other.com", "/", GPTBOT)) == Pass()  # never decided with the primary
    await h.settled()
    assert not stilebase.to("decide")
    assert h.enrolled() == []  # a visitor picks the Host: never reported


@KINDS
async def test_with_stilebase_domain_too_decides_other_hosts_with_that_domains_site(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "primary": SITE_B, "sites": [SITE_A, SITE_B]})
    stilebase.decide = (200, REQUIRED_402)
    h = Harness(kind, stilebase, domain="a.com", domains="b.com")
    decision = await h.check(at("other.com", "/", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402
    assert len(to_a(stilebase, "decide")) == 1 and not to_b(stilebase, "decide")
    assert h.enrolled()[0]["domains"] == ["a.com", "b.com"] and h.enrolled()[0]["host"] == "a.com"


@KINDS
async def test_keeps_remembered_passes_and_the_breaker_per_site(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "primary": SITE_A, "sites": [SITE_A, SITE_B]}, decide=(200, REMEMBER))
    stilebase.other_decide[B] = (200, REMEMBER)
    h = Harness(kind, stilebase, domains="a.com,b.com")
    await h.check(at("a.com"))  # a person: remembered on A
    await h.check(at("b.com"))  # the same person on B: B is asked
    await h.check(at("b.com"))
    assert len(to_a(stilebase, "decide")) == 1 and len(to_b(stilebase, "decide")) == 1

    stilebase.decide = (500, None)
    for i in range(5):  # A's breaker opens
        await h.check(at("a.com", f"/{i}", GPTBOT))
    assert await h.check(at("a.com", "/5", GPTBOT)) == Pass()
    assert len(to_a(stilebase, "decide")) == 6
    stilebase.other_decide[B] = (200, REQUIRED_402)
    decision = await h.check(at("b.com", "/6", GPTBOT))  # B's is shut
    assert isinstance(decision, Respond) and decision.status == 402


@KINDS
async def test_enrolls_a_listed_domain_again_when_its_site_is_gone_and_lets_it_through(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "primary": SITE_A, "sites": [SITE_A, SITE_B]})
    h = Harness(kind, stilebase, domains="a.com,b.com")
    await h.check(at("b.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 1
    stilebase.other_settings[B] = (404, {"error": "No Stilebase gateway for this site"})  # B archived
    stilebase.enroll = (200, {"status": "verifying", "retry_seconds": 3600, "primary": SITE_A, "sites": [SITE_A]})
    h.clock.at += 301  # B's settings due again
    await h.check(at("b.com", "/", GPTBOT))
    await h.settled()
    h.clock.at += 10
    await h.check(at("b.com", "/", GPTBOT))
    await h.settled()
    assert [e["host"] for e in h.enrolled()] == ["b.com", "b.com"]
    decided = len(to_b(stilebase, "decide"))
    assert await h.check(at("b.com", "/", GPTBOT)) == Pass()
    assert len(to_b(stilebase, "decide")) == decided
    assert not to_a(stilebase, "decide")  # never the primary instead


@KINDS
async def test_settles_a_held_payment_with_the_listed_site_that_decided_it(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "primary": SITE_A, "sites": [SITE_A, SITE_B]})
    stilebase.other_decide[B] = (200, SETTLE_AFTER)
    h = Harness(kind, stilebase, domains="a.com,b.com")
    decision = await h.check(at("b.com", "/paid", GPTBOT, ("PAYMENT-SIGNATURE", PAYMENT)))
    assert isinstance(decision, Pass) and decision.hold is not None
    await h.settle(decision.hold)
    settles = to_b(stilebase, "settle")
    assert len(settles) == 1 and settles[0].body["request"]["host"] == "b.com"


@KINDS
async def test_ignores_entries_that_arent_bare_domains_with_a_warning(kind: str) -> None:
    stilebase = two_sites({"status": "verifying"})
    h = Harness(kind, stilebase, domains="a.com,https://b.com")
    await h.check(at("a.com"))
    await h.settled()
    assert "STILEBASE_DOMAINS: 1 entries ignored (not bare domains like example.com, or past the 50th)" in [
        str(e) for e in h.errors
    ]
    assert h.enrolled()[0]["domains"] == ["a.com"]


def test_is_ignored_with_a_site_key() -> None:
    stilebase = two_sites({"status": "verifying"})
    gate = SyncGate(GateOptions(key=KEY, domains="b.com", api_url=API, transport=stilebase.transport, on_error=lambda _: None))
    gate.check(at("b.com", "/", GPTBOT))
    assert len(to_a(stilebase, "decide")) == 1 and not to_b(stilebase, "decide") and not stilebase.to("enroll")
    gate.close()


# Review findings


def test_warns_when_stilebase_domain_pushes_the_50th_listed_domain_out() -> None:
    errors: list[Exception] = []
    many = ",".join(f"s{i}.com" for i in range(50))
    SyncGate(GateOptions(key=INSTALL_KEY, domain="main.com", domains=many, api_url=API, on_error=errors.append)).close()
    assert [str(e) for e in errors] == [
        "STILEBASE_DOMAINS: 1 entries ignored (not bare domains like example.com, or past the 50th)"
    ]


def test_follows_a_new_refusal_after_leaving_a_gateway_and_coming_back() -> None:
    gate = SyncGate(GateOptions(key=INSTALL_KEY, api_url=API, on_error=lambda _: None))
    g = Primary("a.com", GATEWAY_ID, "sbsec_g", KEY)
    gate.adopt(g)
    gate.refused(gate.site)
    gate.adopt(Primary("a.com", B, SECRET_B, KEY_B))
    gate.adopt(g)  # back, with the same key
    gate.primary_ask_at = 1e15
    gate.refused(gate.site)
    assert gate.primary_ask_at == 0.0  # followed: enrolled again at once
    gate.close()


def test_a_capture_never_carries_the_site_key() -> None:
    assert [f.name for f in dataclasses.fields(Capture)] == ["token", "max_bytes"]


@KINDS
async def test_never_takes_the_primary_when_no_entry_of_the_list_is_usable(kind: str) -> None:
    stilebase = two_sites({"status": "ready", "gateway_id": GATEWAY_ID, "site_key": KEY, "primary": SITE_A})
    h = Harness(kind, stilebase, domains="https://a.com https://b.com")
    assert await h.check(at("b.com", "/", GPTBOT)) == Pass()
    await h.settled()
    assert not stilebase.to("decide")


@KINDS
async def test_keeps_a_site_got_through_its_twin_when_another_domains_answer_doesnt_name_it(kind: str) -> None:
    www_b = {"host": "www.b.com", "gateway_id": B, "site_key": KEY_B}

    def enroll(body: dict[str, Any]) -> tuple[int, Any]:
        if body["host"] == "b.com":
            return 200, {"status": "ready", "retry_seconds": 3600, "gateway_id": B, "site_key": KEY_B, "sites": [www_b]}
        return 200, {"status": "verifying", "retry_seconds": 30, "sites": [www_b]}

    stilebase = two_sites({})
    stilebase.enroll = enroll
    h = Harness(kind, stilebase, domains="a.com,b.com")
    decision = await h.check(at("b.com", "/", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402
    stilebase.other_decide[B] = (401, {"error": "Invalid site signature"})  # B's key rotated
    h.clock.at += 1
    await h.check(at("b.com", "/1", GPTBOT))
    await h.settled()
    stilebase.other_decide[B] = (200, REQUIRED_402)
    h.clock.at += 10
    await h.check(at("a.com", "/", GPTBOT))  # a.com has no site: due, but the refused b.com goes first
    await h.settled()
    assert [e["host"] for e in h.enrolled()] == ["b.com", "b.com"]
    decision = await h.check(at("b.com", "/2", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402  # still B


@KINDS
async def test_never_settles_a_hold_it_cant_trace_with_another_site(kind: str) -> None:
    stilebase = two_sites({"status": "verifying", "primary": SITE_A, "sites": [SITE_A, SITE_B]})
    h = Harness(kind, stilebase, domain="a.com", domains="b.com")
    await h.check(at("a.com"))
    await h.settled()
    decision = await h.settle(Hold({"request": {}}, 1000))
    assert isinstance(decision, Respond) and decision.status == 503
    assert not stilebase.to("settle")


@KINDS
async def test_decides_a_listed_domain_with_a_port_as_that_domain(kind: str) -> None:
    stilebase = two_sites({"status": "ready", "gateway_id": GATEWAY_ID, "site_key": KEY, "sites": [SITE_A]})
    stilebase.decide = (200, REQUIRED_402)
    h = Harness(kind, stilebase, domains="a.com")
    decision = await h.check(at("a.com:8443", "/", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402
    assert to_a(stilebase, "decide")[0].body["request"]["host"] == "a.com"


def test_warns_that_a_site_key_ignores_stilebase_domains() -> None:
    errors: list[Exception] = []
    SyncGate(GateOptions(key=KEY, domains="a.com,b.com", api_url=API, on_error=errors.append)).close()
    assert [str(e) for e in errors] == [
        "STILEBASE_DOMAINS needs an install key (sbi_…): every request is decided with this site key's site"
    ]


def test_never_makes_a_host_it_doesnt_list_wait_for_a_cold_start() -> None:
    gate = SyncGate(GateOptions(key=INSTALL_KEY, domains="a.com", api_url=API, on_error=lambda _: None))
    gate.enrolling = True  # a first enroll call under way
    gate.first_enroll_at = gate.options.clock()
    started = time.monotonic()
    assert gate.check(at("health.internal")) == Pass()
    assert time.monotonic() - started < 0.5
    gate.close()


@KINDS
async def test_enrolls_a_refused_twin_again_soon_though_its_siblings_call_came_first(kind: str) -> None:
    site = {"gateway_id": GATEWAY_ID, "site_key": KEY}

    def enroll(body: dict[str, Any]) -> tuple[int, Any]:
        primary = {"host": body["host"], **site}
        return 200, {"status": "ready", "retry_seconds": 3600, **site, "sites": [{"host": "a.com", **site}], "primary": primary}

    stilebase = two_sites({})
    stilebase.enroll = enroll
    h = Harness(kind, stilebase, domains="a.com,www.a.com")
    await h.check(at("a.com", "/", GPTBOT))
    h.clock.at += 10
    await h.check(at("www.a.com", "/", GPTBOT))  # its own call: A, by its ready
    await h.settled()
    stilebase.decide = (404, {"error": "Unknown site"})  # A archived
    site = {"gateway_id": B, "site_key": KEY_B}
    h.clock.at += 1
    await h.check(at("a.com", "/1", GPTBOT))  # refuses both
    await h.settled()
    h.clock.at += 10
    await h.check(at("a.com", "/2", GPTBOT))  # a.com's own call: B
    await h.settled()
    h.clock.at += 10
    await h.check(at("www.a.com", "/3", GPTBOT))  # www.a.com still due
    await h.settled()
    assert [e["host"] for e in h.enrolled()] == ["a.com", "www.a.com", "a.com", "www.a.com"]
    decision = await h.check(at("www.a.com", "/4", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402  # with B
