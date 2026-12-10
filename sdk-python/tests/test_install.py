"""Install keys (SPEC.md, section 11): the shared cases, and both gates against a fake Stilebase."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
from typing import Any
from urllib.parse import quote

import pytest

from stilebase_sdk.gate import AsyncGate, GateOptions, GateRequest, Hold, Pass, Respond, SyncGate
from stilebase_sdk.gate._install import (
    bare_domain,
    failed_retry_seconds,
    normalize_host,
    parse_install_key,
    proof_answer,
    read_enroll_answer,
)
from tests.fake_stilebase import (
    API,
    CHROME,
    GATEWAY_ID,
    GPTBOT,
    INSTALL_KEY,
    KEY,
    PAYMENT,
    PRIMARY,
    READY,
    REQUIRED_402,
    SETTLE_AFTER,
    VECTORS,
    FakeStilebase,
)

# The shared cases


@pytest.mark.parametrize("case", VECTORS["install_keys"]["valid"])
def test_reads_install_keys(case: dict[str, str]) -> None:
    assert parse_install_key(case["key"]) == (case["key_id"], case["secret"])


@pytest.mark.parametrize("key", VECTORS["install_keys"]["invalid"])
def test_refuses_what_isnt_an_install_key(key: str) -> None:
    assert parse_install_key(key) is None


@pytest.mark.parametrize("case", VECTORS["install_hosts"]["from_request"])
def test_reports_the_host_normalized(case: dict[str, str]) -> None:
    assert normalize_host(case["host"]) == case["reported"]


def test_takes_stilebase_domain_only_as_a_bare_domain() -> None:
    for case in VECTORS["install_hosts"]["domain_setting"]["valid"]:
        assert bare_domain(case["value"]) == case["reported"]
    for value in VECTORS["install_hosts"]["domain_setting"]["invalid"]:
        assert bare_domain(value) is None


@pytest.mark.parametrize("case", VECTORS["challenges"]["answered"])
def test_answers_the_challenge(case: dict[str, str]) -> None:
    path = f"/.well-known/stilebase-verify.txt?n={quote(case['n'])}&s={case['s']}"
    assert proof_answer(case["secret"], case["host"], "GET", path) == case["body"]
    assert proof_answer(case["secret"], case["host"], "HEAD", path) == case["body"]
    assert proof_answer(case["secret"], case["host"], "POST", path) is None


@pytest.mark.parametrize("case", VECTORS["challenges"]["passed_to_site"])
def test_passes_other_proof_requests_to_the_site(case: dict[str, str]) -> None:
    secret = VECTORS["install_keys"]["valid"][0]["secret"]
    path = "/.well-known/stilebase-verify.txt" + (f"?{case['query']}" if case["query"] else "")
    assert proof_answer(secret, case["host"], "GET", path) is None


@pytest.mark.parametrize("case", VECTORS["enroll_answers"])
def test_reads_enroll_answers(case: dict[str, Any]) -> None:
    answer = read_enroll_answer(case["answer"])
    assert (answer.primary.site_key if answer.primary else None) == case["site_key"]
    assert answer.ask_again_seconds == case["ask_again_seconds"]


def test_a_failed_enroll_call_waits_for_retry_after_within_bounds() -> None:
    assert failed_retry_seconds(503, "120") == 120
    assert failed_retry_seconds(503, "5") == 30
    assert failed_retry_seconds(429, "99999") == 3600
    assert failed_retry_seconds(503, "soon") == 60
    assert failed_retry_seconds(401, None) == 3600
    assert failed_retry_seconds(0, None) == 60


# The gates


class Clock:
    def __init__(self) -> None:
        self.at = 1_792_756_800.0

    def __call__(self) -> float:
        return self.at


class Harness:
    """One gate, sync or async, driven the same way."""

    def __init__(self, kind: str, stilebase: FakeStilebase, key: str = INSTALL_KEY, **options: Any) -> None:
        self.kind = kind
        self.stilebase = stilebase
        self.clock = Clock()
        self.errors: list[Exception] = []
        transport = stilebase.transport if kind == "sync" else stilebase.async_transport
        made = GateOptions(
            key=key, api_url=API, transport=transport, on_error=self.errors.append, now=self.clock, clock=self.clock, **options
        )
        self.gate: SyncGate | AsyncGate = SyncGate(made) if kind == "sync" else AsyncGate(made)

    async def check(self, request: GateRequest) -> Any:
        if isinstance(self.gate, SyncGate):
            return await asyncio.to_thread(self.gate.check, request)
        return await self.gate.check(request)

    async def settle(self, hold: Hold) -> Any:
        if isinstance(self.gate, SyncGate):
            return await asyncio.to_thread(self.gate.settle, hold, 200, b"")
        return await self.gate.settle(hold, 200, b"")

    async def settled(self) -> None:
        """Background work done (enroll calls, settings)."""
        if isinstance(self.gate, SyncGate):
            await asyncio.to_thread(self.gate.wait)
        else:
            tasks = set(self.gate._tasks)
            if tasks:
                await asyncio.wait(tasks)

    def enrolled(self) -> list[dict[str, Any]]:
        return [c.body for c in self.stilebase.to("enroll")]


def at(host: str, path: str = "/", agent: str = CHROME, *extra: tuple[str, str]) -> GateRequest:
    return GateRequest("GET", path, (("Host", host), ("User-Agent", agent), *extra), ip="203.0.113.7")


VERIFYING = (200, {"status": "verifying", "retry_seconds": 30})
KINDS = pytest.mark.parametrize("kind", ["sync", "async"])


@KINDS
async def test_enrolls_on_the_first_request_then_decides_with_the_primary(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, REQUIRED_402))
    h = Harness(kind, stilebase)
    decision = await h.check(at("Example.COM:443", "/page", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402
    [enroll] = h.enrolled()
    assert enroll["host"] == "example.com" and len(enroll["nonce"]) == 32
    assert len(stilebase.to("settings")) == 1
    assert stilebase.to("decide")[0].body["request"] == {
        "method": "GET",
        "scheme": "https",
        "path": "/page",
        "host": "example.com",
    }


@KINDS
async def test_decides_every_host_with_the_primary(kind: str) -> None:
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    await h.check(at("staging.example.com", "/x", GPTBOT))
    assert all(c.path == f"/v1/gate/sites/{GATEWAY_ID}/decide" for c in stilebase.to("decide"))
    assert stilebase.to("decide")[-1].body["request"]["host"] == "staging.example.com"
    assert len(h.enrolled()) == 1


@KINDS
async def test_lets_everyone_through_while_the_key_has_no_primary(kind: str) -> None:
    stilebase = FakeStilebase(enroll=VERIFYING)
    h = Harness(kind, stilebase)
    assert await h.check(at("example.com", "/", GPTBOT)) == Pass()
    h.clock.at += 15
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 1
    h.clock.at += 15
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 2
    assert h.enrolled()[0]["nonce"] != h.enrolled()[1]["nonce"]
    assert stilebase.to("settings") == [] and stilebase.to("decide") == []


@KINDS
async def test_reports_the_host_seen_last_at_most_every_10_seconds_keeping_8(kind: str) -> None:
    stilebase = FakeStilebase(enroll=(200, {"status": "verifying", "retry_seconds": 3600}))
    h = Harness(kind, stilebase)
    for i in range(10):
        await h.check(at(f"h{i}.example.com"))
    await h.settled()
    for _ in range(9):
        h.clock.at += 10
        await h.check(at("h9.example.com"))
        await h.settled()
    expected = ["h0", "h9", "h8", "h7", "h6", "h5", "h4", "h3", "h2"]
    assert [e["host"] for e in h.enrolled()] == [f"{x}.example.com" for x in expected]


@KINDS
async def test_answers_the_proof_itself(kind: str) -> None:
    case = VECTORS["challenges"]["answered"][0]
    key = VECTORS["install_keys"]["valid"][0]["key"]
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase, key=key)
    decision = await h.check(at(case["host"], f"/.well-known/stilebase-verify.txt?n={case['n']}&s={case['s']}"))
    assert isinstance(decision, Respond)
    assert (decision.status, decision.body) == (200, case["body"].encode())
    assert dict(decision.headers)["cache-control"] == "no-store"
    assert stilebase.calls == []
    assert isinstance(await h.check(at("example.com", "/.well-known/stilebase-verify.txt")), Pass)


@KINDS
async def test_reports_stilebase_domain_instead_of_the_host(kind: str) -> None:
    h = Harness(kind, FakeStilebase(), domain="Shop.Example.com")
    await h.check(at("10.0.0.5:8080"))
    assert h.enrolled()[0]["host"] == "shop.example.com"
    bad = Harness(kind, FakeStilebase(), domain="https://example.com")
    assert any("STILEBASE_DOMAIN isn't a bare domain" in str(e) for e in bad.errors)


@KINDS
async def test_enrolls_again_when_the_site_key_is_refused(kind: str) -> None:
    rotated_secret = "sbsec_" + "ef" * 32
    rotated = f"sbk_{GATEWAY_ID.replace('-', '')}_{'ef' * 32}"
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.site_secret = rotated_secret  # Stilebase rotated the site's key
    stilebase.enroll = (200, {**READY, "site_key": rotated, "primary": {**PRIMARY, "site_key": rotated}})
    h.clock.at += 1
    await h.check(at("example.com", "/a"))  # refused: 401
    h.clock.at += 10
    await h.check(at("example.com", "/b"))
    await h.settled()
    assert len(h.enrolled()) == 2
    before = len(stilebase.to("decide"))
    await h.check(at("example.com", "/c"))
    last = stilebase.to("decide")[before]
    ts = last.headers["stilebase-timestamp"]
    canonical = "\n".join(["v2", ts, "POST", last.path, hashlib.sha256(_raw(last.body)).hexdigest()])
    assert (
        last.headers["stilebase-signature"]
        == "v2=" + hmac.new(rotated_secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    )


def _raw(body: Any) -> bytes:
    import json

    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()


@KINDS
async def test_settles_with_the_site_it_was_decided_for(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, SETTLE_AFTER))
    h = Harness(kind, stilebase)
    decision = await h.check(at("example.com", "/paid", GPTBOT, ("PAYMENT-SIGNATURE", PAYMENT)))
    assert isinstance(decision, Pass) and decision.hold is not None
    await h.settle(decision.hold)
    assert stilebase.to("settle")[0].body["request"]["host"] == "example.com"


@KINDS
async def test_a_cold_start_passes_after_3_seconds(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, REQUIRED_402), enroll_delay=2.9, settings_delay=0.3)
    h = Harness(kind, stilebase)
    h.gate.options.clock = time.monotonic  # real time: the budget is real
    started = time.monotonic()
    assert isinstance(await h.check(at("example.com", "/", GPTBOT)), Pass)
    assert time.monotonic() - started < 3.2
    await h.settled()
    decision = await h.check(at("example.com", "/", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402


@KINDS
async def test_a_site_key_sends_no_host(kind: str) -> None:
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase, key=KEY)
    await h.check(at("example.com"))
    assert stilebase.to("decide")[0].body["request"] == {"method": "GET", "scheme": "https", "path": "/"}
    assert h.enrolled() == []


@KINDS
async def test_waits_for_a_failed_enroll_calls_retry_after(kind: str) -> None:
    stilebase = FakeStilebase(enroll=(503, {"error": "busy"}), enroll_headers={"retry-after": "120"})
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    h.clock.at += 60
    await h.check(at("example.com"))
    await h.settled()
    assert len(h.enrolled()) == 1
    h.clock.at += 60
    await h.check(at("example.com"))
    await h.settled()
    assert len(h.enrolled()) == 2
