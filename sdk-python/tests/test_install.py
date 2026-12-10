"""Install keys (SPEC.md, section 11): the shared cases, and both gates against a fake Stilebase."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import threading
import time
from typing import Any
from urllib.parse import quote

import pytest

from stilebase_sdk.gate import AsyncGate, GateOptions, GateRequest, Hold, Pass, Respond, SyncGate
from stilebase_sdk.gate._install import (
    EnrollAnswer,
    Primary,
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
    SECRET,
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
    assert failed_retry_seconds(503, "9" * 5000) == 3600  # never int()'s digit limit


def test_reads_any_enroll_answer_without_raising() -> None:
    assert not read_enroll_answer({"status": ["ready"]}).readable
    assert not read_enroll_answer({"status": {"a": 1}}).readable
    assert read_enroll_answer({"status": "waiting", "retry_seconds": 10**400}).ask_again_seconds == 86400


def test_never_shows_a_site_key_or_secret_in_its_repr() -> None:
    primary = Primary("example.com", GATEWAY_ID, SECRET, KEY)
    shown = repr(primary) + repr(EnrollAnswer(primary, 60, primary))
    assert SECRET not in shown and KEY not in shown


def test_a_refusal_waits_for_an_enroll_answer_being_taken() -> None:
    """Sync gates: a refusal on one thread is never overwritten by an enroll answer taken on another meanwhile."""
    gate = SyncGate(GateOptions(key=INSTALL_KEY, api_url=API, on_error=lambda _: None))
    gate.adopt(Primary("example.com", GATEWAY_ID, SECRET, KEY))
    site = gate.site
    with gate._enroll_lock:  # an enroll answer being taken
        refusal = threading.Thread(target=gate.refused, args=(site,))
        refusal.start()
        refusal.join(0.05)
        assert refusal.is_alive()
        gate.primary_ask_at = 3600.0  # what the answer writes
    refusal.join()
    assert gate.primary_ask_at == 0.0
    gate.close()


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
    assert enroll["host"] == "example.com" and len(enroll["nonce"]) == 32 and enroll["source"] == "request"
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
async def test_keeps_8_hosts_and_reports_the_one_seen_most(kind: str) -> None:
    stilebase = FakeStilebase(enroll=(200, {"status": "verifying", "retry_seconds": 3600}))
    h = Harness(kind, stilebase)
    await h.check(at("r0.example.com"))  # reported at once
    for _ in range(3):
        await h.check(at("example.com"))
    for i in range(1, 21):  # made-up hosts, each seen once
        await h.check(at(f"r{i}.example.com"))
    await h.settled()
    h.clock.at += 10
    await h.check(at("r21.example.com"))
    await h.settled()
    # The real host, seen three times, outlasts twenty made-up ones and is asked about first.
    assert [e["host"] for e in h.enrolled()] == ["r0.example.com", "example.com"]
    for _ in range(7):
        h.clock.at += 10
        await h.check(at("r21.example.com"))
        await h.settled()
    reported = [e["host"] for e in h.enrolled()]
    assert len(reported) == 9 and len(set(reported[1:])) == 8
    assert reported[2:4] == ["r21.example.com", "r20.example.com"]
    h.clock.at += 10
    await h.check(at("r21.example.com"))
    await h.settled()
    assert len(h.enrolled()) == 9  # all 8 asked: nothing due before the hour


@KINDS
async def test_finds_the_sites_own_host_however_often_made_up_hosts_are_sent(kind: str) -> None:
    stilebase = FakeStilebase(enroll=(200, {"status": "failed", "retry_seconds": 3600}))
    h = Harness(kind, stilebase)
    for _ in range(2):
        for i in range(8):  # each seen twice
            await h.check(at(f"junk{i}.test"))
    await h.settled()
    for k in range(12):
        h.clock.at += 10
        await h.check(at(f"junk{k % 8}.test"))
        await h.check(at("example.com"))
        await h.settled()
    assert "example.com" in [e["host"] for e in h.enrolled()]


@KINDS
async def test_with_a_revoked_key_waits_an_hour_however_many_calls_are_refused(kind: str) -> None:
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.settings_answer = (401, {})
    stilebase.decide = (401, {})
    stilebase.enroll = (401, {})
    for _ in range(100):
        h.clock.at += 31  # past every 30-second wait, for 50 minutes
        await h.check(at("example.com", "/", GPTBOT))
        await h.settled()
    assert len(h.enrolled()) == 2  # the first, and one after the site key was refused


@KINDS
async def test_after_a_failed_enroll_call_asks_about_no_host_until_its_wait_is_over(kind: str) -> None:
    stilebase = FakeStilebase(enroll=(429, {}), enroll_headers={"retry-after": "600"})
    h = Harness(kind, stilebase)
    for i in range(50):
        await h.check(at(f"h{i % 5}.example.com"))
        await h.settled()
        h.clock.at += 10  # 500 seconds in all
    assert len(h.enrolled()) == 1
    h.clock.at += 100
    await h.check(at("h0.example.com"))
    await h.settled()
    assert len(h.enrolled()) == 2


@KINDS
async def test_asks_about_the_sites_own_host_no_sooner_than_its_retry(kind: str) -> None:
    stilebase = FakeStilebase(enroll=(200, {"status": "waiting", "retry_seconds": 600, "reason": "Add it?"}))
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    await h.settled()
    for i in range(30):
        h.clock.at += 5  # two new made-up hosts every 10 seconds, and the site's own
        await h.check(at(f"r{i}.example.com"))
        await h.check(at("example.com"))
        await h.settled()
    assert [e["host"] for e in h.enrolled()].count("example.com") == 1


def test_settings_for_a_site_the_gate_has_left_never_apply() -> None:
    gate = SyncGate(GateOptions(key=INSTALL_KEY, api_url=API, on_error=lambda _: None))
    gate.adopt(Primary("example.com", GATEWAY_ID, SECRET, KEY))
    site, generation = gate.site_and_generation()
    gate.adopt(Primary("example.com", "11111111-2222-4333-8444-555555555555", SECRET, ""))  # moved meanwhile
    gate.take_settings(200, {"enabled": False}, generation, site)
    assert gate.settings is None and gate.settings_at is None  # the new site's are loaded afresh
    gate.close()


@KINDS
@pytest.mark.parametrize("body", [{"status": "surprise"}, "<html>Bad gateway</html>", {"status": ["ready"]}])
async def test_takes_an_answer_it_cant_read_as_a_failed_call_for_every_host(kind: str, body: Any) -> None:
    stilebase = FakeStilebase(enroll=(200, body))
    h = Harness(kind, stilebase)
    await h.check(at("a.example.com"))
    await h.settled()
    for i in range(5):
        h.clock.at += 10
        await h.check(at(f"h{i}.example.com"))
        await h.settled()
    assert len(h.enrolled()) == 1  # a minute for the whole key
    h.clock.at += 15
    await h.check(at("h0.example.com"))
    await h.settled()
    assert len(h.enrolled()) == 2


@KINDS
async def test_asks_again_soon_when_its_site_key_is_refused_while_an_enroll_call_is_out(kind: str) -> None:
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.enroll_delay = 0.05  # the hourly call is out; its answer has the old key
    stilebase.decide = (401, {})  # rotated meanwhile
    h.clock.at += 3600
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 2
    h.clock.at += 10
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 3  # not an hour later


@KINDS
async def test_enrolls_again_at_once_when_its_site_is_gone(kind: str) -> None:
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    assert len(h.enrolled()) == 1
    stilebase.settings_answer = (404, {})
    h.clock.at += 301  # the settings due again
    await h.check(at("example.com"))
    await h.settled()
    h.clock.at += 1
    await h.check(at("example.com"))
    await h.settled()
    assert len(h.enrolled()) == 2


@KINDS
async def test_follows_a_later_refusal_of_a_key_it_got_back_and_that_worked(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, REQUIRED_402))
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.decide = (401, {})  # refused, answered with the same key
    h.clock.at += 1
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    h.clock.at += 11
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 2
    stilebase.decide = (200, REQUIRED_402)  # the key works
    h.clock.at += 11
    await h.check(at("example.com", "/", GPTBOT))
    stilebase.decide = (401, {})  # rotated later
    h.clock.at += 11
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    h.clock.at += 11
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 3  # followed at once, not an hour later


def test_judges_each_enroll_answer_by_its_own_call() -> None:
    """A slow call still out when the next begins: its answer is judged by what held when it began."""
    clock = Clock()
    gate = SyncGate(GateOptions(key=INSTALL_KEY, api_url=API, on_error=lambda _: None, clock=clock, now=clock))
    gate.adopt(Primary("example.com", GATEWAY_ID, SECRET, KEY))
    first = gate.enroll_target("example.com")
    assert first is not None and not first.answering
    gate.refused(gate.site)
    clock.at += 11
    second = gate.enroll_target("example.com")
    assert second is not None and second.answering
    gate.take_enroll(first, 200, None, {"status": "waiting", "retry_seconds": 600})  # begun before the refusal
    assert gate.site is not None  # kept: only the answer to the refusal may leave it
    assert gate.enrolling  # the second call is still out
    gate.close()


@KINDS
async def test_leaves_its_site_only_on_the_answer_to_a_refusal(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, REQUIRED_402))
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.decide = (401, {})  # a refusal, answered with the same key
    h.clock.at += 1
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    h.clock.at += 11  # enroll calls at most every 10 seconds
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 2
    stilebase.decide = (200, REQUIRED_402)
    stilebase.enroll = (200, {"status": "verifying", "retry_seconds": 600})  # later: none named
    h.clock.at += 3600
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == 3
    h.clock.at += 1
    decision = await h.check(at("example.com", "/", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402  # kept


@KINDS
async def test_follows_refusals_again_for_a_site_held_again(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, REQUIRED_402))
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.settings_answer = (404, {})  # archived: left
    stilebase.enroll = (200, {"status": "waiting", "retry_seconds": 30})
    h.clock.at += 301
    await h.check(at("example.com"))
    await h.settled()
    h.clock.at += 1
    await h.check(at("example.com"))
    await h.settled()
    assert h.gate.site is None
    stilebase.settings_answer = FakeStilebase().settings_answer  # restored, the same key
    stilebase.enroll = FakeStilebase().enroll
    h.clock.at += 31
    await h.check(at("example.com"))
    await h.settled()
    assert h.gate.site is not None
    calls = len(h.enrolled())
    stilebase.decide = (401, {})  # rotated
    h.clock.at += 1
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    h.clock.at += 11  # enroll calls at most every 10 seconds
    await h.check(at("example.com", "/", GPTBOT))
    await h.settled()
    assert len(h.enrolled()) == calls + 1  # followed at once, not after retry_seconds


@KINDS
async def test_leaves_its_site_when_its_key_is_refused_and_stilebase_names_none_now(kind: str) -> None:
    stilebase = FakeStilebase()
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    stilebase.settings_answer = (404, {})  # archived
    stilebase.enroll = (200, {"status": "waiting", "retry_seconds": 600})  # no primary now
    h.clock.at += 301
    await h.check(at("example.com"))
    await h.settled()
    h.clock.at += 1
    await h.check(at("example.com"))
    await h.settled()
    assert len(h.enrolled()) == 2
    decides = len(stilebase.to("decide"))
    h.clock.at += 11
    assert isinstance(await h.check(at("shop.example.org", "/", GPTBOT)), Pass)
    await h.settled()
    assert len(stilebase.to("decide")) == decides  # no site: nobody asked about
    assert h.enrolled()[-1]["host"] == "shop.example.org"  # the host it serves, reported


@KINDS
async def test_with_stilebase_domain_decides_only_with_its_own_site(kind: str) -> None:
    stilebase = FakeStilebase(
        enroll=(200, {"status": "verifying", "retry_seconds": 30, "primary": PRIMARY}), decide=(200, REQUIRED_402)
    )
    h = Harness(kind, stilebase, domain="shop.example.com")
    assert isinstance(await h.check(at("shop.example.com", "/", GPTBOT)), Pass)
    assert stilebase.to("decide") == []  # another site's primary isn't this one's
    stilebase.enroll = (200, {**READY, "primary": {**PRIMARY, "host": "other.example.com"}})
    h.clock.at += 30
    await h.check(at("shop.example.com", "/", GPTBOT))
    await h.settled()
    decision = await h.check(at("shop.example.com", "/", GPTBOT))
    assert isinstance(decision, Respond) and decision.status == 402
    h.clock.at += 3600
    await h.check(at("shop.example.com", "/", GPTBOT))
    await h.settled()
    assert h.enrolled()[-1]["host"] == "shop.example.com"  # asked again about its own domain


def test_gate_options_keep_0_2s_positional_order() -> None:
    options = GateOptions(KEY, "https://stilebase.example")
    assert (options.api_url, options.domain) == ("https://stilebase.example", None)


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
    assert (h.enrolled()[0]["host"], h.enrolled()[0]["source"]) == ("shop.example.com", "domain")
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
async def test_never_remembers_a_pass_the_old_site_gave_after_a_switch(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, {"action": "pass", "remember": {"seconds": 600}}))
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    other = Primary("example.com", "11111111-2222-4333-8444-555555555555", SECRET, "")  # the fake checks the secret
    if isinstance(h.gate, SyncGate):
        asked = h.gate._ask

        def ask_then_switch(*args: Any) -> Any:
            answer = asked(*args)
            h.gate.adopt(other)  # an enroll answer named another primary while decide was out
            return answer

        h.gate._ask = ask_then_switch  # type: ignore[method-assign,assignment]
    else:
        asked_async = h.gate._ask

        async def ask_then_switch_async(*args: Any) -> Any:
            answer = await asked_async(*args)
            h.gate.adopt(other)
            return answer

        h.gate._ask = ask_then_switch_async  # type: ignore[method-assign,assignment]
    before = len(stilebase.to("decide"))
    await h.check(at("example.com", "/", GPTBOT))
    await h.check(at("example.com", "/", GPTBOT))
    assert len(stilebase.to("decide")) == before + 2  # the old site's pass wasn't remembered for the new one


@KINDS
async def test_a_hold_keeps_the_site_that_decided_it_when_the_primary_changes_meanwhile(kind: str) -> None:
    stilebase = FakeStilebase(decide=(200, SETTLE_AFTER))
    h = Harness(kind, stilebase)
    await h.check(at("example.com"))
    decided_for = h.gate.site
    other = Primary("example.com", "11111111-2222-4333-8444-555555555555", "sbsec_" + "12" * 32, "")
    if isinstance(h.gate, SyncGate):
        asked = h.gate._ask

        def ask_then_switch(*args: Any) -> Any:
            answer = asked(*args)
            h.gate.adopt(other)  # an enroll answer named another primary while decide was out
            return answer

        h.gate._ask = ask_then_switch  # type: ignore[method-assign,assignment]
    else:
        asked_async = h.gate._ask

        async def ask_then_switch_async(*args: Any) -> Any:
            answer = await asked_async(*args)
            h.gate.adopt(other)
            return answer

        h.gate._ask = ask_then_switch_async  # type: ignore[method-assign,assignment]
    decision = await h.check(at("example.com", "/paid", GPTBOT, ("PAYMENT-SIGNATURE", PAYMENT)))
    assert isinstance(decision, Pass) and decision.hold is not None
    assert decision.hold.site == decided_for != h.gate.site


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
