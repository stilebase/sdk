"""The gate for async sites (ASGI: FastAPI, Starlette, Litestar…): the calls to Stilebase with httpx's AsyncClient,
the settings refreshed and the captures sent in background tasks."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine, Sequence
from typing import Any

import httpx

from ._core import (
    CAPTURE_QUEUE,
    CAPTURE_TIMEOUT,
    NOT_ASKED,
    PASS,
    SETTINGS_TIMEOUT,
    UNUSABLE,
    Answer,
    Asking,
    Capture,
    Copy,
    Decision,
    Engine,
    EnrollCall,
    GateOptions,
    Hold,
    Lane,
    Settings,
    Slot,
    capture_body,
    decide_body,
    delivery,
    holdable,
    json_body,
    not_payable,
    read_answer,
    unknown_payment,
    with_host,
)
from ._http import KEEP_CONNECTING, LIMITS, budget, kept
from ._request import GateRequest, parse_ip

COLLECT_HEADER = "stilebase-collect"  # AgentView's signed collector (SPEC.md section 4)


class AsyncGate(Engine):
    """`await gate.check(request)` says what to do with a request; `await gate.settle(...)` settles a held answer;
    `gate.capture(...)` sends a copy. None of them raises."""

    def __init__(self, options: GateOptions | None = None, adapter: str = "async", **kwargs: Any) -> None:
        super().__init__(options or GateOptions(**kwargs), adapter)
        self._http: httpx.AsyncClient | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        # per gateway (Lane.asking), GET/HEAD alike, no payment: one question at a time (the future, when it was asked)
        self._captures: asyncio.Queue[tuple[dict[str, Any], tuple[str, str] | None]] | None = None
        self._capturing: asyncio.Task[None] | None = None
        self._first_enroll: asyncio.Task[None] | None = None

    async def check(self, request: GateRequest) -> Decision:
        if not self.active:
            return PASS
        asking: Asking | None = None
        answered = False
        host: str | None = None
        lane: Lane | None = None
        try:
            cold: float | None = None
            holder = self.fallback
            if self.install is not None:
                # A listed domain is decided with its own site, never another's (SPEC.md section 11).
                host, holder = self.slot_for(request)
                if self.passes_unlisted(holder):
                    return PASS
                proof = self.proof(request, host)
                if proof is not None:
                    return proof
                self._enroll(host, holder)
                # A cold start waits for its first enroll call and then the settings, within SETTINGS_TIMEOUT in all.
                if holder.site is None and self._first_enroll is not None and self.cold_wait() > 0:
                    await asyncio.wait({self._first_enroll}, timeout=self.cold_wait())
                    cold = self.cold_wait()
            lane = self.lane_of(holder)
            if lane is None:
                return PASS
            site = lane.site  # decided, and any hold settled, for this one
            settings = await self._settings(cold, lane)
            before = self.before_asking(request, settings, lane)
            if not isinstance(before, Asking) or settings is None:
                return before if not isinstance(before, Asking) else PASS
            asking = before
            body = with_host(decide_body(request, settings, self.options.assume_https), host)
            payment = request.payment is not None
            collector = bool(request.header(COLLECT_HEADER))
            # visitors without an address aren't told apart, nor requests whose headers name another page
            alone = parse_ip(request.ip) is None or request.names_another_page
            if payment or collector or alone or request.method.upper() not in ("GET", "HEAD") or asking.probe:
                # Only reads without a payment share an answer; a probe asks alone; Stilebase's AgentView collector
                # never shares one (its pass is its own, and a visitor's 402 isn't its answer), nor a request without
                # an address.
                answer = await self._ask("decide", body, site, settings.settle_timeout if payment else settings.timeout)
                answered = True
                return self.after_asking(request, settings, body, answer, asking, site, lane)
            key = f"{request.method.upper()} {asking.key}"
            loop = asyncio.get_running_loop()
            asking_now = lane.asking
            shared = asking_now.get(key)
            if shared is not None and loop.time() - shared[1] > settings.timeout:
                # Waiting longer than its budget: the runtime may have cancelled it. Forgotten; this one asks again.
                asking_now.pop(key, None)
                shared = None
            if shared is not None:  # another request like this one is being asked about: its answer is ours
                self.release(asking, lane)  # waiting on another's decision: this one asks nothing, counts nothing
                asking = None
                try:
                    answer = await asyncio.wait_for(asyncio.shield(shared[0]), settings.timeout)
                except asyncio.TimeoutError:
                    answer = UNUSABLE
                return self.after_asking(request, settings, body, answer, None, site, lane) if answer.usable else PASS
            future: asyncio.Future[Answer] = loop.create_future()
            asking_now[key] = (future, loop.time())
            answer = UNUSABLE  # what waiters get if this request is cancelled: they pass, and nothing is counted
            try:
                answer = await self._ask("decide", body, site, settings.timeout)
                answered = True
            finally:
                if asking_now.get(key, (None, 0.0))[0] is future:
                    asking_now.pop(key, None)
                if not future.done():
                    future.set_result(answer)
            return self.after_asking(request, settings, body, answer, asking, site, lane)
        except Exception as error:
            self.report(error)
            return unknown_payment() if request.payment is not None else PASS
        finally:
            if not answered:  # ended without Stilebase's answer (cancelled, a fault here): counts nothing
                self.release(asking, lane)

    async def settle(self, hold: Hold, status: int, body: bytes) -> Decision:
        """The site answered a paid request (`body` its whole body, held): settle it (SPEC.md, section 7). `Pass`: send
        the held answer with its `response_headers`; anything else: send that instead."""
        if len(body) > hold.max_bytes or not holdable(status):
            return not_payable()
        try:
            site = self.hold_site(hold)
            if site is None:
                return unknown_payment()
            settings = self.settings_of(site) or Settings()  # dropped meanwhile: the payment is still settled
            url, data, headers = self.signed_post("settle", {**hold.body, "delivery": delivery(status, body)}, site)
            request = self.http.post(url, content=data, headers=headers, timeout=budget(settings.settle_timeout))
            answer = await asyncio.wait_for(request, settings.settle_timeout)
            if answer.status_code in (401, 404):
                self.refused(site)
            elif answer.status_code == 200:
                self.accepted(site)
            return self.settled(answer.status_code, json_body(answer.content))
        except Exception as error:
            self.report(error)
            return unknown_payment()

    def capture(self, order: Capture, status: int, headers: Sequence[tuple[str, str]], copy: Copy, ttfb_ms: int) -> None:
        """Send a copy of the site's answer in the background (SPEC.md, section 9): one at a time, at most
        CAPTURE_QUEUE waiting, the rest and any failure dropped."""
        try:
            payload = capture_body(order.token, status, headers, copy.body, copy.size, copy.truncated, ttfb_ms)
            if self._captures is None:
                self._captures = asyncio.Queue(CAPTURE_QUEUE)
            self._captures.put_nowait((payload, self.capture_site(order)))  # the site that asked for it
            if self._capturing is None or self._capturing.done():
                self._capturing = self._spawn(self._send_captures())
        except asyncio.QueueFull:
            pass
        except Exception as error:
            self.report(error)

    async def aclose(self) -> None:
        """Wait for background work, then close the HTTP client (e.g. at shutdown, or in tests)."""
        if self._tasks:
            await asyncio.wait(set(self._tasks))
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    @property
    def http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(transport=self.options.transport, follow_redirects=False, limits=LIMITS)
        return self._http

    async def _ask(self, name: str, body: dict[str, Any], site: tuple[str, str] | None, seconds: float) -> Answer:
        """One call to Stilebase within `seconds`, connecting included; anything wrong is UNUSABLE. Past its budget the
        call isn't cancelled: it runs on in the background (at most KEEP_CONNECTING), keeping its connection."""
        try:
            site = site or self.site
            url, data, headers = self.signed_post(name, body, site)
            post = self.http.post(url, content=data, headers=headers, timeout=kept(seconds))  # httpx's: per step
            call = asyncio.get_running_loop().create_task(asyncio.wait_for(post, max(seconds, KEEP_CONNECTING)))
            self._tasks.add(call)
            call.add_done_callback(_settled_quietly)
            call.add_done_callback(self._tasks.discard)
            done, _ = await asyncio.wait({call}, timeout=seconds)  # a request cancelled meanwhile never cancels the call
            if not done:
                self.report(TimeoutError(f"Stilebase didn't answer within {round(seconds * 1000)} ms"))
                return UNUSABLE
            answer = call.result()
            if answer.status_code in (401, 404):
                self.refused(site)
            elif answer.status_code == 200:
                self.accepted(site)
            return read_answer(answer.status_code, json_body(answer.content))
        except httpx.PoolTimeout as error:
            self.report(error)
            return NOT_ASKED  # waiting for a free connection is the gate's own wait: the breaker ignores it
        except Exception as error:
            self.report(error)
            return UNUSABLE

    async def _settings(self, wait: float | None, lane: Lane) -> Settings | None:
        """`wait`: what's left of a cold start's budget (install keys); None: the usual SETTINGS_TIMEOUT."""
        if lane.settings_at is None:
            seconds = SETTINGS_TIMEOUT + 0.1 if wait is None else wait
            load = self._load(lane)
            if seconds > 0:
                await asyncio.wait({load}, timeout=seconds)  # this request's deadline, never the load's
        elif self.settings_due(lane):
            self._load(lane)
        return lane.settings

    # The load runs as a task of its own: a request waiting on it that is cancelled (its client gone) never cancels it.
    def _load(self, lane: Lane) -> asyncio.Task[None]:
        if lane.loading is None or lane.loading.done():
            lane.loading = self._spawn(self._load_settings(lane))
        task: asyncio.Task[None] = lane.loading
        return task

    async def _load_settings(self, lane: Lane) -> None:
        site, generation = self.site_and_generation(lane)
        if site is None:  # the site was left before this load started
            return
        try:
            url = self.api + self.path("settings", site)
            fetch = self.http.get(url, headers=self.settings_headers(site), timeout=SETTINGS_TIMEOUT)
            answer = await asyncio.wait_for(fetch, SETTINGS_TIMEOUT)  # 3 s in all, however slowly it arrives
            self.take_settings(answer.status_code, json_body(answer.content), generation, site)
        except Exception as error:
            self.tried_settings(generation, site)
            self.report(error)  # keep the last good settings, if any

    def _enroll(self, host: str, holder: Slot) -> None:
        """Reports a host when one is due (SPEC.md, section 11), in a task of its own."""
        target = self.enroll_target(host, holder)
        if target is not None:
            task = self._spawn(self._enroll_call(target))
            if self._first_enroll is None:
                self._first_enroll = task

    async def _enroll_call(self, call: EnrollCall) -> None:
        status: int | None = None
        retry_after: str | None = None
        body: Any = None
        try:
            url, data, headers = self.enroll_post(call.host)
            posting = self.http.post(url, content=data, headers=headers, timeout=SETTINGS_TIMEOUT)
            answer = await asyncio.wait_for(posting, SETTINGS_TIMEOUT)
            status, retry_after, body = answer.status_code, answer.headers.get("retry-after"), json_body(answer.content)
        except Exception as error:
            self.report(error)
        finally:
            self.take_enroll(call, status, retry_after, body)

    async def _send_captures(self) -> None:
        assert self._captures is not None
        while not self._captures.empty():
            payload, site = self._captures.get_nowait()
            try:
                if site is None:
                    continue
                url, data, headers = self.signed_post("captures", payload, site)
                request = self.http.post(url, content=data, headers=headers, timeout=CAPTURE_TIMEOUT)
                await asyncio.wait_for(request, CAPTURE_TIMEOUT)
            except Exception as error:
                self.report(error)

    def _spawn(self, work: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        task = asyncio.get_running_loop().create_task(work)
        self._tasks.add(task)  # keep a reference until it's done, or it may be collected mid-flight
        task.add_done_callback(self._tasks.discard)
        return task


def _settled_quietly(task: asyncio.Task[Any]) -> None:
    """A call the gate stopped waiting for may fail later: its error is the gate's to ignore (it was reported, or it
    answered after its request had gone on)."""
    if not task.cancelled():
        task.exception()
