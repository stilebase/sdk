"""The gate for sync sites (WSGI: Flask, Django…): the calls to Stilebase with httpx's Client, the settings refreshed
and the captures sent on background threads.

Unlike the async gate, concurrent requests like each other aren't folded into one question: each thread asks on its
own (a WSGI server's threads would wait on each other's locks, inside their own budget, for little gain)."""

from __future__ import annotations

import queue
import threading
from collections.abc import Sequence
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
from ._http import LIMITS, budget
from ._request import GateRequest


class SyncGate(Engine):
    """`gate.check(request)` says what to do with a request; `gate.settle(...)` settles a held answer; `gate.capture(...)`
    sends a copy. None of them raises. Safe to share between threads."""

    def __init__(self, options: GateOptions | None = None, adapter: str = "sync", **kwargs: Any) -> None:
        super().__init__(options or GateOptions(**kwargs), adapter)
        self._http = httpx.Client(transport=self.options.transport, follow_redirects=False, limits=LIMITS)
        self._captures: queue.Queue[tuple[dict[str, Any], tuple[str, str] | None]] = queue.Queue(CAPTURE_QUEUE)
        self._capturing = False
        self._state = threading.Lock()
        self._busy = threading.Condition()
        self._pending = 0

    def check(self, request: GateRequest) -> Decision:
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
                if holder.site is None and self.cold_wait() > 0:
                    with self._busy:
                        self._busy.wait_for(lambda: holder.site is not None or not self.enrolling, self.cold_wait())
                    cold = self.cold_wait()
            lane = self.lane_of(holder)
            if lane is None:
                return PASS
            site = lane.site  # decided, and any hold settled, for this one
            settings = self._settings(cold, lane)
            before = self.before_asking(request, settings, lane)
            if not isinstance(before, Asking) or settings is None:
                return before if not isinstance(before, Asking) else PASS
            asking = before
            body = with_host(decide_body(request, settings, self.options.assume_https), host)
            budget = settings.settle_timeout if request.payment is not None else settings.timeout
            answer = self._ask("decide", body, site, budget)
            answered = True
            return self.after_asking(request, settings, body, answer, asking, site, lane)
        except Exception as error:
            self.report(error)
            return unknown_payment() if request.payment is not None else PASS
        finally:
            if not answered:  # ended without Stilebase's answer (a fault here): counts nothing
                self.release(asking, lane)

    def settle(self, hold: Hold, status: int, body: bytes) -> Decision:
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
            answer = self._http.post(url, content=data, headers=headers, timeout=budget(settings.settle_timeout))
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
            self._captures.put_nowait((payload, self.capture_site(order)))  # the site that asked for it
            with self._state:
                if self._capturing:
                    return
                self._capturing = True
            self._background(self._send_captures)
        except queue.Full:
            pass
        except Exception as error:
            self.report(error)

    def wait(self, timeout: float = 10.0) -> None:
        """Wait for background refreshes and captures to finish (tests, shutdown)."""
        with self._busy:
            self._busy.wait_for(lambda: self._pending == 0, timeout)

    def close(self) -> None:
        self.wait()
        self._http.close()

    def _ask(self, name: str, body: dict[str, Any], site: tuple[str, str] | None, seconds: float) -> Answer:
        """One call to Stilebase within `budget` seconds for each step (connect, write, read); anything wrong is
        UNUSABLE."""
        try:
            site = site or self.site
            url, data, headers = self.signed_post(name, body, site)
            answer = self._http.post(url, content=data, headers=headers, timeout=budget(seconds))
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

    def _settings(self, wait: float | None, lane: Lane) -> Settings | None:
        """`wait`: what's left of a cold start's budget (install keys): the settings load in the background and this
        request waits at most that long; None: the usual load, at most SETTINGS_TIMEOUT."""
        if lane.settings_at is None and wait is not None:
            with self._state:
                start = not lane.refreshing
                lane.refreshing = True
            if start:
                self._background(lambda: self._refresh(lane))
            if wait > 0:
                with self._busy:
                    self._busy.wait_for(lambda: lane.settings_at is not None, wait)
            return lane.settings
        if lane.settings_at is None:
            if lane.load_lock.acquire(timeout=SETTINGS_TIMEOUT):  # one thread loads; the others wait for it
                try:
                    if lane.settings_at is None:
                        self._load_settings(lane)
                finally:
                    lane.load_lock.release()
        elif self.settings_due(lane):
            with self._state:
                if lane.refreshing:
                    return lane.settings
                lane.refreshing = True
            self._background(lambda: self._refresh(lane))
        return lane.settings

    def _refresh(self, lane: Lane) -> None:
        try:
            self._load_settings(lane)
        finally:
            with self._state:
                lane.refreshing = False

    def _load_settings(self, lane: Lane) -> None:
        site, generation = self.site_and_generation(lane)
        if site is None:  # the site was left before this load started
            return
        try:
            # httpx's sync client has no overall deadline: its steps share the 3 s, so the whole load stays near it (a
            # read that trickles in byte by byte can still run longer: TODO.md).
            timeout = httpx.Timeout(connect=1.0, write=0.5, read=1.0, pool=0.5)
            url = self.api + self.path("settings", site)
            answer = self._http.get(url, headers=self.settings_headers(site), timeout=timeout)
            self.take_settings(answer.status_code, json_body(answer.content), generation, site)
        except Exception as error:
            self.tried_settings(generation, site)
            self.report(error)  # keep the last good settings, if any

    def _enroll(self, host: str, holder: Slot) -> None:
        """Reports a host when one is due (SPEC.md, section 11), on a background thread."""
        target = self.enroll_target(host, holder)
        if target is not None:
            self._background(lambda: self._enroll_call(target))

    def _enroll_call(self, call: EnrollCall) -> None:
        status: int | None = None
        retry_after: str | None = None
        body: Any = None
        try:
            url, data, headers = self.enroll_post(call.host)
            # Steps sharing the 3 s, as the settings' load.
            timeout = httpx.Timeout(connect=1.0, write=0.5, read=1.0, pool=0.5)
            answer = self._http.post(url, content=data, headers=headers, timeout=timeout)
            status, retry_after, body = answer.status_code, answer.headers.get("retry-after"), json_body(answer.content)
        except Exception as error:
            self.report(error)
        finally:
            self.take_enroll(call, status, retry_after, body)

    def _send_captures(self) -> None:
        while True:
            with self._state:  # checked and released together: a copy queued meanwhile is never left behind
                try:
                    payload, site = self._captures.get_nowait()
                except queue.Empty:
                    self._capturing = False
                    return
            if site is None:
                continue
            try:
                url, data, headers = self.signed_post("captures", payload, site)
                self._http.post(url, content=data, headers=headers, timeout=CAPTURE_TIMEOUT)
            except Exception as error:
                self.report(error)

    def _background(self, work: Any) -> None:
        with self._busy:
            self._pending += 1

        def run() -> None:
            try:
                work()
            except Exception as error:
                self.report(error)
            finally:
                with self._busy:
                    self._pending -= 1
                    self._busy.notify_all()

        threading.Thread(target=run, daemon=True, name="stilebase-gate").start()
