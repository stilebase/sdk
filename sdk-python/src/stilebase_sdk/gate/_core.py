"""The gate, sans IO (SPEC.md): forward each request to Stilebase, do what the answer says, let everything through when
anything goes wrong. Everything here is shared by the async driver (ASGI) and the sync one (WSGI, Django); they only
do the calls."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any, TypeGuard

from .._version import PACKAGE, VERSION
from ._install import (
    EnrollAnswer,
    Primary,
    bare_domain,
    failed_retry_seconds,
    listed_domain,
    new_nonce,
    normalize_host,
    parse_domains,
    parse_install_key,
    proof_answer,
    read_enroll_answer,
    site_for,
)
from ._request import JS_WHITESPACE, GateRequest, normalize_ip
from ._signing import parse_site_key, signed_headers

DEFAULT_API_URL = "https://stilebase.com"
SETTINGS_VERSION = 1
SETTINGS_TIMEOUT = 3.0  # the first request waits at most this long for the settings
MIN_REFRESH = 30.0
RETRY_WITHOUT_SETTINGS = 30.0
MAX_HEADERS = 100
UNKNOWN_RETRY = 5
CAPTURE_QUEUE = 20
CAPTURE_TIMEOUT = 10.0
# Install keys (SPEC.md, section 11)
ENROLL_EVERY = 10.0  # at most one enroll call this often
MAX_HOSTS = 8  # hosts kept while the key has no primary, the least often seen out
MAX_DROPPED = 64  # dropped hosts whose wait is kept, should they come back
CAPTURE_SITES = 256  # captures asked for whose site is kept until they're sent

logger = logging.getLogger("stilebase_sdk.gate")


@dataclass
class GateOptions:
    """How the gate runs. Everything has a default; most sites set nothing (the key comes from STILEBASE_KEY)."""

    key: str | None = field(default=None, repr=False)  # the site key (sbk_…) or install key (sbi_…); default: STILEBASE_KEY
    api_url: str | None = None  # Stilebase's API; default: STILEBASE_API_URL, else https://stilebase.com
    disabled: bool | None = None  # every request passes, nothing is asked; default: STILEBASE_DISABLED
    assume_https: bool = True  # send scheme https whatever the app sees (behind a TLS-terminating proxy)
    on_error: Callable[[Exception], None] | None = None  # default: a warning on this logger, at most once a minute each
    now: Callable[[], float] = field(default=time.time)  # the time of day, for signing calls only (tests set it)
    clock: Callable[[], float] = field(default=time.monotonic)  # every interval: never goes back (tests set it)
    transport: Any = None  # for tests: an httpx transport
    domain: str | None = None  # with an install key: the site's domain, reported instead of each request's host
    # With an install key: the domains this gate serves, each decided with its own site (comma or space separated, or a
    # list); default: STILEBASE_DOMAINS
    domains: str | Sequence[str] | None = None


@dataclass(frozen=True)
class Settings:
    """What a gate runs on: GET /v1/gate/sites/{id}/settings (SPEC.md, section 3; conformance `settings`)."""

    enabled: bool = True
    refresh_seconds: int = 300
    timeout_ms: int = 1000
    settle_timeout_ms: int = 65_000
    breaker_failures: int = 5
    breaker_open_seconds: int = 30
    remember_by: tuple[str, ...] = ("client_ip", "user-agent", "path")
    cache_max_entries: int = 10_000
    strip_headers: tuple[str, ...] = ()
    forward_cookies: tuple[str, ...] = ()
    skip_prefixes: tuple[str, ...] = ()
    skip_extensions: tuple[str, ...] = ()
    max_bytes: int = 10 * 1024 * 1024

    @property
    def timeout(self) -> float:
        return self.timeout_ms / 1000

    @property
    def settle_timeout(self) -> float:
        return self.settle_timeout_ms / 1000

    @classmethod
    def parse(cls, value: Any) -> Settings | None:
        """Settings as Stilebase sent them: None (everyone passes) unless `settings_version` is 1 and `enabled` a
        boolean; any other field missing, of the wrong type or (a number) not a positive integer takes its default."""
        if not isinstance(value, dict):
            return None
        version = value.get("settings_version")
        if not (_integral(version) and version == SETTINGS_VERSION) or not isinstance(value.get("enabled"), bool):
            return None
        d = cls()
        breaker = _object(value.get("breaker"))
        skip = _object(value.get("skip_paths"))
        settle = _object(value.get("settle_after"))
        return cls(
            enabled=value["enabled"],
            refresh_seconds=positive_integer(value.get("refresh_seconds"), d.refresh_seconds),
            timeout_ms=positive_integer(value.get("timeout_ms"), d.timeout_ms),
            settle_timeout_ms=positive_integer(value.get("settle_timeout_ms"), d.settle_timeout_ms),
            breaker_failures=positive_integer(breaker.get("failures"), d.breaker_failures),
            breaker_open_seconds=positive_integer(breaker.get("open_seconds"), d.breaker_open_seconds),
            remember_by=_strings(value.get("remember_by"), d.remember_by) or d.remember_by,
            cache_max_entries=positive_integer(value.get("cache_max_entries"), d.cache_max_entries),
            strip_headers=_strings(value.get("strip_headers"), ()),
            forward_cookies=_strings(value.get("forward_cookies"), ()),
            skip_prefixes=_strings(skip.get("prefixes"), ()),
            skip_extensions=_strings(skip.get("extensions"), ()),
            max_bytes=positive_integer(settle.get("max_bytes"), d.max_bytes),
        )

    def read(self) -> dict[str, Any]:
        """The settings as conformance `settings` writes them, every default filled in."""
        return {
            "settings_version": SETTINGS_VERSION,
            "enabled": self.enabled,
            "refresh_seconds": self.refresh_seconds,
            "timeout_ms": self.timeout_ms,
            "settle_timeout_ms": self.settle_timeout_ms,
            "breaker": {"failures": self.breaker_failures, "open_seconds": self.breaker_open_seconds},
            "remember_by": list(self.remember_by),
            "cache_max_entries": self.cache_max_entries,
            "strip_headers": list(self.strip_headers),
            "forward_cookies": list(self.forward_cookies),
            "skip_paths": {"prefixes": list(self.skip_prefixes), "extensions": list(self.skip_extensions)},
            "settle_after": {"max_bytes": self.max_bytes},
        }


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _integral(value: Any) -> TypeGuard[int | float]:
    """An integer as JSON carries one (600 or 600.0, as JavaScript reads both); never a boolean."""
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and value.is_integer())


def positive_integer(value: Any, default: int) -> int:
    """A positive integer, or `default`."""
    return int(value) if _integral(value) and value > 0 else default


def _strings(value: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    """A list of strings, or `default` (a list holding anything else is of the wrong type)."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return default
    return tuple(value)


# Decisions an adapter acts on.


@dataclass(frozen=True)
class Capture:
    """Copy the site's answer to this request and send it to Stilebase (SPEC.md, section 9)."""

    token: str
    max_bytes: int


@dataclass(frozen=True)
class Hold:
    """Hold the site's answer, then `settle` it (SPEC.md, section 7)."""

    body: dict[str, Any]  # the decide body, sent again with the delivery
    max_bytes: int
    site: tuple[str, str] | None = field(default=None, repr=False)  # the site it was decided for (install keys)


@dataclass(frozen=True)
class Pass:
    """Let the request through: set `response_headers` on the site's answer; `hold` it for settling; `capture` it."""

    response_headers: Mapping[str, str] = field(default_factory=dict)
    hold: Hold | None = None
    capture: Capture | None = None


@dataclass(frozen=True)
class Respond:
    """Answer the request with this instead of the site (built only by `respond`, `unknown_payment`, `not_payable`)."""

    status: int
    headers: dict[str, str]  # names lowercased
    body: bytes


Decision = Pass | Respond
PASS = Pass()


# What a gate sends (SPEC.md, section 10; conformance `answers_sent`). Every adapter builds its answers with these.

BODILESS = frozenset({204, 205, 304})
_NOT_COPIED = frozenset({"set-cookie", "set-cookie2"})  # cookies the site sets never go to Stilebase


def body_allowed(status: int) -> bool:
    """Whether an answer with this status carries a body (never 204, 205 or 304, whoever answered)."""
    return status not in BODILESS


def merge_headers(site: Sequence[tuple[str, str]], *overlays: Mapping[str, str]) -> list[tuple[str, str]]:
    """The site's headers, then each overlay's: a header in an overlay replaces every header of the same name
    (case-insensitive) where the first of them stood, or comes last; names lowercased. Later overlays win (settle's
    over decide's)."""
    merged = [(name.lower(), value) for name, value in site]
    for overlay in overlays:
        for name, value in overlay.items():
            lowered = name.lower()
            first = next((i for i, (n, _) in enumerate(merged) if n == lowered), None)
            if first is None:
                merged.append((lowered, value))
                continue
            merged[first] = (lowered, value)
            merged = [pair for i, pair in enumerate(merged) if i == first or pair[0] != lowered]
    return merged


def capture_headers(headers: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    """The headers a capture copies: names lowercased, never `Set-Cookie`."""
    return [(name.lower(), value) for name, value in headers if name.lower() not in _NOT_COPIED]


def respond(status: int, headers: Mapping[str, str], body: str | bytes) -> Respond:
    """Stilebase's `respond`: its status, headers and body, plus `Cache-Control: no-store` (replacing any); no body
    when the status can't carry one."""
    data = body.encode("utf-8", "replace") if isinstance(body, str) else body
    sent = dict(merge_headers(list(headers.items()), {"cache-control": "no-store"}))
    return Respond(status, sent, data if body_allowed(status) else b"")


def _gate_answer(status: int, error: str, extra: Mapping[str, str] | None = None) -> Respond:
    headers = {"content-type": "application/json", "cache-control": "no-store", **(extra or {})}
    return Respond(status, headers, json.dumps({"error": error}, separators=(",", ":")).encode())


def unknown_payment(retry_after: int = UNKNOWN_RETRY) -> Respond:
    """A payment whose outcome isn't known: the agent may retry; it's never told it wasn't charged."""
    return _gate_answer(503, "payment_outcome_unknown", {"retry-after": str(retry_after)})


def not_payable() -> Respond:
    """A paid answer the gate can't hold (too large, a protocol switch): not settled, so the agent isn't charged."""
    return _gate_answer(502, "answer_not_payable")


def reason(status: int) -> str:
    """A status line's reason phrase: the standard one, or "Unknown" (SPEC.md, section 10)."""
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "Unknown"


def holdable(status: int) -> bool:
    """Whether a site's answer with this status can be held and paid for (never a protocol switch, 1xx)."""
    return status >= 200


# The rules (SPEC.md); pure, and checked against conformance/vectors.json.


_FORBIDDEN = ("%", ";", "\\", "..")
# Never sent, whatever the settings say: they add to this list, never take from it.
ALWAYS_STRIPPED = frozenset({"cookie", "authorization", "proxy-authorization"})


def skipped(path: str, settings: Settings) -> bool:
    """Whether a path is passed without asking (SPEC.md, section 5): matched as received, never decoded, and never
    when it holds anything a router might read as another page."""
    if "#" in path:  # no client sends one, and servers differ on what follows it
        return False
    raw = path.split("?", 1)[0]
    if any(token in raw for token in _FORBIDDEN) or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return False
    lowered = raw.lower()
    if any(prefix and lowered.startswith(prefix.lower()) for prefix in settings.skip_prefixes):
        return True
    segment = lowered.rsplit("/", 1)[-1]
    return any(ext and segment.endswith(ext.lower()) and len(segment) > len(ext) for ext in settings.skip_extensions)


def remember_key(request: GateRequest, settings: Settings) -> str:
    """The SHA-256 (lowercase hex) of the `remember_by` fields joined with "\\n"; a missing value is empty."""
    path = request.path if request.path.startswith("/") else f"/{request.path}"  # as the decide body sends it
    values = {"client_ip": normalize_ip(request.ip) or "", "path": path}
    joined = "\n".join(values[name] if name in values else request.header(name) for name in settings.remember_by)
    return hashlib.sha256(joined.encode("utf-8", "replace")).hexdigest()


def with_host(body: dict[str, Any], host: str | None) -> dict[str, Any]:
    """The decide body with the reported host (install keys only, SPEC.md section 11)."""
    if host:
        body["request"] = {**body["request"], "host": host}
    return body


def decide_body(request: GateRequest, settings: Settings, assume_https: bool) -> dict[str, Any]:
    """What `decide` is sent (SPEC.md, section 6, step 4): never the host, the body, cookies or credentials."""
    stripped = {name.lower() for name in settings.strip_headers} | ALWAYS_STRIPPED
    headers = [[name.lower(), value] for name, value in request.headers if name.lower() not in stripped]
    cookies: dict[str, str] = {}
    credentials = False
    for name, value in request.headers:
        lowered = name.lower()
        if lowered in ("cookie", "authorization"):
            credentials = True
        if lowered == "cookie":
            for part in value.split(";"):
                cookie, sep, content = part.partition("=")
                cookie = cookie.strip(JS_WHITESPACE)
                if sep and cookie in settings.forward_cookies and cookie not in cookies:
                    cookies[cookie] = content.strip(JS_WHITESPACE)
    path = request.path if request.path.startswith("/") else f"/{request.path}"
    body: dict[str, Any] = {
        "request": {
            "method": request.method.upper(),
            "scheme": "https" if assume_https else (request.scheme or "http").lower(),
            "path": path,
        },
        "client_ip": normalize_ip(request.ip),
        "headers": headers[:MAX_HEADERS],
        "cookies": cookies,
        "credentials": credentials,
    }
    edge: dict[str, Any] = {k: v for k, v in (("asn", request.asn), ("http_protocol", request.http_protocol)) if v is not None}
    if edge:
        body["edge"] = edge
    return body


@dataclass(frozen=True)
class Answer:
    """`decide`'s answer, read (SPEC.md, section 6, step 5). `usable` False: anything the gate doesn't understand."""

    usable: bool
    decision: Decision = PASS
    remember: float | None = None
    counted: bool = True  # Stilebase's own answer (or failure); False: the gate's own wait, which the breaker ignores


UNUSABLE = Answer(False)
NOT_ASKED = Answer(False, counted=False)  # the request never reached Stilebase (a wait for a free connection)


def read_answer(status: int, body: Any) -> Answer:
    """What a `decide` (or `settle`) answer tells the gate to do (SPEC.md, section 6 step 5, "Reading an answer";
    conformance `answers`). Fields it doesn't know are ignored."""
    if status != 200 or not isinstance(body, dict):
        return UNUSABLE
    action = body.get("action")
    if action == "respond":
        code = body.get("status")
        headers = {} if body.get("headers") is None else body["headers"]
        content = body.get("body", "")
        if not (_integral(code) and 200 <= code <= 599) or not _string_map(headers) or not isinstance(content, str):
            return UNUSABLE
        return Answer(True, respond(int(code), valid_headers(headers), content))
    if action == "unknown_payment":
        retry = body.get("retry_after")
        return Answer(True, unknown_payment(int(retry) if _integral(retry) and 1 <= retry <= 3600 else UNKNOWN_RETRY))
    if action != "pass":
        return UNUSABLE
    response_headers = body.get("response_headers", {})
    if not _string_map(response_headers):
        return UNUSABLE
    hold: Hold | None = None
    if "settle_after" in body:
        settle = body["settle_after"]
        size = settle.get("max_bytes") if isinstance(settle, dict) else None
        if not (_integral(size) and size > 0):
            return UNUSABLE
        hold = Hold({}, int(size))
    capture: Capture | None = None
    order = body.get("capture")
    if isinstance(order, dict):
        token, size = order.get("token"), order.get("max_bytes")
        if isinstance(token, str) and _integral(size) and size > 0:
            capture = Capture(token, int(size))
    remember = body.get("remember")
    seconds = remember.get("seconds") if isinstance(remember, dict) else None
    keep = float(seconds) if _integral(seconds) and seconds > 0 else None
    return Answer(True, Pass(valid_headers(response_headers), hold, capture), keep)


_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_VALUE = re.compile(r"[\x20-\x7e]*")
# Never taken from Stilebase: hop-by-hop headers (a server refuses or rewrites them) and the body's length (the gate
# sets the real one).
_DROPPED = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)


def valid_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Stilebase's headers a gate may send (SPEC.md, section 6 step 5): a name that's an HTTP token (all of it), a value
    of printable ASCII only (no tabs), without leading or trailing spaces; never a hop-by-hop header or Content-Length.
    Anything else is left out, and the rest of the answer stands. The one check every adapter relies on."""
    return {
        name: value
        for name, value in headers.items()
        if _TOKEN.fullmatch(name) and _VALUE.fullmatch(value) and value == value.strip(" ") and name.lower() not in _DROPPED
    }


def _string_map(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def delivery(status: int, body: bytes) -> dict[str, Any]:
    """What the site answered a paid request (SPEC.md, section 7, step 3)."""
    return {"status": status, "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def capture_body(
    token: str, status: int, headers: Sequence[tuple[str, str]], body: bytes, size: int, truncated: bool, ttfb_ms: int
) -> dict[str, Any]:
    """A copy of the site's answer for Stilebase (SPEC.md, section 9)."""
    return {
        "token": token,
        "status": status,
        "headers": [[n, v] for n, v in capture_headers(headers)],
        "body": base64.b64encode(body).decode(),
        "size": size,
        "truncated": truncated,
        "ttfb_ms": ttfb_ms,
    }


class Copy:
    """The first `limit` bytes of a body as it goes by, its whole size, and whether it was cut."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.size = 0
        self.parts: list[bytes] = []
        self._kept = 0

    def add(self, chunk: bytes) -> None:
        self.size += len(chunk)
        room = self.limit - self._kept
        if room > 0 and chunk:
            piece = chunk[:room]
            self.parts.append(piece)
            self._kept += len(piece)

    @property
    def body(self) -> bytes:
        return b"".join(self.parts)

    @property
    def truncated(self) -> bool:
        return self.size > self._kept


class RememberCache:
    """Remembered `pass` answers: at most `size`, the oldest going first, each until it expires. Thread-safe."""

    def __init__(self) -> None:
        self._entries: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str, now: float) -> bool:
        with self._lock:
            expires = self._entries.get(key)
            if expires is None:
                return False
            if expires <= now:
                del self._entries[key]
                return False
            return True

    def put(self, key: str, until: float, size: int) -> None:
        with self._lock:
            self._entries.pop(key, None)
            while self._entries and len(self._entries) >= size:
                self._entries.popitem(last=False)
            self._entries[key] = until


class Breaker:
    """SPEC.md, section 6 step 6. `failures` of Stilebase's in a row open it for `open_seconds` (nothing is asked); then
    it's half open: exactly one request (the probe) is asked, and its outcome closes the breaker or opens it again. A
    probe that hasn't finished within its budget plus a second is forgotten; the next request probes."""

    def __init__(self) -> None:
        self._failures = 0
        self._open_until = 0.0
        self._probe: object | None = None  # the Asking of the request probing, while one is
        self._probe_until = 0.0
        self._lock = threading.Lock()

    def is_open(self, now: float) -> bool:
        """Open, or half open with its probe still being asked: nothing more is asked."""
        with self._lock:
            return self._open_until > 0 and (now < self._open_until or self._probing(now))

    def admit(self, now: float, settings: Settings, key: str, budget: float) -> Asking | None:
        """Whether this request may be asked: as usual while closed; half open, only the first (the probe)."""
        with self._lock:
            if self._open_until == 0:
                return Asking(probe=False, key=key)
            if now < self._open_until or self._probing(now):
                return None
            asking = Asking(probe=True, key=key)
            self._probe, self._probe_until = asking, now + budget + 1
            return asking

    def record(self, ok: bool, now: float, settings: Settings, asking: Asking) -> None:
        """Stilebase's answer to a request that asked (never to one that shared another's)."""
        with self._lock:
            if asking.probe and self._probe is not asking:
                return  # a probe forgotten as stale: a newer one decides
            if asking.probe:
                self._probe = None
            if ok:
                self._failures = 0
                self._open_until = 0.0
                return
            self._failures += 1
            if self._failures >= settings.breaker_failures:
                self._open_until = now + settings.breaker_open_seconds

    def release(self, asking: Asking) -> None:
        """A request that ended without Stilebase's answer (cancelled: the visitor left): counts nothing, frees its probe."""
        with self._lock:
            if self._probe is asking:
                self._probe = None

    def _probing(self, now: float) -> bool:
        return self._probe is not None and now < self._probe_until


@dataclass(frozen=True, eq=False)
class Asking:
    """A request the breaker lets be asked: `probe` the one asked while it's half open; `key` its remember key
    (computed once)."""

    probe: bool
    key: str


class GateError(Exception):
    """Something the gate couldn't do; it let the request through (or answered 503 for a payment)."""


def json_body(content: bytes) -> Any:
    try:
        return json.loads(content) if content else None
    except ValueError:
        return None


def _disabled_by_env() -> bool:
    return os.environ.get("STILEBASE_DISABLED", "").strip().lower() in ("1", "true", "yes", "on")


@dataclass(eq=False)
class Slot:
    """Who holds a site: the primary (a site key's own site, or an install key's primary), or a listed domain
    (STILEBASE_DOMAIN, STILEBASE_DOMAINS), with when to enroll it again and the refusals followed for it."""

    host: str | None  # the primary's host once named; a listed domain
    site: tuple[str, str] | None = field(default=None, repr=False)
    ask_at: float = 0.0  # when to enroll its host again, on `clock`
    refused_for: tuple[str, str] | None = field(default=None, repr=False)  # the key a refusal last enrolled again for
    refusals: int = 0  # refusals followed, counted: one during an enroll call wins over that call's retry
    unanswered: bool = False  # a refusal followed, not yet answered by a readable enroll answer begun after it


class Lane:
    """What a gate keeps per gateway (SPEC.md section 11, "Kept per gateway"): the site key it calls with, the settings,
    the remembered answers, the breaker, and the drivers' loads and decisions in flight."""

    def __init__(self, site: tuple[str, str], generation: int) -> None:
        self.site = site
        self.generation = generation  # this lane's: a load for a lane since dropped never applies
        self.settings: Settings | None = None
        self.settings_at: float | None = None  # when the settings were last loaded (or tried), on `clock`
        self.remembered = RememberCache()
        self.breaker = Breaker()
        self.asking: dict[str, Any] = {}  # the async driver's shared decisions
        self.loading: Any = None  # the async driver's settings task
        self.refreshing = False  # the sync driver's background refresh
        self.load_lock = threading.Lock()  # the sync driver's first load: one thread loads, the others wait

    def __repr__(self) -> str:
        return f"Lane({self.site[0]})"


@dataclass(frozen=True)
class EnrollCall:
    """An enroll call out: the host it reports, and what its answer is judged by."""

    host: str
    refusals: int  # the default slot's refusals followed when it began: a newer one wins over its retry
    answering: bool  # it began after a refusal of the default slot not yet answered: its answer may leave the site
    number: int
    before: tuple[tuple[Slot, int, bool], ...] = field(default=(), repr=False)  # each slot's (refusals, unanswered)


class Engine:
    """What both drivers share: the key, the options, and per gateway the settings, remembered answers and breaker."""

    def __init__(self, options: GateOptions, adapter: str) -> None:
        self.options = options
        self.client = f"{PACKAGE}/{VERSION} gate/{adapter}"  # e.g. "stilebase-sdk/0.3.0 gate/asgi"
        self.api = (options.api_url or os.environ.get("STILEBASE_API_URL") or DEFAULT_API_URL).rstrip("/")
        key = options.key if options.key is not None else os.environ.get("STILEBASE_KEY", "")
        self._site_lock = threading.Lock()  # a move to another site, and applying settings, one at a time
        self._enroll_lock = threading.Lock()
        self.lanes: dict[str, Lane] = {}  # gateway id -> what's kept for it
        # capture token -> the site that asked for it (never on the Capture, which a site may log), the last few
        self._capture_sites: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._lanes_made = 0
        self.primary = Slot(None)  # decides requests without a listed domain, unless STILEBASE_DOMAIN is set
        self.listed: dict[str, Slot] = {}  # listed domain -> its slot, in the list's order
        site = parse_site_key(key)
        self.install = None if site else parse_install_key(key)
        domain = options.domain if options.domain is not None else os.environ.get("STILEBASE_DOMAIN", "")
        self.domain = bare_domain(domain) if self.install and domain.strip() else None
        given: str | Sequence[str] = options.domains if options.domains is not None else os.environ.get("STILEBASE_DOMAINS", "")
        chosen, ignored = parse_domains(given) if self.install else ([], 0)
        names, dropped = parse_domains([self.domain, *chosen]) if self.domain else (chosen, 0)
        ignored += dropped  # STILEBASE_DOMAIN first can push the 50th out
        # what enroll calls carry; set at all (even to nothing usable): several sites, the primary never taken
        self.sent_domains: list[str] | None = names if chosen or ignored else None
        for name in names:
            self.listed[name] = Slot(name)
        if site:
            self._hold(self.primary, site)
        self.enroll_calls = 0  # enroll calls begun, counted: only the latest one's end clears `enrolling`
        self.next_enroll_at = 0.0  # after a failed enroll call: no enroll call, for any host, before this
        self.dropped_due: OrderedDict[str, float] = OrderedDict()  # dropped host -> its wait, should it come back
        # reported host -> (when to ask again, how often seen), least recently seen first
        self.hosts: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self.enroll_at: float | None = None  # the last enroll call started
        self.enrolling = False
        self.first_enroll_at: float | None = None
        self.disabled = options.disabled if options.disabled is not None else _disabled_by_env()
        self._warned: dict[str, float] = {}
        if site is None and self.install is None and not self.disabled:
            what = "is not a site key (sbk_…) or an install key (sbi_…)" if key else "is not set"
            self.report(GateError(f"STILEBASE_KEY {what}: every request passes"))
        if self.install and domain.strip() and self.domain is None and not self.disabled:
            self.report(
                GateError("STILEBASE_DOMAIN isn't a bare domain (like example.com): each request's host is reported instead")
            )
        if site and (given.strip() if isinstance(given, str) else len(given)) and not self.disabled:
            self.report(
                GateError("STILEBASE_DOMAINS needs an install key (sbi_…): every request is decided with this site key's site")
            )
        if ignored and not self.disabled:
            self.report(
                GateError(f"STILEBASE_DOMAINS: {ignored} entries ignored (not bare domains like example.com, or past the 50th)")
            )

    # The default site's state, as one site's gate has it (a site key's, the primary's, STILEBASE_DOMAIN's).

    @property
    def fallback(self) -> Slot:
        """The slot deciding requests that aren't to a listed domain: STILEBASE_DOMAIN's own site, else the primary."""
        return self.listed[self.domain] if self.domain else self.primary

    @property
    def site(self) -> tuple[str, str] | None:
        return self.fallback.site

    def lane_of(self, holder: Slot) -> Lane | None:
        return self.lanes.get(holder.site[0]) if holder.site else None

    @property
    def settings(self) -> Settings | None:
        lane = self.lane_of(self.fallback)
        return lane.settings if lane else None

    @property
    def settings_at(self) -> float | None:
        lane = self.lane_of(self.fallback)
        return lane.settings_at if lane else None

    @property
    def remembered(self) -> RememberCache:
        lane = self.lane_of(self.fallback)
        return lane.remembered if lane else RememberCache()

    @property
    def breaker(self) -> Breaker:
        lane = self.lane_of(self.fallback)
        return lane.breaker if lane else Breaker()

    @property
    def _asking(self) -> dict[str, Any]:
        """The default site's decisions shared in flight (the async driver)."""
        lane = self.lane_of(self.fallback)
        return lane.asking if lane else {}

    @property
    def primary_ask_at(self) -> float:
        return self.primary.ask_at

    @primary_ask_at.setter
    def primary_ask_at(self, value: float) -> None:
        self.primary.ask_at = value

    @property
    def primary_host(self) -> str | None:
        return self.primary.host

    @property
    def active(self) -> bool:
        return (self.site is not None or self.install is not None) and not self.disabled

    def slots(self) -> list[Slot]:
        """The slots enroll answers fill. With STILEBASE_DOMAINS and no STILEBASE_DOMAIN, never the primary: a host not
        listed passes (the primary may be another client's site) and is only reported."""
        if self.domain or self.sent_domains is not None:
            return list(self.listed.values())
        return [self.primary, *self.listed.values()]

    def live(self, lane: Lane) -> bool:
        """The lane still kept for its gateway (not one left since)."""
        return self.lanes.get(lane.site[0]) is lane

    def path(self, name: str, site: tuple[str, str] | None = None) -> str:
        site = site or self.site
        assert site is not None
        return f"/v1/gate/sites/{site[0]}/{name}"

    def settings_headers(self, site: tuple[str, str]) -> dict[str, str]:
        signed = signed_headers(site[1], "GET", self.path("settings", site), b"", self.options.now())
        return {**signed, "Stilebase-Client": self.client}

    # Install keys (SPEC.md, section 11)

    def slot_for(self, request: GateRequest) -> tuple[str, Slot]:
        """The host reported for a request, and the slot deciding it: a listed domain's own site, never another's;
        any other host STILEBASE_DOMAIN's, else the primary."""
        given = normalize_host(request.host if request.host is not None else request.header("host"))
        listed = listed_domain(given, list(self.listed)) if self.listed else None
        if listed is not None:
            return listed, self.listed[listed]
        return self.domain or given, self.fallback

    def passes_unlisted(self, holder: Slot) -> bool:
        """Several sites, no STILEBASE_DOMAIN: a host not listed passes at once, never reported nor proved (a visitor
        picks the Host: reporting it would let anyone add hosts to an account's site)."""
        return holder is self.primary and self.sent_domains is not None

    def reported_host(self, request: GateRequest) -> str:
        """A listed domain, else STILEBASE_DOMAIN, else the request's host, normalized."""
        return self.slot_for(request)[0]

    def proof(self, request: GateRequest, host: str) -> Respond | None:
        """Stilebase's proof answered by the gate itself, or None: the request goes on."""
        assert self.install is not None
        body = proof_answer(self.install[1], host, request.method, request.path)
        return None if body is None else respond(200, {"content-type": "text/plain; charset=utf-8"}, body)

    def enroll_target(self, host: str, holder: Slot | None = None) -> EnrollCall | None:
        """Notes the host seen (when the primary decides it); the host to report now, if one is due (one call at a time,
        at most every ENROLL_EVERY): the caller makes the call and hands its outcome to `take_enroll`."""
        holder = holder or self.fallback
        now = self.options.clock()
        with self._enroll_lock:
            if host and holder is self.primary and self.primary.site is None:
                due, seen = self.hosts.pop(host, (self.dropped_due.get(host, 0.0), 0))
                self.hosts[host] = (due, seen + 1)
                if len(self.hosts) > MAX_HOSTS:
                    # never the host just seen; the one seen least often, one already asked about (waiting for its
                    # retry) before one due among those, then the least recently seen (min keeps the first)
                    others = [known for known in self.hosts if known != host]
                    out = min(others, key=lambda known: (self.hosts[known][1], self.hosts[known][0] <= now))
                    self._keep_dropped(out, self.hosts.pop(out)[0])
            if now < self.next_enroll_at:
                return None
            if self.enrolling and self.enroll_at is not None and now - self.enroll_at < SETTINGS_TIMEOUT + 0.5:
                return None
            if self.enroll_at is not None and now - self.enroll_at < ENROLL_EVERY:
                return None
            target = self._target(holder, now)
            if target is None:
                return None
            self.enroll_at = now
            self.enrolling = True
            self.enroll_calls += 1
            if self.first_enroll_at is None:
                self.first_enroll_at = now
            # What the call's answer is judged by, its own (a slow call may still be out when the next begins).
            before = tuple((s, s.refusals, s.unanswered) for s in self.slots())
            fallback = self.fallback
            return EnrollCall(target, fallback.refusals, fallback.unanswered, self.enroll_calls, before)

    def _target(self, holder: Slot, now: float) -> str | None:
        """Listed domains without a site (the request's own first), then those with one, then the primary's host or,
        while there's no primary, a due host seen most often (the most recently seen of those)."""
        for s in self.listed.values():
            if s.unanswered and s.ask_at <= now:  # a refused site first
                return s.host
        if holder is not self.primary and holder.site is None and holder.ask_at <= now:
            return holder.host
        for want_site in (False, True):
            for s in self.listed.values():
                if (s.site is not None) == want_site and s.ask_at <= now:
                    return s.host
        if self.domain or self.sent_domains is not None:  # only listed domains are reported then
            return None
        if self.primary.site is not None:
            return self.primary.host if self.primary.host and now >= self.primary.ask_at else None
        due_hosts = [(seen, i, known) for i, (known, (due, seen)) in enumerate(self.hosts.items()) if due <= now]
        return max(due_hosts)[2] if due_hosts else None

    def enroll_post(self, host: str) -> tuple[str, bytes, dict[str, str]]:
        assert self.install is not None
        # A request's Host is the visitor's: never a first site alone; a listed domain is the owner's.
        source = "domain" if host in self.listed else "request"
        payload: dict[str, Any] = {"host": host, "nonce": new_nonce(), "source": source}
        if self.sent_domains is not None:
            payload["domains"] = self.sent_domains
        return self.signed(self.install[1], f"/v1/gate/keys/{self.install[0]}/enroll", payload)

    def take_enroll(self, call: EnrollCall, status: int | None, retry_after: str | None, body: Any) -> None:
        """An enroll call's outcome (status None: it failed). Never raises."""
        host = call.host
        try:
            failed = status != 200
            try:
                answer = read_enroll_answer(body) if status == 200 else EnrollAnswer(None, 0, readable=False)
            except Exception:  # never expected: read as unreadable
                answer = EnrollAnswer(None, 0, readable=False)
            if not answer.readable:  # a failed call: Retry-After, else a minute (an hour after a 401), for the whole key
                failed = True
                answer = EnrollAnswer(None, failed_retry_seconds(status or 0, retry_after), readable=False)
                if status == 200:
                    self.report(GateError("Stilebase's answer to the install key's enroll call isn't one this version reads"))
            if status is not None and status != 200:
                self.report(GateError(f"Stilebase answered the install key's enroll call {status}"))
            now = self.options.clock()
            own = self.listed.get(host)  # the listed domain this call was about
            before = call.before or tuple((s, s.refusals, s.unanswered) for s in self.slots())
            with self._enroll_lock:
                if status == 200:
                    for s, refusals, unanswered in before:
                        # The primary: the key's primary. A listed domain (STILEBASE_DOMAIN's included): its own site.
                        named: Primary | None
                        if s is self.primary:
                            named = answer.primary
                        else:
                            assert s.host is not None
                            named = site_for(answer.sites, s.host)
                            if named is None and s is own and answer.own is not None:
                                named = Primary(s.host, answer.own.gateway_id, answer.own.secret, answer.own.site_key)
                        # A listed domain's refusal is answered by its own call only: another's `sites` may not name
                        # it (its site came through its twin's `ready`).
                        answers = not failed and unanswered and s.refusals == refusals and (s is self.primary or s is own)
                        if named is not None:
                            self.adopt(named, s)
                        elif answers and s.site is not None:
                            # The answer to a refusal names no site (its gateway archived, say): leave the one held.
                            # Only that answer: a later one naming none (a domain re-verifying) changes nothing.
                            self._leave(s)
                        if answers:
                            s.unanswered = False
                at = now + answer.ask_again_seconds
                if failed:
                    self.next_enroll_at = at  # Retry-After, or an hour after a 401: for the whole key
                if host in self.hosts:
                    self.hosts[host] = (at, self.hosts[host][1])
                elif own is None and not self.domain and self.primary.site is None:
                    self._keep_dropped(host, at)  # dropped while it was asked
                for s, refusals, _ in before:
                    # A refusal followed while this call was out (a key rotated meanwhile, say) wins over its retry.
                    if s.refusals != refusals:
                        continue
                    # Its own call; or, holding a site and due, any call (its answer named every listed site, and the
                    # primary); never a refused one's: only its own call answers its refusal, so it stays due.
                    mine = s is self.primary and s.site is not None and host == s.host
                    due_named = s.site is not None and not s.unanswered and s.ask_at <= now
                    if s is own or due_named or mine:
                        s.ask_at = at
        finally:
            with self._enroll_lock:
                if call.number == self.enroll_calls:
                    self.enrolling = False

    def adopt(self, primary: Primary, holder: Slot | None = None) -> None:
        """The slot (by default the primary) decides with the site Stilebase named."""
        holder = holder or self.primary
        with self._site_lock:
            if holder.site != (primary.gateway_id, primary.secret):
                self._hold(holder, (primary.gateway_id, primary.secret))
            if holder is self.primary:
                holder.host = primary.host

    def _leave(self, holder: Slot) -> None:
        """No site for this slot now: its requests pass (the primary's: and the hosts seen are reported again)."""
        with self._site_lock:
            self._hold(holder, None)
            holder.refused_for = None  # held again later, its refusals are followed again
            holder.ask_at = 0.0
            if holder is self.primary:
                holder.host = None

    def _hold(self, holder: Slot, site: tuple[str, str] | None) -> None:
        """Sets a slot's site: its gateway's lane made if new, given the newest key (every slot on it follows), and the
        lane of a gateway no slot names any more dropped (its settings, passes, breaker; a decision of it in flight
        then decides its own request only)."""
        old = holder.site
        holder.site = site
        if (old[0] if old else None) != (site[0] if site else None):
            holder.refused_for = None  # another gateway: its refusals are followed
        if site is not None:
            lane = self.lanes.get(site[0])
            if lane is None:
                self._lanes_made += 1
                self.lanes[site[0]] = Lane(site, self._lanes_made)
            elif lane.site != site:
                lane.site = site  # rotated: the same gateway keeps what it has
            for s in self.slots():
                if s.site is not None and s.site[0] == site[0]:
                    s.site = site
        if old is not None and (site is None or old[0] != site[0]):
            if not any(s.site is not None and s.site[0] == old[0] for s in self.slots()):
                self.lanes.pop(old[0], None)

    def _keep_dropped(self, host: str, due: float) -> None:
        self.dropped_due.pop(host, None)
        self.dropped_due[host] = due
        while len(self.dropped_due) > MAX_DROPPED:
            self.dropped_due.popitem(last=False)

    def refused(self, site: tuple[str, str] | None) -> None:
        """A call with a site key of the install key's was refused (401, rotated) or its site is gone (404, archived):
        each slot holding it enrolls again as soon as the key may (after a failed enroll call, its wait), once per key
        held."""
        with self._enroll_lock:  # never lost to an enroll answer taken on another thread meanwhile
            if self.install is None or site is None:
                return
            for s in self.slots():
                if s.site != site or s.refused_for == site:
                    continue
                s.refused_for = site
                s.refusals += 1
                s.unanswered = True
                s.ask_at = 0.0

    def accepted(self, site: tuple[str, str] | None) -> None:
        """A call signed with the site's key was answered: a later refusal of that key is new, and followed."""
        with self._enroll_lock:
            for s in self.slots():
                if site is not None and s.refused_for == site:
                    s.refused_for = None

    def cold_wait(self) -> float:
        """How long a cold start may still wait for its first enroll call and the settings (0: none left)."""
        if self.first_enroll_at is None:
            return 0.0
        return max(0.0, SETTINGS_TIMEOUT - (self.options.clock() - self.first_enroll_at))

    def settings_due(self, lane: Lane | None = None) -> bool:
        lane = lane or self.lane_of(self.fallback)
        if lane is None:
            return False
        every = max(lane.settings.refresh_seconds, MIN_REFRESH) if lane.settings else RETRY_WITHOUT_SETTINGS
        return lane.settings_at is None or self.options.clock() - lane.settings_at >= every

    def site_and_generation(self, lane: Lane | None = None) -> tuple[tuple[str, str] | None, int]:
        """The site a settings load asks, and its lane's generation, read together (a move to another site changes
        both)."""
        with self._site_lock:
            lane = lane or self.lane_of(self.fallback)
            return (lane.site, lane.generation) if lane else (None, -1)

    def _lane(self, generation: int | None, site: tuple[str, str] | None) -> Lane | None:
        """The lane a load's answer is for: still kept, and the one it was started for (None: the default site's)."""
        if site is None:
            return self.lane_of(self.fallback)
        lane = self.lanes.get(site[0])
        if lane is None or (generation is not None and lane.generation != generation):
            return None
        return lane

    def tried_settings(self, generation: int, site: tuple[str, str] | None = None) -> None:
        """A settings load failed: tried, so retried when due, if it was for a site still served."""
        with self._site_lock:
            lane = self._lane(generation, site) if site is not None else self.lane_of(self.fallback)
            if lane is not None and lane.generation == generation:
                lane.settings_at = self.options.clock()

    def take_settings(self, status: int, body: Any, generation: int | None = None, site: tuple[str, str] | None = None) -> None:
        """What the settings call answered. Any failure keeps the last good settings (a 401 after a rotated key), except
        a 404: the gateway was removed, so everyone passes. An answer for a gateway no longer served is dropped (checked
        and applied under the lock a move to another site takes)."""
        if status in (401, 404):
            self.refused(site)
        elif status == 200:
            self.accepted(site)
        with self._site_lock:
            lane = self._lane(generation, site)
            if lane is None:
                return
            try:
                if status == 404:
                    lane.settings = None
                    raise GateError("Stilebase has no gateway for this site key (404): every request passes")
                if status != 200:
                    raise GateError(f"Stilebase answered the settings {status}")
                if not isinstance(body, dict):  # not a JSON object: a failed fetch, the last good settings stay
                    raise GateError("Stilebase's settings answer isn't a JSON object")
                settings = Settings.parse(body)
                if settings is None:
                    lane.settings = None
                    raise GateError("Stilebase sent settings this version can't read: every request passes")
                lane.settings = settings
            finally:
                lane.settings_at = self.options.clock()

    def capture_site(self, order: Capture) -> tuple[str, str] | None:
        """The site that asked for a capture; one the gate didn't hand out: the default site's."""
        with self._site_lock:
            found = self._capture_sites.pop(order.token, None)
            # never with several sites: the default may be another client's
            return found or (None if self.sent_domains is not None else self.site)

    def hold_site(self, hold: Hold) -> tuple[str, str] | None:
        """The site a hold settles with: the one that decided it; one without (made by hand): the default site's, never
        with several sites."""
        return hold.site or (None if self.sent_domains is not None else self.site)

    def settings_of(self, site: tuple[str, str] | None) -> Settings | None:
        """The settings kept for a site's gateway, if any (a hold settled after its site was left: none)."""
        lane = self.lanes.get(site[0]) if site else self.lane_of(self.fallback)
        return lane.settings if lane else None

    def signed_post(
        self, name: str, payload: dict[str, Any], site: tuple[str, str] | None = None
    ) -> tuple[str, bytes, dict[str, str]]:
        site = site or self.site
        assert site is not None
        return self.signed(site[1], self.path(name, site), payload)

    def signed(self, secret: str, path: str, payload: dict[str, Any]) -> tuple[str, bytes, dict[str, str]]:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
        headers = {
            "content-type": "application/json",
            **signed_headers(secret, "POST", path, body, self.options.now()),
            "Stilebase-Client": self.client,
        }
        return self.api + path, body, headers

    def before_asking(self, request: GateRequest, settings: Settings | None, lane: Lane | None = None) -> Decision | Asking:
        """A decision made without asking (SPEC.md, section 6, steps 1-3 and 6), or `Asking`: ask. `lane`: the
        gateway deciding it (by default the default site's)."""
        lane = lane or self.lane_of(self.fallback)
        payment = request.payment is not None
        now = self.options.clock()
        if settings is None or not settings.enabled or lane is None:
            return PASS
        if lane.breaker.is_open(now):
            return unknown_payment() if payment else PASS
        named = request.names_another_page  # asked about every time: which page the site serves isn't known here
        if not payment and not named and skipped(request.path, settings):
            return PASS
        key = remember_key(request, settings)
        if not payment and not named and lane.remembered.get(key, now):
            return PASS
        asking = lane.breaker.admit(now, settings, key, settings.settle_timeout if payment else settings.timeout)
        if asking is None:  # half open, and another request is the probe
            return unknown_payment() if payment else PASS
        return asking

    def after_asking(
        self,
        request: GateRequest,
        settings: Settings,
        body: dict[str, Any],
        answer: Answer,
        asking: Asking | None,
        site: tuple[str, str] | None = None,
        lane: Lane | None = None,
    ) -> Decision:
        """What the gate does with `decide`'s answer (SPEC.md, section 6, steps 5-6). `asking` None: a request that
        waited on another's decision: it does what it says, but never counts for the breaker, remembers or captures.
        `site`: the one `decide` was signed for, and `lane` its gateway's (an install key's site may change while it's
        asked)."""
        payment = request.payment is not None
        lane = lane or (self.lanes.get(site[0]) if site else self.lane_of(self.fallback))
        # a site left meanwhile: its answer is this request's alone
        current = lane is not None and self.live(lane) and (site is None or site[0] == lane.site[0])
        if asking is not None and answer.counted and current and lane is not None:
            lane.breaker.record(answer.usable, self.options.clock(), settings, asking)
        elif asking is not None and lane is not None:
            lane.breaker.release(asking)  # never reached Stilebase (a pool wait): counts nothing, frees a probe
        if not answer.usable:
            return unknown_payment() if payment else PASS
        decision = answer.decision
        if isinstance(decision, Pass):
            decided_for = site or (lane.site if lane else None)
            capture = decision.capture if asking is not None else None
            if capture is not None and decided_for is not None:
                with self._site_lock:
                    self._capture_sites[capture.token] = decided_for
                    while len(self._capture_sites) > CAPTURE_SITES:
                        self._capture_sites.popitem(last=False)
            hold = None
            if decision.hold is not None:
                # the settings cap any hold; the site it was decided for settles it
                hold = Hold(body, min(decision.hold.max_bytes, settings.max_bytes), decided_for)
            decision = Pass(decision.response_headers, hold, capture)
            plain = hold is None and not decision.response_headers and decision.capture is None and not request.names_another_page
            if asking is not None and answer.remember and not payment and plain and current and lane is not None:
                # Only a plain pass is remembered: one with headers, a capture or a hold is about this request alone.
                lane.remembered.put(asking.key, self.options.clock() + answer.remember, settings.cache_max_entries)
        return decision

    def release(self, asking: Asking | None, lane: Lane | None = None) -> None:
        """A request that ended without Stilebase's answer (cancelled, or a fault in the gate): counts nothing."""
        lane = lane or self.lane_of(self.fallback)
        if asking is not None and lane is not None:
            lane.breaker.release(asking)

    def settled(self, status: int, body: Any) -> Decision:
        """What `settle` answered (SPEC.md, section 7, step 4): `Pass` (send the held answer with its headers), or what
        to send instead."""
        answer = read_answer(status, body)
        if not answer.usable:
            return unknown_payment()
        decision = answer.decision
        if isinstance(decision, Pass):
            return Pass(decision.response_headers)
        return decision

    def report(self, error: BaseException) -> None:
        try:
            if self.options.on_error is not None:
                self.options.on_error(error if isinstance(error, Exception) else GateError(str(error)))
                return
            message = str(error) or type(error).__name__
            now = time.monotonic()
            if now - self._warned.get(message, -1e9) < 60:
                return
            if len(self._warned) >= 100:
                self._warned.clear()
            self._warned[message] = now
            logger.warning("stilebase-sdk: %s", message)
        except Exception:
            pass  # a failing error handler mustn't break the site either
