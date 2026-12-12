"""Install keys (SPEC.md, section 11), without IO: one value for every site of an account. The gate reports the host it
serves, answers Stilebase's proof itself, and decides with the site key Stilebase hands back for the key's primary
site."""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

from ._request import JS_WHITESPACE
from ._signing import parse_site_key

PROOF_PATH = "/.well-known/stilebase-verify.txt"
MIN_RETRY_SECONDS = 30
UNREADABLE_RETRY_SECONDS = 60
MAX_RETRY_SECONDS = 86400  # a day: a later retry_seconds is read as a day
MAX_DOMAINS = 50  # STILEBASE_DOMAINS: entries past these are ignored
INSTALL_KEY = re.compile(r"^sbi_([0-9a-f]{32})_([0-9a-f]{64})$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_SIGNATURE = re.compile(r"^[0-9a-f]{64}$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_STATUSES = frozenset({"ready", "verifying", "failed", "ignored", "claimed", "waiting"})


def parse_install_key(key: str) -> tuple[str, str] | None:
    """The key's id (with dashes) and secret in an install key (`sbi_<32 hex>_<64 hex>`), or None when it isn't one."""
    match = INSTALL_KEY.match(key.strip(JS_WHITESPACE))
    if not match:
        return None
    h = match.group(1)
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}", f"sbisec_{match.group(2)}"


def normalize_host(host: str) -> str:
    """A request's host as the gate reports it: trimmed, lowercased, a default port and then a trailing dot dropped."""
    value = host.strip(JS_WHITESPACE).lower()
    for port in (":443", ":80"):
        if value.endswith(port) and (not value.startswith("[") or value.endswith("]" + port)):
            value = value[: -len(port)]
            break
    if not value.startswith("[") and value.count(":") == 1:
        name, port = value.split(":")
        return f"{name.rstrip('.')}:{port}"
    return value.rstrip(".")


def bare_domain(value: str) -> str | None:
    """STILEBASE_DOMAIN: a bare domain (lowercased), or None when it isn't one."""
    domain = value.strip(JS_WHITESPACE).lower()
    if not domain or len(domain) > 253:
        return None
    labels = domain.split(".")
    return domain if len(labels) >= 2 and all(_LABEL.match(label) for label in labels) else None


def parse_domains(value: str | Sequence[object]) -> tuple[list[str], int]:
    """STILEBASE_DOMAINS: the listed bare domains (lowercased, each once, at most MAX_DOMAINS), from entries separated by
    commas and/or whitespace, and how many entries were ignored (not bare domains, or past the last)."""
    entries: list[str | None] = []
    for item in [value] if isinstance(value, str) else list(value):
        entries.extend(re.split(r"[\s,]+", item) if isinstance(item, str) else [None])
    domains: list[str] = []
    ignored = 0
    for entry in entries:
        if entry == "":
            continue
        domain = None if entry is None else bare_domain(entry)
        if domain is None or (domain not in domains and len(domains) >= MAX_DOMAINS):
            ignored += 1
        elif domain not in domains:
            domains.append(domain)
    return domains, ignored


def twin(host: str) -> str:
    """The www./bare twin: `www.a.com` for `a.com`, `a.com` for `www.a.com`."""
    return host[4:] if host.startswith("www.") else f"www.{host}"


def listed_domain(host: str, domains: Sequence[str]) -> str | None:
    """The listed domain a request's host is (SPEC.md section 11): the host normalized when listed, else its twin when
    that is; None otherwise. Any port is dropped: servers route `a.com:8443` as a.com (listed domains have no port)."""
    normal = normalize_host(host)
    name = normal if normal.startswith("[") else normal.split(":")[0].rstrip(".")
    if not name:
        return None
    if name in domains:
        return name
    return twin(name) if twin(name) in domains else None


def _hmac_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def proof_answer(secret: str, host: str, method: str, path: str) -> str | None:
    """The body of the proof's answer when `path` is a valid challenge for `host`; None otherwise (the request goes on)."""
    if method.upper() not in ("GET", "HEAD") or not host:
        return None
    target, question, query = path.partition("?")
    if not question or target != PROOF_PATH:
        return None
    try:
        fields = parse_qs(query, keep_blank_values=True)
    except ValueError:
        return None
    n = fields.get("n", [""])[0]
    s = fields.get("s", [""])[0]
    if not _NONCE.match(n) or not _SIGNATURE.match(s):
        return None
    if not hmac.compare_digest(_hmac_hex(secret, f"challenge:{host}:{n}"), s):
        return None
    return f"stilebase-verify={_hmac_hex(secret, f'verify:{host}:{n}')}"


@dataclass(frozen=True)
class Primary:
    """The key's primary site, as an enroll answer names it."""

    host: str
    gateway_id: str
    secret: str = field(repr=False)
    site_key: str = field(repr=False)


@dataclass(frozen=True)
class EnrollAnswer:
    primary: Primary | None
    ask_again_seconds: int
    own: Primary | None = None  # the reported host's own site when it's `ready` (host empty)
    readable: bool = True  # False: not a JSON object with a known `status`, a failed call (its wait holds the key)
    sites: tuple[Primary, ...] = ()  # the key's live sites for the domains the gate listed, readable entries only


def read_enroll_answer(document: Any) -> EnrollAnswer:
    """The primary site an enroll answer names, and when to ask again about the host reported."""
    status = document.get("status") if isinstance(document, dict) else None
    if not isinstance(status, str) or status not in _STATUSES:
        return EnrollAnswer(None, UNREADABLE_RETRY_SECONDS, readable=False)
    retry = document.get("retry_seconds")
    ask_again = UNREADABLE_RETRY_SECONDS
    if isinstance(retry, int) and not isinstance(retry, bool):
        ask_again = min(MAX_RETRY_SECONDS, max(MIN_RETRY_SECONDS, retry))
    elif isinstance(retry, float) and math.isfinite(retry):
        ask_again = min(MAX_RETRY_SECONDS, max(MIN_RETRY_SECONDS, math.ceil(retry)))
    own = _primary({**document, "host": ""}) if status == "ready" else None
    listed = document.get("sites")
    sites = tuple(site for site in map(_primary, listed) if site is not None) if isinstance(listed, list) else ()
    return EnrollAnswer(_primary(document.get("primary")), ask_again, own, sites=sites)


def site_for(sites: Sequence[Primary], domain: str) -> Primary | None:
    """A listed domain's site in an answer's `sites`: the entry for that very domain. A twin's entry is never taken: the
    domain may have a site of its own this key hasn't proved yet; its own enroll call says (`ready`)."""
    return next((s for s in sites if s.host == domain), None)


def _primary(value: Any) -> Primary | None:
    if not isinstance(value, dict):
        return None
    host, gateway_id, site_key = value.get("host"), value.get("gateway_id"), value.get("site_key")
    if not isinstance(host, str) or not isinstance(gateway_id, str) or not isinstance(site_key, str):
        return None
    site = parse_site_key(site_key)
    if site is None or site[0] != gateway_id.lower():
        return None
    return Primary(host, site[0], site[1], site_key.strip(JS_WHITESPACE))


def failed_retry_seconds(status: int, retry_after: str | None) -> int:
    """A failed enroll call's wait: the answer's Retry-After (30 to 3600), else 60, or 3600 after a 401."""
    given = retry_after.strip() if retry_after is not None else ""
    if given.isascii() and given.isdigit():
        return min(3600, max(MIN_RETRY_SECONDS, int(given) if len(given) <= 6 else 3600))
    return 3600 if status == 401 else UNREADABLE_RETRY_SECONDS


def new_nonce() -> str:
    """A random nonce for an enroll call: 32 lowercase hex."""
    return secrets.token_hex(16)
