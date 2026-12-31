"""What a gate knows about a visitor's request, whatever the framework (SPEC.md, "Each request" and "The visitor's
address"). The gate decides nothing from it: it forwards it to Stilebase."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

# What JavaScript's String.prototype.trim() removes: both SDKs and the Worker read a header the same way.
JS_WHITESPACE = "\t\n\v\f\r \xa0                　﻿"
PAYMENT_HEADERS = ("payment-signature", "x-payment")


# Headers some servers take the page from; read as they do, `X_Original_URL` and `X.Original.URL` being the same name.
PAGE_HEADERS = frozenset({"x-original-url", "x-rewrite-url"})
_NOT_IN_A_NAME = re.compile(r"[^a-z0-9]")


@dataclass(frozen=True)
class GateRequest:
    """A visitor's request. `path` is the path with the query, as the framework gives it (never the host); `headers`
    every header as received, in order, names in any case."""

    method: str
    path: str
    headers: tuple[tuple[str, str], ...] = ()
    scheme: str = "http"  # how the request reached the app (behind a TLS-terminating proxy: http; see assume_https)
    ip: str | None = None  # the visitor's address, as far as it can be trusted (the ip_header option)
    asn: int | None = None  # what the edge knows (Cloudflare's request.cf), when there is an edge
    http_protocol: str | None = None
    host: str | None = None  # the host the request came to; None: the Host header (install keys only)
    _index: dict[str, str] = field(default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", tuple((str(n), str(v)) for n, v in self.headers))
        object.__setattr__(self, "_index", headers_of(self.headers))

    def header(self, name: str) -> str:
        """A header's value by name (any case), repeated ones joined; "" when absent."""
        return self._index.get(name.lower(), "")

    @property
    def names_another_page(self) -> bool:
        """Whether a header names a page other than the address asked for (SPEC.md, section 5): Stilebase decides."""
        path = self.path if self.path.startswith("/") else f"/{self.path}"
        return any(_NOT_IN_A_NAME.sub("-", name.lower()) in PAGE_HEADERS and value != path for name, value in self.headers)

    @property
    def payment(self) -> str | None:
        """The agent's payment (PAYMENT-SIGNATURE, else the v1 X-PAYMENT); an empty header is none."""
        return next((self.header(h) for h in PAYMENT_HEADERS if self.header(h).strip(JS_WHITESPACE)), None)


def headers_of(pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Headers keyed by lowercased name, repeated ones joined as HTTP allows (cookies with "; ")."""
    headers: dict[str, str] = {}
    for name, value in pairs:
        key = name.lower()
        separator = "; " if key == "cookie" else ", "
        headers[key] = f"{headers[key]}{separator}{value}" if key in headers else value
    return headers


_MAPPED = re.compile(r"::ffff:(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)


def normalize_ip(ip: str | None) -> str | None:
    """The visitor's address as Stilebase expects it: trimmed, IPv4-mapped IPv6 ("::ffff:8.8.8.8", how dual-stack
    servers report IPv4 visitors) as plain IPv4; None when there is none."""
    trimmed = (ip or "").strip(JS_WHITESPACE)
    mapped = _MAPPED.fullmatch(trimmed)
    return mapped.group(1) if mapped else (trimmed or None)


Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_IPV4 = re.compile(r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}")
_IPV6 = re.compile(r"[0-9a-fA-F:.]+")
_MAX_ADDRESS = 45  # the longest an address can be written (ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255)
_ULA = ipaddress.IPv6Network("fc00::/7")  # IPv6's private addresses


def parse_ip(text: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """An address (IPv4-mapped IPv6 as IPv4), or None when it isn't one (conformance header_addresses)."""
    ip = normalize_ip(text)
    if ip is None or len(ip) > _MAX_ADDRESS:  # a visitor's long text never reaches a pattern
        return None
    if _IPV4.fullmatch(ip):
        return ipaddress.IPv4Address(ip)
    if ":" not in ip or not _IPV6.fullmatch(ip):
        return None
    tail = ip.rsplit(":", 1)[1]
    if "." in tail and not _IPV4.fullmatch(tail):
        return None
    try:
        return ipaddress.IPv6Address(ip)
    except ValueError:
        return None


def parse_networks(given: str | Sequence[str] | None, ignored: list[str] | None = None) -> tuple[Network, ...]:
    """Trusted proxies from a list (a sequence, or a string of entries separated by commas or spaces); entries that
    aren't an address or a range ("10.0.0.0/8", "fd00::/8"), or are too wide (IPv4 wider than /8, IPv6 than /32 or,
    private, /8), are left out, and added to `ignored`."""
    entries = re.split(r"[\s,]+", given) if isinstance(given, str) else list(given or ())
    networks: list[Network] = []
    for entry in entries:
        if not isinstance(entry, str):
            if ignored is not None:
                ignored.append(str(entry))
            continue
        if not entry.strip():
            continue
        network = _parse_network(entry.strip())
        if network is not None:
            networks.append(network)
        elif ignored is not None:
            ignored.append(entry.strip())
    return tuple(networks)


def _parse_network(entry: str) -> Network | None:
    address, *rest = entry.split("/")
    ip = parse_ip(address)
    if ip is None or len(rest) > 1 or (rest and not re.fullmatch(r"0|[1-9]\d{0,2}", rest[0])):
        return None
    # an IPv4-mapped range (::ffff:10.0.0.0/104) is the IPv4 range under it (10.0.0.0/8)
    mapped = ip.version == 4 and ":" in address
    bits = int(rest[0]) - (96 if mapped else 0) if rest else ip.max_prefixlen
    if not 0 <= bits <= ip.max_prefixlen:
        return None
    network = ipaddress.ip_network(f"{ip}/{bits}", strict=False)
    # Too wide would trust what the visitor writes: IPv4 /8 at most; IPv6 /32, or /8 inside its private fc00::/7.
    private = isinstance(network, ipaddress.IPv6Network) and bits >= 7 and ip in _ULA
    if bits < (8 if ip.version == 4 or private else 32):
        return None
    return network


def trusted_proxies(given: str | Sequence[str] | None, report: Callable[[Exception], None] | None = None) -> tuple[Network, ...]:
    """Trusted proxies (the ip_header walk, SPEC.md section 4): the option, else STILEBASE_TRUSTED_PROXIES. Entries left
    out are reported once."""
    ignored: list[str] = []
    networks = parse_networks(given if given is not None else os.environ.get("STILEBASE_TRUSTED_PROXIES"), ignored)
    if ignored and report is not None:
        why = "not an address or range, or too wide: IPv4 wider than /8, IPv6 than /32 or, private, /8"
        listed = ", ".join(json.dumps(entry) for entry in ignored)
        report(ValueError(f"STILEBASE_TRUSTED_PROXIES: ignored {listed} ({why})"))
    return networks


def _trusted(entry: str, networks: Sequence[Network]) -> bool:
    ip = parse_ip(entry)
    return ip is not None and any(ip in network for network in networks)


def without_port(value: str) -> str | None:
    """CloudFront-Viewer-Address: ip:port (IPv6 too, without brackets; [ip]:port accepted), the port dropped."""
    v = value.strip(JS_WHITESPACE)
    if v.startswith("["):
        bracket = re.fullmatch(r"\[([^\]]+)\](?::\d+)?", v)
        return bracket.group(1) if bracket else None
    address, sep, port = v.rpartition(":")
    return address if sep and address and re.fullmatch(r"\d+", port) else None


def header_address(value: str | None, name: str, trusted: Sequence[Network] = ()) -> str | None:
    """The visitor's address from a header the owner's proxy or CDN sets (its lines joined with ", ", in order):
    CloudFront-Viewer-Address without its port; from a list (X-Forwarded-For), walking from the right, the first entry
    not among the trusted proxies (the entries before it are the visitor's to write), the leftmost when every one is.
    Not an address: None."""
    if value is None:
        return None
    if name.strip().lower() == "cloudfront-viewer-address":
        return _address(None if "," in value else without_port(value))
    entries = [entry.strip(JS_WHITESPACE) for entry in value.split(",")]
    i = len(entries) - 1
    while i > 0 and _trusted(entries[i], trusted):
        i -= 1
    return _address(entries[i])


def _address(text: str | None) -> str | None:
    return normalize_ip(text) if parse_ip(text) is not None else None


def address_from(
    headers: Mapping[str, str], name: str | None, fallback: str | None, trusted: Sequence[Network] = ()
) -> str | None:
    """The visitor's address from the header `name` names (header_address), else the server's own address for the
    connection."""
    if name:
        return header_address(headers.get(name.lower()), name, trusted)
    return fallback or None
