"""Runs cases.json through the Python SDK and writes its answers to python.json (tests/differential.rs compares the
crate's with them). From sdk-python: `uv run python ../protocol-rs/tests/differential/generate.py`."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any

from stilebase_sdk.gate._core import Pass, Respond, Settings, decide_body, read_answer
from stilebase_sdk.gate._install import bare_domain, normalize_host, parse_install_key, proof_answer, read_enroll_answer
from stilebase_sdk.gate._request import GateRequest, normalize_ip
from stilebase_sdk.gate._signing import parse_site_key, signed_headers

HERE = Path(__file__).parent


def text(value: Any) -> str:
    """A string, or {"repeat", "times", "then"} for long ones."""
    if isinstance(value, str):
        return value
    return value["repeat"] * value["times"] + value.get("then", "")


def nonce(name: str) -> str:
    match = re.fullmatch(r"nonce(\d+)", name)
    return "a" * int(match.group(1)) if match else name


def proof_path(secret: str, host: str, path: str) -> str:
    def sig(match: re.Match[str]) -> str:
        kind, n = match.group(1), nonce(match.group(2))
        mac = hmac.new(secret.encode(), f"challenge:{host}:{n}".encode(), hashlib.sha256).hexdigest()
        if kind == "SIG":
            return mac.upper()
        if kind == "sigpct":
            return "".join(f"%{ord(c):02X}" for c in mac)
        return mac

    path = re.sub(r"\{(sig|SIG|sigpct):([^}]*)\}", sig, path)
    return re.sub(r"\{(nonce\d+)\}", lambda m: nonce(m.group(1)), path)


def headers_of(value: Any) -> list[tuple[str, str]]:
    if isinstance(value, list):
        return [(n, v) for n, v in value]
    return [("x-strip" if i % value["strip_every"] == 0 else f"x-h{i}", f"v{i}") for i in range(value["generate"])]


def key(parsed: tuple[str, str] | None) -> dict[str, str] | None:
    return None if parsed is None else {"id": parsed[0], "secret": parsed[1]}


def settings(document: Any) -> dict[str, Any] | None:
    read = Settings.parse(document)
    return None if read is None else read.read()


def answer(status: int, body: Any) -> dict[str, Any]:
    read = read_answer(status, body)
    if not read.usable:
        return {"usable": False}
    decision = read.decision
    if isinstance(decision, Respond):
        sent = {k.lower(): v for k, v in decision.headers.items()}
        if decision.status == 503 and decision.body == b'{"error":"payment_outcome_unknown"}':
            return {"action": "unknown_payment", "retry_after": int(sent["retry-after"])}
        sent.pop("cache-control", None)
        body_text = decision.body.decode() if decision.status not in (204, 205, 304) else None
        return {"action": "respond", "status": decision.status, "headers": sent, "body": body_text}
    assert isinstance(decision, Pass)
    hold = decision.hold.max_bytes if decision.hold else None
    capture = None if decision.capture is None else {"token": decision.capture.token, "max_bytes": decision.capture.max_bytes}
    remember = None if hold is not None or read.remember is None else int(read.remember)
    return {"action": "pass", "headers": dict(decision.response_headers), "settle_after": hold, "capture": capture, "remember": remember}


def site(value: Any, with_host: bool = True) -> dict[str, str] | None:
    if value is None:
        return None
    out = {"gateway_id": value.gateway_id, "site_key": value.site_key}
    return {"host": value.host, **out} if with_host else out


def enroll(document: Any) -> dict[str, Any]:
    read = read_enroll_answer(document)
    return {
        "readable": read.readable,
        "ask_again": read.ask_again_seconds,
        "primary": site(read.primary),
        "own": site(read.own, with_host=False),
        "sites": [site(s) for s in read.sites],
    }


def decide(case: dict[str, Any]) -> dict[str, Any]:
    r = case["request"]
    request = GateRequest(
        method=r["method"],
        path=r["path"],
        headers=tuple(headers_of(r["headers"])),
        scheme=r["scheme"],
        ip=r["ip"],
        asn=r.get("asn"),
        http_protocol=r.get("http_protocol"),
    )
    read = Settings.parse(case["settings"])
    assert read is not None
    return decide_body(request, read, case["assume_https"])


def main() -> None:
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    secret, install = cases["secret"], cases["install_secret"]
    out: dict[str, Any] = {
        "signing": [
            signed_headers(
                text(c.get("secret", secret)), c["method"], c["path"], text(c["body"]).encode(), float(c["timestamp"])
            )
            for c in cases["signing"]
        ],
        "site_keys": [key(parse_site_key(k)) for k in cases["site_keys"]],
        "install_keys": [key(parse_install_key(k)) for k in cases["install_keys"]],
        "client_ips": [normalize_ip(ip) for ip in cases["client_ips"]],
        "hosts": [normalize_host(h) for h in cases["hosts"]],
        "domains": [bare_domain(text(d)) for d in cases["domains"]],
        "proofs": [
            proof_answer(install, c["host"], c["method"], proof_path(install, c["host"], c["path"])) for c in cases["proofs"]
        ],
        "settings": [settings(d) for d in cases["settings"]],
        "settings_large_numbers": [settings(d) for d in cases["settings_large_numbers"]],
        "answers": [answer(c["status"], c["body"]) for c in cases["answers"]],
        "decide_bodies": [decide(c) for c in cases["decide_bodies"]],
        "enroll_answers": [enroll(d) for d in cases["enroll_answers"]],
    }
    for name, values in out.items():
        if name == "signing":
            out[name] = [{"timestamp": h["Stilebase-Timestamp"], "signature": h["Stilebase-Signature"]} for h in values]
    target = HERE / "python.json"
    target.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {target}", file=sys.stderr)


if __name__ == "__main__":
    main()
