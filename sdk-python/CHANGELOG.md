# Changelog

## 0.3.3

Every request that may be for another page is asked about (SPEC.md section 5). Update if your server can take the page
from a header (`X-Original-URL`, `X-Rewrite-URL`: Symfony before August 2018, some IIS set-ups).

- A request with one of those headers naming a page other than the address asked for is never passed as a skipped file,
  answered from a remembered pass, or given another request's decision. A proxy that sets the header to the very
  address changes nothing; one that rewrites addresses makes the gate ask more often.
- A raw `#` in the address is never skipped.
- The package's description and keywords.

## 0.3.2

The visitor's address behind several proxies or CloudFront (SPEC.md section 4).

- New keyword `trusted_proxies` / `STILEBASE_TRUSTED_PROXIES` (addresses and ranges such as `10.0.0.0/8`, separated by commas or
  spaces): when `ip_header` names a list such as `X-Forwarded-For`, the gate walks it from the right past your own proxies,
  so a load balancer and nginx in front both count as yours. Without it, nothing changes: the last entry, as before.
  Ranges too wide to be your own (IPv4 wider than `/8`; IPv6 wider than `/32`, or `/8` inside the private `fc00::/7`)
  are left out.
- `ip_header: "cloudfront-viewer-address"` reads CloudFront's `ip:port` without the port (IPv6 too). Before, the port stayed
  on, and Stilebase couldn't match the address.
- An entry that isn't an address (`unknown`) now gives no address, rather than being sent as one.
- Requests without an address no longer wait on another request's decision: visitors without one can't be told
  apart.
- SPEC.md section 12: how a gate that is a reverse proxy in front of a whole site answers when it or the site fails.
  It changes nothing for the SDKs.

## 0.3.1

Several sites behind one gate (SPEC.md section 11, "Several sites: `STILEBASE_DOMAINS`").

- New keyword `domains` / `STILEBASE_DOMAINS` (commas or spaces between domains, at most 50): with an install key, each
  listed domain, or its `www.` twin, is decided with **that domain's own site**, never another's, so one server can
  serve different clients' sites. Entries that aren't bare domains are ignored with a warning.
- Every enroll call carries the list, and Stilebase answers with each listed domain's site (`sites`), so a new process
  learns every site from one call. A listed domain without a site (not proven yet, archived, paused) lets its visitors
  through and is reported to Stilebase as the owner's own (`source: "domain"`).
- Settings, remembered passes, decisions in flight and the circuit breaker are kept per site: a visitor remembered on
  one site is asked about on another, and one site's failures never open another's breaker.
- A host that isn't listed lets its visitors through and isn't reported (a visitor picks the `Host`), never decided
  with the key's primary site, which may be another client's. A port never hides a listed domain (`a.com:8443` is
  `a.com`'s). With a site key, `STILEBASE_DOMAINS` is ignored with a warning. With `STILEBASE_DOMAIN` set too, it's listed as well, and hosts
  that aren't listed are decided with its site.
- Nothing changes for gates without `STILEBASE_DOMAINS`.

## 0.3.0

Install keys (SPEC.md section 11). `STILEBASE_KEY` can hold an account's install key (`sbi_…`) instead of a site key:
one value for every site of the account. The gate reports the host it serves to Stilebase
(`/v1/gate/keys/{id}/enroll`), answers Stilebase's check of that host itself (`/.well-known/stilebase-verify.txt`,
never passed to your site), and then decides with the site key Stilebase hands back. Until it has one, every request
passes.

- New option `domain` / `STILEBASE_DOMAIN`: the site's domain. Without it the gate reports the request's host, and
  Stilebase asks you before adding a first site found that way (**Add it?** in the dashboard): a visitor chooses the
  `Host` header. With it, the domain is added once its check passes. Each enroll call says which it was (`source`).
- One enroll call at a time, at most every 10 seconds. Up to 8 hosts are kept, and the one seen most is reported
  first, so made-up `Host` values don't crowd out your own.
- A failed enroll call, or a `200` it can't read, holds every enroll call of the key for its `Retry-After` (else a
  minute; an hour after a `401`).
- A site key refused (`401`: rotated) or gone (`404`: archived) is enrolled again at once. If Stilebase then names no
  site, the gate leaves the one it held and every request passes until there is one.
- A process's first request waits for the first enroll call and the site's settings within the 3-second budget.
- With an install key, `decide` and `settle` carry the reported host (`request.host`).

Site keys (`sbk_…`) work as in 0.2.1.

`GateOptions.domain` comes last, so options passed by position keep 0.2's order.

## 0.2.1

A request carrying `Stilebase-Collect` (AgentView's collector) never shares an in-flight decision, either way:
behind a gate that can't see visitors' addresses, an agent asking for the same page at that moment would otherwise
get the collector's pass. Stilebase's Collect now needs 0.2.1 or later. (0.2.0 was never released.)

## 0.2.0

The thin gate (SPEC.md): the gate forwards each request to Stilebase (`/v1/gate/sites/{id}/decide`) and does what it
says; every rule (agents, scripts, browser checks, prices) now runs at Stilebase. A paid page is held until the payment
is settled (`/settle`), so an agent is charged only for a page it got; Stilebase can ask for a copy of an answer
(`capture`, AgentView). New options: `disabled` (`STILEBASE_DISABLED`), `assume_https`. Removed: `catch_http_clients`,
`catch_hidden_agents`, `check_browsers` (Stilebase decides). `GateRequest` takes the path and header pairs, never a URL.
Needs a Stilebase with the `/v1/gate` API. `AsyncGate`: a decision past its budget (1 second by default) isn't
cancelled: it finishes in the background, so its connection is kept for the next request. `SyncGate` gives each network
step the whole budget, so a new connection's handshake fits. Idle connections to Stilebase are kept 50 s.

## 0.1.0

First release: the gate for ASGI (FastAPI, Starlette…), WSGI (Flask…) and Django. It does what Stilebase's
Cloudflare Worker does, run from one site key, with its settings fetched from Stilebase.
