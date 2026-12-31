# stilebase-sdk

Connect your site to [Stilebase](https://stilebase.com) from Python. **The gate** (`stilebase_sdk.gate`) asks Stilebase
about each request and does what the answer says, so you see which AI agents (GPTBot, ClaudeBot, PerplexityBot…) visit
and decide what each may do. People, search engines and link previews see no change. The gate has no rules of its own:
Stilebase decides, so they change without a new release. If Stilebase can't be reached or answers late, everyone gets
your site as usual.

Asking agents to pay per request, in the open [x402](https://x402.org) format (USDC on Base), is one of the owner's
options. It's off for new sites, which only watch.

## Install

```bash
pip install stilebase-sdk
```

Set the **site key** from your gateway page in Stilebase (**Reveal secret**). Keep it on your server only.

```bash
STILEBASE_KEY=sbk_…
```

**One key for every site (0.3):** instead of a site key, an **install key** (`sbi_…`, Settings → Install in
Stilebase) finds its site by itself: the gate reports the host it serves, answers Stilebase's check of it, and then
decides with that site, exactly as with its site key. Until then everyone gets the site. Set the site's domain,
`STILEBASE_DOMAIN=example.com` (or the keyword `domain`), on a public server, behind a proxy that doesn't pass the
`Host` header, or when one key serves sites on several servers: the gate then serves that domain's own site, and
Stilebase adds it once its check passes. Without it, the host the gate finds waits for your yes in the dashboard
(**Add it?**).

**Several sites behind one gate (0.3.1):** list them, `STILEBASE_DOMAINS=a.com,b.com` (or the keyword `domains`). A
request to a listed domain (or its `www.` twin) is decided with that domain's own site, never another's: one
server can serve different clients' sites. A listed domain Stilebase hasn't added yet, or whose site is archived or
paused, lets its visitors through. Each site keeps its own settings, remembered visitors and circuit breaker. A
host you don't list lets its visitors through too, and isn't reported (add it to the list to have it decided), unless
`STILEBASE_DOMAIN` is set: then it's decided with that domain's site. `STILEBASE_DOMAINS` needs an install key. List only domains that serve their own pages: a visitor can send any
listed domain's `Host`.

Python 3.10 or later. The only dependency is `httpx`.

### FastAPI, Starlette (ASGI)

```python
from stilebase_sdk.gate.asgi import GateMiddleware

app.add_middleware(GateMiddleware)
```

### Flask (WSGI)

```python
from stilebase_sdk.gate.wsgi import GateMiddleware

app.wsgi_app = GateMiddleware(app.wsgi_app)
```

### Django

```python
# settings.py
MIDDLEWARE = ["stilebase_sdk.gate.django.GateMiddleware", ...]  # first
STILEBASE_GATE = {"ip_header": "cf-connecting-ip"}  # optional
```

### Anything else

```python
from stilebase_sdk.gate import GateRequest, Respond, SyncGate  # or AsyncGate, with `await`

gate = SyncGate()
decision = gate.check(GateRequest(method, path_with_query, header_pairs, scheme=scheme, ip=client_ip))
if isinstance(decision, Respond):
    ...  # send decision.status, decision.headers, decision.body instead of your page
else:
    ...  # serve the page, adding decision.response_headers
    # decision.hold: a payment. Hold your answer, then `gate.settle(decision.hold, status, body)`: a Pass means send
    #   it (with that Pass's response_headers), a Respond means send that instead.
    # decision.capture: send a copy with `gate.capture(...)` (AgentView).
```

## Check it

On your gateway page, press **Test now**. By hand: `curl -i -A GPTBot https://your-site.example/` gets a 402.

## What it does

For each request, the gate sends Stilebase the method, path and headers (never the host, the body, your cookies or
`Authorization`) and does what the answer says: let it through (remembering a person for a while, so their next
pages aren't asked about), answer it (a 402, Stilebase's browser check, the domain-verification file), or, for an
agent that pays, hold your page until the payment is settled, so an agent is charged only for a page it got. Static
files (`.css`, `.js`, images, fonts) pass without asking: agents read them without paying. Anything that goes wrong
lets the request through; a payment whose outcome isn't known gets `503` with `Retry-After`, never the page.

## Options

```python
GateMiddleware(
    app,
    key="sbk_…",  # or an install key, sbi_…; default: STILEBASE_KEY
    domain="example.com",  # with an install key: the site's domain, reported instead of each request's host
    domains="a.com,b.com",  # with an install key: the sites this gate serves, each decided with its own
    ip_header="cf-connecting-ip",  # the visitor's address from a header your proxy or CDN sets
    trusted_proxies="10.0.0.0/8",  # your own proxies, skipped in an ip_header list (default: STILEBASE_TRUSTED_PROXIES)
    disabled=True,  # let everyone through and ask nothing (default: STILEBASE_DISABLED=1)
    assume_https=False,  # tell Stilebase the scheme the app sees (default: https, as behind a proxy that ends TLS)
    on_error=lambda error: log.warning(error),  # default: a warning on the "stilebase_sdk.gate" logger
)
```

**The visitor's address:** the connection's (ASGI) or `REMOTE_ADDR` (WSGI, Django); behind a proxy, make those the
visitor's (`--proxy-headers`, `ProxyFix`), or name the header your proxy sets with `ip_header` (from a list such as
`X-Forwarded-For`, its last entry, or the last that isn't one of your `trusted_proxies`: a load balancer and nginx
both in front; `CloudFront-Viewer-Address` without its port). Never a header the visitor can set. Under WSGI (Flask,
Django on WSGI) a server that keeps header names with underscores (uWSGI, gunicorn before 22) puts a visitor's
`X_Forwarded_For` under the same name as `X-Forwarded-For`, and so does any WSGI middleware that reads it (`ProxyFix`
included): there, have your front proxy drop header names with underscores, or use a server that refuses them
(gunicorn 22 and later).

## Undo

Remove the middleware, set `STILEBASE_DISABLED=1`, or press **Pause** on the gateway page.

## Licence

MIT
