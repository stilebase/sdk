# Stilebase SDKs

The official [Stilebase](https://stilebase.com) SDKs for JavaScript/TypeScript and Python.

Stilebase lets people's AI assistants buy from websites, with the person approving every order (in
early access). It also shows owners which AI agents visit, lets them decide what each may do, and gives their site its
own agent that answers others.

The SDKs' first module is **the gate**, the open-source part that connects a site to Stilebase. It runs inside your app,
asks Stilebase about each request and does what the answer says. People, search engines and link previews see no change.

Asking agents to pay per request, in the open [x402](https://x402.org) format (USDC on Base), is one of the owner's
options. It's off for new sites, which only watch.

If Stilebase can't be reached, everyone gets the site as usual: the gate never breaks it.

| Package | Install | Works with |
| --- | --- | --- |
| [`@stilebase/sdk`](sdk-js) | `npm i @stilebase/sdk` | Express, Cloudflare Workers, Hono, Bun, Deno (Node 20+, no dependencies) |
| [`stilebase-sdk`](sdk-python) | `pip install stilebase-sdk` | FastAPI, Starlette, Litestar, Django, Flask, any ASGI or WSGI app (Python 3.10+) |

## Quick start

1. Create a gateway for your site at [stilebase.com](https://stilebase.com) and copy its **site key**.
2. Set it on your server: `STILEBASE_KEY=sbk_…`. (From 0.3, an install key, `sbi_…`, serves every site of your
   account from one value: [SPEC.md](SPEC.md) section 11.)
3. Add one line:

```ts
// Express
import { gate } from "@stilebase/sdk/gate/express";
app.use(gate());
```

```python
# FastAPI / Starlette
from stilebase_sdk.gate.asgi import GateMiddleware
app.add_middleware(GateMiddleware)
```

The gate fetches its settings (which agents to ask, which checks to run) from Stilebase, so new agents reach your
site without a redeploy. Each package's README has every framework and option, and the visitor's address behind a
proxy.

## In this repository

| Path | What |
| --- | --- |
| [`sdk-js/`](sdk-js) | `@stilebase/sdk` on npm |
| [`sdk-python/`](sdk-python) | `stilebase-sdk` on PyPI |
| [`conformance/`](conformance) | The test cases every gate must pass, shared with Stilebase's server |
| [`SPEC.md`](SPEC.md) | How a gate behaves: the spec for these SDKs and for a gate in any other language |

## Contributing and security

Issues and pull requests are welcome; see [CLAUDE.md](CLAUDE.md) for how the code is laid out and checked. Please
report security problems privately, as [SECURITY.md](SECURITY.md) describes, not in a public issue.

[MIT](LICENSE)
