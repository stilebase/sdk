# TODO

What's known and not yet done, each with why it waits. Review findings that aren't blocking
(`.claude/rules/development-workflow.md`) go here.

## Differences the protocol-rs differential tests found in the SDKs

Found by comparing the crate with both SDKs on many edge inputs (`protocol-rs/tests/differential`). None changes a
gate's behaviour on a real request, so none blocks a release; each waits for the next change to that SDK, which
changes both and the cases together.

- **Python `normalize_ip` matches non-ASCII digits** in the IPv4-mapped form (\d is Unicode). *Waits:* an address
  from a framework is ASCII; \d becomes [0-9] with the next Python change.
- **Python `_NONCE` accepts a final newline** (the pattern's end anchor matches before it), so a proof nonce ending in a
  newline is read. *Waits:* the signature still has to match; use a full match with the next change.
- **JavaScript `proofAnswer` reads `??n=` as `n`** (`URLSearchParams` drops one leading `?`). *Waits:* the signature
  still has to match; slice the query by hand with the next change.
- **JavaScript `decideBody` sends an empty scheme as an empty string**; Python sends `http`. *Waits:* adapters always
  give a scheme; default it to `http` with the next change.
- **JavaScript `signedHeaders` throws on an empty secret** (WebCrypto refuses an empty HMAC key). *Waits:* a parsed key's
  secret is never empty; the gate treats a throw as a failure and passes the request.

## Before releasing protocol-rs 0.1.0

Repository settings, which no file here can set (CLAUDE.md, "Releases"). *Waits:* a repository admin.

- **The tag ruleset covers `protocol-rs-v*`**: only admins create those tags, and nobody updates or deletes them (the
  rule for a failed run in CLAUDE.md needs an admin's deletion before a GitHub release exists).
- **`protocol-rs` and `protocol-rs-recordings` are required checks on `main`**, so no change to the crate, its
  changelog section or the recordings merges red.
- **A decision on immutable releases** (GitHub's setting that locks a release's tag and assets once published): on,
  a released tag can't be moved or deleted even by an admin; it also applies to every release of this repository.

## Before releasing 0.3.1

Nothing open. Checked December 12, 2026: Stilebase's production API reads `domains` on enroll calls (an unknown key
gets `401` for a call carrying a list, `422` when `domains` isn't one), and it runs the server version that answers
`sites`; that version's answer for a key with two proven sites, both listed, read by 0.3.1's own parser, gave each
domain its own site, its twin none, and no `sites` without `domains`. Not called with a real key against production
itself: the same enroll call 0.3.0 gates make, with one field more.

## Before releasing 0.3.0

Nothing open. Checked December 11, 2026: Stilebase's production API serves 0.3's calls. An enroll call for an unknown
key gets `401`, one without `nonce` or with an unknown `source` gets `422`, and a `decide` with `request.host` for an
unknown site gets 404 "No Stilebase gateway for this site".

## Released 0.2.1 (the thin gate; 0.2.0 was never released)

`@stilebase/sdk@0.2.1` is on npm (November 23, 2026, published by hand: CLAUDE.md, "Releases"); `stilebase-sdk` 0.2.1
is on PyPI (November 24, 2026, through the workflow).

Open:

- **Delete the failed `sdk-js-v0.2.1` run (45022097362)**, keeping its tag: npm has 0.2.1 from that run's tarball (its
  hash is in CLAUDE.md, "Releases"). A re-run would run the old `npm publish release/*.tgz`, which npm reads as the
  GitHub repository `release/stilebase-sdk-0.2.1.tgz` and would publish whatever that holds. Save its build and smoke
  logs first (the record that the tarball passed every check). *Waits:* a repository admin.
- **Deprecate npm's `0.0.0-stage` placeholder** (`npm deprecate @stilebase/sdk@0.0.0-stage "placeholder"`). *Waits:* an
  npm owner with 2FA.

Stilebase's production API serves the thin gate's calls (`/v1/gate/sites/{id}/settings`, `/decide`, `/settle`):
checked November 22, 2026 (an unknown site answers "No Stilebase gateway for this site", not a missing
route). Also done: Stilebase's payment journal; the end-to-end run on dev through every adapter (November 20, 2026; its
first run found a decision cut off at 300 ms aborted the connection it was opening, so after 5 s idle every agent passed
free: fixed with a 1 s budget, calls not aborted, connections kept; the rerun passed); AgentView's collector among
agents in flight, end to end against the API (never sharing a decision, never a visit). Not blocking: the capture
case, which Stilebase only asks for from AgentView's continuous mode; until then no gate captures.

## Both SDKs

- **A paid answer keeps the site's own `Cache-Control`** (in-app gates). Behind a CDN that caches pages, a paid
  answer with its receipt could be served from the cache to other agents. SPEC section 12 makes a proxy gate send
  paid answers `private, no-store` and forbids a page cache in front of it; an in-app gate does neither yet.
  *Waits:* it changes what every live site sends; a release of its own, with the README's CDN advice.
- **IPv4 trusted proxies accept any range down to `/8`**, public ones included (`52.0.0.0/8`). IPv6 is split into
  private (`/8`) and public (`/32`). *Waits:* the right IPv4 limit for public ranges (owners' load balancers come in
  ranges of many sizes); a too-wide range is already reported when it's left out.
- **The IP header is read whoever connects** (in-app gates), even with trusted proxies set: an app reachable directly
  takes the header from anyone. A proxy gate reads it only from a trusted peer (SPEC section 12). *Waits:* the
  adapters know the peer, but owners behind a platform's proxy (Heroku, Render) don't know its address; an option,
  not the default.
- **Releases: check that Stilebase serves the version's calls** (priority: medium). A gate whose calls fail lets
  everyone through, so a version published before Stilebase's production API (`https://stilebase.com`, the SDKs'
  default) serves its calls would let every agent read free, and sites would log errors that don't say why (a missing
  settings route reads as "no gateway for this site key"). Today the releaser checks by hand. Wanted: a step in
  `release.yml` that, before publishing, sends production the version's `settings`, `decide` and `settle` requests
  (method, path and body as the SDKs build them) for a well-formed unknown site, and publishes only on Stilebase's own
  answer to each: today 404 "No Stilebase gateway for this site", for all three. (`captures` is left out: a failed
  capture changes nothing for visitors, SPEC.md section 9.) What the design has to settle (from the reviews of this
  item):
  - Driving the built package wouldn't send `decide` or `settle` (after a settings 404 a gate stops asking), so the
    requests have to come from the SDKs' own code another way. The expected answers have to be written where
    Stilebase's tests read them. A public endpoint listing the calls Stilebase serves would be sturdier than relying
    on the order of its checks.
  - It shows only that the calls are routed and their bodies parse. It doesn't check signing (answered before any
    signature is checked), renamed or dropped fields (unknown fields are ignored) or a new settings format: those
    stay a check by hand.
  - A refused run can be re-run once production serves the calls; retry a transient failure (5xx, timeout) first.
  - It checks once, at release: production later deployed from an older commit would go unnoticed (a scheduled
    probe of the published versions would catch it).
  - No secrets and no `id-token` (the probes need no site key); `release.yml`'s triggers, `if:` conditions and "on
    main" check stay as they are (CLAUDE.md, "Releases").
  - "An end-to-end test against a running Stilebase API" (below) covers more, but against a test instance, not
    production.

  *Waits:* 0.2.1's calls are served (the 0.2.1 section above); due before the next release that adds or moves a call.

- **Late decisions, from the budget fix (November 20, 2026; review findings, none blocking):** a call past its budget
  runs on up to 5 s and holds a pool connection (Python: 1000): with Stilebase half slow, the pool can fill and new
  calls pass uncounted (`NOT_ASKED`); a cap on calls running late, or counting pool waits while some run late. JS
  reports a late call twice (late, then its 5 s abort); Python reports only the first. Requests waiting on a late
  leader: JS may still get its late answer, Python passes at the leader's budget. A late plain `pass` with `remember`
  could still be remembered (it's dropped). The sync gate aborts a call at its budget (per step: a request can wait
  several budgets when Stilebase is slow); a small executor would give it an overall deadline and let calls run on. The ASGI middleware never closes its gate, so a late call at shutdown is
  destroyed pending. No test proves a late call's connection is pooled (the fakes have no pool). *Waits:* seen in
  production.

- **No local skip option:** a site's own health check or uptime probe, sent by a script's user agent (curl,
  Python-urllib), is asked about like any request and gets the 402: the container is then marked unhealthy. Today the
  site answers such paths before the gate (mounting the gate on the rest). An option such as `skip_paths` on the
  middleware, matched as SPEC.md section 5 does, would do it for everyone. *Waits:* a design for how it combines with
  Stilebase's `skip_paths` (a local one must never be able to free a paid page by accident).
- **More frameworks and languages:** Next.js, Fastify and Koa adapters for `@stilebase/sdk` (Hono works today through
  the fetch adapter); Go, PHP and Ruby gates on [SPEC.md](SPEC.md) and `conformance/`. *Waits:* demand.
- **An end-to-end test against a running Stilebase API.** *Waits:* both SDKs pass the same conformance cases.
- **Some unusual paths are named differently by the two SDKs:** the JS SDK reads the path through `new URL` (it
  resolves `..` and `%2e%2e`, turns `\` into `/`, encodes `"` `<` `>` `{` `}` `|`); the Python SDK keeps the path as the
  server gave it. Only the path sent to Stilebase differs. *Waits:* rare; no page is freed by it.
- **Cookie fields joined with ", "** (the Fetch API joins HTTP/2's separate Cookie fields so, on Deno and Bun): a
  forwarded cookie is found only in the first. The Worker splits at ";" only, and the conformance cases say nothing about it.
  *Waits:* strict detection is off by default; a shared case first.
- **Python: the sync gate's budgets are per network step.** httpx's sync client has no overall deadline: `decide`
  applies `timeout_ms` to each of connect, write and read, and the first settings load splits its 3 s across the steps
  (1, 0.5, 1, 0.5 for the pool). A read that trickles in can still run longer. The async gate enforces totals with
  `asyncio.wait_for`. *Waits:* a true deadline costs a thread per call or a watchdog closing the connection;
  Stilebase's API answers or fails fast.
- **An absolute-form target under uvicorn's h11** keeps its whole target as the path (`//host/x`), where Express names
  `/x`. *Waits:* Starlette doesn't route it either; no page is freed.
- **Python: the sync and async gates repeat their calls** (settings, decide, settle, captures) around one core without
  IO (`_core.py`). *Waits:* every rule is in the core; the drivers differ only in how they wait (asyncio or threads),
  and sharing in-flight decisions exists only in the async one.

- **A rewrite before the gate:** Express names the visitor's page (originalUrl), while WSGI, and ASGI without
  `raw_path`, name the path after the rewrite. *Waits:* WSGI and ASGI hand the app no original URL to read; mount the
  gate before rewrites.
- **Publishing isn't tied to the release tags:** without a deployment environment (a choice, November 23, 2026), the
  npm and PyPI trusted publishers accept any run of `release.yml`, from any branch, so anything that can push here
  could publish; and only `release.yml`'s `if:` conditions keep a run for one package from publishing the other.
  Per-package environments (`release-npm` for `sdk-js-v*`, `release-pypi` for `sdk-py-v*`), each publisher registered
  to its own, would tie each to its tags. *Waits:* the admins chose no environment; write access is kept to them
  (CLAUDE.md, "Releases").
- **A capture is sent to the site the gate serves when it's sent, not the one that decided it** (install keys, 0.3
  review). After the gate moves to another site (an enroll answer names a new primary), a capture token issued by the
  old site is posted to the new one and refused there: one AgentView sample lost. *Waits:* no money or access involved,
  and a move between sites is rare. Fix: keep the deciding site on each queued capture, or drop the queue on a move.
- **Python's `Hold` carries the site's signing secret** (install keys, 0.3 review), kept out of its repr only. JS
  keeps it off the ticket (a site may log it). `dataclasses.asdict(hold)` or `vars(hold)` in a site's own debugging
  would print it. *Waits:* only code that dumps the gate's internal objects shows it. Fix: keep the site in a
  `WeakKeyDictionary` keyed by the hold, as JS does with its WeakMap.

## At Stilebase, not in the SDKs

Server-side findings from these reviews (pricing unusual page URLs conservatively, a `__Host-` name for the pass
cookie) are tracked at Stilebase, not here.

## @stilebase/sdk

- **The test tooling's dependencies** (vitest 2 and its vite and esbuild) have open advisories. Bump them in a
  `chore/` pull request. *Waits:* development only; nothing ships with them (the package has no runtime dependencies).
- **Express: `url.parse` on every request.** Node 24 can print DEP0169 once when the SDK isn't under `node_modules`
  (bundled or linked), and a plain `/...` target is parsed twice (here and in the core). Express itself uses
  `url.parse` only for unusual targets; doing the same would avoid both. *Waits:* a warning at most, no wrong page.
- **The build's `external: ["node:url"]` is redundant:** tsup strips the `node:` prefix and ships a bare `url` import.
  *Waits:* Node, Bun and Deno resolve `url` to the built-in; only a bundler that polyfills it would differ.

## stilebase-sdk

- **Django's middleware is sync only.** Under Django on ASGI every request hops to a thread, and a request with a
  payment holds one through two calls (`decide` and `settle`, each up to `settle_timeout_ms`, 65 s) plus the view: over
  two minutes at worst. It needs an async middleware (`async_capable`). *Waits:* sync Django, the common case, is fine.
- **The ASGI middleware doesn't gate WebSocket connections** (it passes every scope that isn't `http`). *Waits:* few
  sites serve their content over WebSockets.
