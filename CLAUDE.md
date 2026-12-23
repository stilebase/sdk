# Stilebase SDKs

The public SDKs for [Stilebase](https://stilebase.com): `@stilebase/sdk` (npm) and `stilebase-sdk` (PyPI). Each is
its own project with modules inside; the first module is **the gate**, which asks AI agents to pay per request with
x402 v2 (USDC on Base) and lets people through. [SPEC.md](SPEC.md) is how a gate behaves; read it before changing
one.

How changes are built (branches, build/test/review cycles, merging, releases): `.claude/rules/development-workflow.md`.
Never commit or push to `main` directly: every change goes on its own branch and reaches `main` by a squash-merged pull
request once all CI checks are green. A ruleset enforces it.

This repository is public. Nothing in it may mention Stilebase's private code, infrastructure, hosts, keys or
customers. The SDKs talk only to Stilebase's public API.

## Layout

- `sdk-js/`: `@stilebase/sdk`, TypeScript, tsup, vitest, Node 20+, **no runtime dependencies** (WebCrypto, `fetch`).
  Entries `.` (the `gate` namespace, `VERSION`), `/gate` (`createGate`, framework-neutral), `/gate/express`,
  `/gate/fetch` (Workers, Hono, Bun, Deno). `protocol.ts` builds and reads the calls; `core.ts` is the gate.
- `sdk-python/`: `stilebase-sdk`, Python 3.10+, depends only on `httpx`, hatchling, typed (`py.typed`, mypy strict).
  `stilebase_sdk.gate`: `_core.py` is the gate without IO (no httpx; `_http.py` holds the client limits) (reading settings and answers, skipped paths, remember keys,
  the decide body, the breaker, the remembered answers); `AsyncGate` (`_async.py`) and `SyncGate` (`_sync.py`) make the
  calls to Stilebase. Adapters `asgi`, `wsgi`, `django` hold a paid answer until it's settled and copy one for capture.
- `protocol-rs/`: `stilebase-protocol`, Rust: the protocol's wire pieces (signing, keys, the documents) with no decision logic;
  `tests/conformance.rs` runs `conformance/vectors.json`. Not on crates.io (`publish = false`): released by a git tag
  `protocol-rs-v<version>` that other Rust projects depend on (`protocol-rs/README.md`, "Using it").
- `conformance/`: `vectors.json` and `settings.example.json`, the cases every gate must pass. Both SDKs test
  against them, and so does Stilebase. They describe what Stilebase does: change them only together with it
  (`conformance/README.md`).

## Build & test

```bash
cd sdk-js && npm ci && npm run typecheck && npm run lint && npm test && npm run build && npm run smoke
cd sdk-python && uv sync && uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
cd protocol-rs && cargo fmt --check && cargo clippy --all-targets -- -D warnings -W clippy::pedantic && cargo test && cargo package --locked
```

`npm run smoke` and `sdk-python/scripts/smoke.sh 3.10` install the built package the way users get it (a packed
tarball in an empty project; the wheel in a clean Python 3.10) and import every entry. CI (`.github/workflows/ci.yml`)
runs all of it, the Python suite on 3.10 to 3.13.

## Rules the gate keeps

These are what the reviews check first. Breaking one is a blocking finding.

- **Forward, obey, fail open.** A gate has no logic of its own (SPEC.md): it forwards each request to Stilebase, does
  what the answer says, and passes the request when anything goes wrong. Who's an agent, the browser checks, prices
  and payments are Stilebase's: none of it goes into an SDK. The only things a gate decides are mechanical: skipped
  paths, remembered answers, the circuit breaker, holding a paid answer and copying a captured one.
- **Never break the site.** When Stilebase can't be reached, errors or answers late, everyone gets the site. The one
  exception is in SPEC.md: a request carrying a payment gets `503` rather than a page whose payment can't be told.
- **Never delay or change the visitor's answer** for a capture (SPEC.md section 9).
- **Never tell an agent it wasn't charged when the outcome is unknown** (a settlement without an answer).
- **Never trust a header the visitor can set** for their address (SPEC.md, "The visitor's address"). A spoofed
  operator address would get a free pass.
- **Never send the request body, cookies other than `forward_cookies`, or `strip_headers`** to Stilebase.
- **Both SDKs behave the same.** A change to how a gate behaves is made to both in the same pull request, with a
  conformance case when it's observable. Changes to one package only (an adapter, its docs) are its own pull request.
- **Secrets stay on the server.** The site key never reaches an agent, a browser, a log line or an error message.
- **No new runtime dependencies** without a reason written in the pull request. The JS package has none.

## Releases

`.github/workflows/release.yml`, on tags `sdk-js-v<version>` and `sdk-py-v<version>`. Only admins can create those tags
(a ruleset). A build job checks that the tag is the package's version and on `main`, runs the checks and builds; the
publish job gets only the built files and publishes them through trusted publishing (no stored tokens), with
provenance. Pushing the tag is the release: there's no approval step after it. There's no deployment environment (a
choice): the trusted publishers on npm and PyPI accept this repository's `release.yml` from any ref, so anything that
can push a commit changing `.github/workflows/` to a branch here (people, GitHub Apps, tokens, write deploy keys)
could publish from an edited copy, and the tag ruleset doesn't stop it. Keep write access to the admins: no app with
contents:write, no write deploy key. Dependabot is the exception: its branches change dependency versions (lockfiles,
action SHAs in the workflows) and never triggers; review its workflow edits as code. Never push a branch that changes
`release.yml`'s triggers, its `if:` conditions or its "on main" check: pushing it can publish. The publishers must
be registered without an environment: one that names an environment matches no run. Bump the version
and `CHANGELOG.md` in a pull request first. **Don't push a tag while any item in `TODO.md` under "Before releasing <that
version>" is open**: they're what has to be true at Stilebase for the release to work (a gate whose calls fail lets
everyone through).

`stilebase-protocol` (protocol-rs/) has its own workflow, `.github/workflows/release-protocol-rs.yml`, on tags
`protocol-rs-v<version>`: the same kind of checks (on `main`, the tag is `Cargo.toml`'s version, the notes cut from
`protocol-rs/CHANGELOG.md` by `.github/scripts/protocol-rs-notes.sh`, the crate's CI checks and the SDKs' recordings,
`cargo package`), then a GitHub release with those notes; no registry, no `id-token`, `contents: write` in the release
job only. A version is released when its GitHub release exists. The tag ruleset has to cover `protocol-rs-v*` so that
only admins can create, move or delete those tags; until it does, anyone with write access can push one (`TODO.md`,
"Before releasing protocol-rs 0.1.0"). When a `protocol-rs-v*` run fails:

- **A transient failure** (a runner, the network, GitHub's API): re-run the failed jobs.
- **A real failure before the GitHub release exists**: an admin deletes the tag (and the run), the fix goes in by pull
  request, then the tag is pushed again on the new commit of `main`.
- **Once the GitHub release exists**, the tag is never moved or deleted: dependents pin it. A fix is a new version.

Before pushing a tag, check that the tagged commit is on `main` and that its `release.yml` (for an `sdk-*` tag) or
`release-protocol-rs.yml` (for a `protocol-rs-v*` tag) is the same as on the head of `main` (or that you understand
every difference): the tagged commit's copy is the one that runs, its "on main" check included. The workflows check
only that the tagged commit is an ancestor of `main`, never that their own copy is `main`'s latest. To abandon an
`sdk-*` release whose run didn't publish, delete the run (a re-run would publish it).

npm: 0.2.1 was published by hand (npm configures trusted publishing only on an existing package): the tarball the
`sdk-js-v0.2.1` run built, checked against its SHA-256
(`59f4caab832038430bc664e4900d4ca8495701638dc9674f1422a9c0e7aa000b`; npm's SHA-1 for the same file is
`48eb93476e011a52bf6d5965d0e4f480c23c4a9d`). The trusted publisher (`stilebase/sdk`, `release.yml`, no environment) is
set, with 2FA required and tokens disallowed, so every later release goes through the workflow. (By
hand, the `./` in `npm publish ./<file>.tgz` matters: npm reads `dir/file.tgz` as a GitHub repository.) The package
also lists `0.0.0-stage`, a placeholder npm created when the package was set up ("Temporary package placeholder for
staged publishing"); it isn't `latest`; deprecate it (`npm deprecate @stilebase/sdk@0.0.0-stage "placeholder"`).
If npm ever holds a workflow publish for approval, approve it there after checking it came from a tag's run.

npm's trusted publisher can expire. 0.3.0's first two npm runs failed with `E404 Not Found` on the publish, although
provenance was signed: the configuration showed "Status: Expired" (deleted and created again), and the run right after
it still failed, most likely before npm used the new one. Before pushing an `sdk-js-v*` tag, check on npmjs.com
(`@stilebase/sdk` → Settings → Trusted Publisher) that it's active. The publish step logs verbosely: a refused
exchange shows as `npm verbose oidc` lines, a working one as `POST 201 …/oidc/token/exchange/…`.

PyPI: the first `sdk-py-v0.2.1` run failed (`invalid-publisher`: no publisher matched). After the publisher
(`stilebase`, `sdk`, `release.yml`, no environment) was fixed, the failed run was deleted and the tag pushed again on
`e329e45` (its `sdk-python/` and `conformance/` the same as the tagged `c0f5662`); that run created the project.
Every release goes through the workflow. Prefer annotated tags (`git tag -a`): they record who tagged and when
(`sdk-py-v0.2.1` is a lightweight one).

If a tag's run fails, check the registry first. A hash check that fails means a built file changed between jobs: stop
and find out why before anything else.

- **It published something:** keep the run (the provenance links to it) and the tag. A PyPI release missing a file is
  finished by "Re-run failed jobs" within 7 days (PyPI skips the identical file already there); otherwise, and on npm,
  release a new version.
- **It published nothing:** delete the run (a re-run could still publish it, from that commit's `release.yml`) and the
  tag. Fix what failed, then tag again: the same version on a commit of `main` where `git diff <old commit> <new
  commit> -- sdk-<js|python> conformance` is empty, a new version otherwise. Clones that fetched the old tag need
  `git fetch --tags --force`.

Each package sends its version in `Stilebase-Client`. The JS version is `package.json`'s (built into
`sdk-js/src/version.ts`); the Python version is `sdk-python/src/stilebase_sdk/_version.py`, which `pyproject.toml`
reads. The tests check both.

## TODO

`TODO.md` lists what's known and not yet done, each with why it waits.
