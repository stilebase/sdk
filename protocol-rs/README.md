# stilebase-protocol

The wire pieces of the gate protocol ([SPEC.md](../SPEC.md)) in Rust, for a gate written in Rust and for a server
that talks to gates. It decides nothing: who is an agent, prices and payments are Stilebase's.

| Module | What it holds |
| --- | --- |
| `signing` | `Stilebase-Timestamp` and `Stilebase-Signature: v2=...`: the canonical string, `sign`, `verify` (constant time, five minutes either way) |
| `keys` | `parse_site_key` (`sbk_...`) and `parse_install_key` (`sbi_...`); secrets never appear in `Debug` |
| `rotation` | `KeyVersions`: which versions of a key a verifier accepts while one is rotated (current, pending, previous inside its window) |
| `marks` | the `Stilebase-Collect` and `Stilebase-Probe` header values and their checks, and the target's one encoding |
| `challenge` | the install proof: the challenge's signature, the answer, `proof_answer` |
| `settings`, `decide`, `answer`, `enroll` | the settings, decide, settle, answer and enroll documents, read leniently with unknown fields ignored (SPEC.md sections 3, 6, 7, 11); `DecideBody::read` for a server, `Delivery::read` strictly, `decide::payment` |
| `headers`, `address` | which headers from Stilebase a gate may send; the visitor's address and the reported host, normalized |

The crate is `#![no_std]` and holds no clock, network or environment: callers pass the time (unix seconds) and the nonces in.

## Tests

```bash
cd protocol-rs
cargo fmt --check && cargo clippy --all-targets -- -D warnings -W clippy::pedantic && cargo test
```

`tests/conformance.rs` runs `../conformance/vectors.json`: signing, site keys, install keys, the client address, the
reported host, the install proof, settings, decide bodies, answers and enroll answers. The other sections describe a
gate's own behaviour (skipped paths, remember keys, the address in a header, the answers a gate sends, a proxy's
answers); they belong to the gate. `tests/wire.rs` covers what the vectors do not: refusals, the collect and probe headers, rotation, the round trips and
that nothing holding a secret shows it in `Debug`.

More suites compare the crate with the SDKs and check its own rules:

- `tests/differential.rs` answers every case in `tests/differential/cases.json` with the crate and compares it with
  what each SDK answered (`python.json`, `js.json`). A case where an SDK differs is marked `known` with the reason.
- `tests/properties.rs` holds property tests (round trips, canonical forms, no panic on any input).
- `tests/server_reading.rs` covers how a server reads: `decide` leniently (null is absent, long values cut, wrong kinds
  ignored), a delivery strictly (status, size, hash), the payment header, and which key versions a visitor's
  `Stilebase-Collect` and `Stilebase-Probe` headers may be signed with (never one replaced after a leak).
- `tests/boundary.rs` keeps the crate pure: the library is `#![no_std]` (only `core` and `alloc`: no network, file,
  environment, process, thread, clock or printing), nothing is pulled in around that, and the dependencies (every table
  and target, from `cargo metadata`) equal an allow-list.
- `tests/reader_cases.rs` holds 224 synthetic `decide` and `settle` bodies and what the crate reads from each
  (`tests/reader_cases/expected.json`; `WRITE_EXPECTED=1 cargo test --test reader_cases` rewrites it: read the diff).
- `tests/key_window.rs` covers the key versions' windows at their edges.
- `tests/edges.rs` holds edge cases of the signed headers and encodings. The crate is strict in a few places on
  purpose (a trailing newline after a signature, Unicode digits in a timestamp, `\x1c` to `\x1f` around a collect
  value); each is written in the docs of the function concerned.

The recordings are the SDKs' own answers. After a change to an SDK or to `cases.json`, regenerate both (CI does it and
fails when the files differ):

```bash
cd sdk-python && uv sync && uv run python ../protocol-rs/tests/differential/generate.py
cd sdk-js && npm ci && npx vite-node ../protocol-rs/tests/differential/generate.ts
```

## Using it

Releases are git tags of this repository, `protocol-rs-v<version>`. A version is released when its GitHub release
exists (its notes are the version's section of [CHANGELOG.md](CHANGELOG.md)); a tag without one is not a release yet
and may still be deleted. The crate is not on crates.io (`publish = false`). Take it by its tag:

```toml
[dependencies]
stilebase-protocol = { git = "https://github.com/stilebase/sdk", tag = "protocol-rs-v0.1.0" }
```

Cargo finds the crate in the repository's `protocol-rs/` folder by its name. `Cargo.lock` records the tag's commit;
`cargo update -p stilebase-protocol` reads the tag again. The crate needs Rust 1.100 or later.

## Releasing

`.github/workflows/release-protocol-rs.yml`, on a tag `protocol-rs-v<version>`. Bump `version` in `Cargo.toml` and add
its section to `CHANGELOG.md` in a pull request first. After the merge, an admin tags the merge commit on `main`
(`git tag -a protocol-rs-v<version> <commit> -m "stilebase-protocol <version>"`, then `git push origin
protocol-rs-v<version>`). The workflow checks that the tagged commit is on `main` and that the tag is the crate's
version, cuts the notes from the version's changelog section, runs the crate's CI checks (`cargo fmt --check`, clippy,
every test, the SDKs' recordings compared), checks that the library builds from the crate's own files (`cargo
package`), and creates the GitHub release. It publishes nothing to a registry. A run that fails is handled as CLAUDE.md
("Releases") says; once the GitHub release exists the tag is never moved or deleted: a fix is a new version.

## Status

Version 0.1.0. Released by tag only (`publish = false`); until the GitHub release of `protocol-rs-v0.1.0` exists, take
it by path or by a git `rev`.
