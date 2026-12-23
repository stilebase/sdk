# Changelog

Released by a tag `protocol-rs-v<version>` (README.md, "Using it"). Not on crates.io. Each tag's GitHub release carries
its section from this file.

## 0.1.0

The first release: the wire pieces of the gate protocol (SPEC.md) in Rust, for a gate written in Rust and for a server
that talks to gates. It decides nothing: who is an agent, prices and payments are Stilebase's.

- `signing`: the `Stilebase-Timestamp` and `Stilebase-Signature: v2=...` headers (SPEC.md section 2): the canonical
  string, `sign`, and `verify` (constant time, five minutes either way).
- `keys`: `parse_site_key` (`sbk_...`) and `parse_install_key` (`sbi_...`) (sections 1 and 11). Secrets never appear
  in `Debug`.
- `rotation`: `KeyVersions`, which versions of a key a verifier accepts while one is rotated (current, pending, and
  previous inside its window).
- `marks`: the `Stilebase-Collect` and `Stilebase-Probe` header values and their checks, and the target's one encoding.
- `challenge`: the install proof (section 11): the challenge's signature, the answer, `proof_answer`.
- `settings`, `decide`, `answer`, `enroll`: the settings, decide, settle, answer and enroll documents (sections 3, 6, 7
  and 11), read leniently with unknown fields ignored; `DecideBody::read` for a server, `Delivery::read` strictly,
  `decide::payment`.
- `headers`, `address`: which headers from Stilebase a gate may send; the visitor's address and the reported host,
  normalized.
- `#![no_std]` (only `core` and `alloc`), no `unsafe`; no clock, network or environment: callers pass the time (unix
  seconds) and the nonces in. Minimum Rust 1.100.
- Tested against `conformance/vectors.json` and `conformance/settings.example.json` (`tests/conformance.rs`), against
  both SDKs' recorded answers on edge inputs (`tests/differential.rs`; the differences found are in `TODO.md`), and by
  property, reader, key-window, edge-case and boundary suites (README.md, "Tests").
