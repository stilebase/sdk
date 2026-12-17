# stilebase-protocol

The wire pieces of the gate protocol ([SPEC.md](../SPEC.md)) in Rust, for a gate written in Rust and for a server
that talks to gates. It decides nothing: who is an agent, prices and payments are Stilebase's.

| Module | What it holds |
| --- | --- |
| `signing` | `Stilebase-Timestamp` and `Stilebase-Signature: v2=...`: the canonical string, `sign`, `verify` (constant time, five minutes either way) |
| `keys` | `parse_site_key` (`sbk_...`) and `parse_install_key` (`sbi_...`); secrets never appear in `Debug` |
| `rotation` | `KeyVersions`: which versions of a key a server accepts while one is rotated (current, pending, previous inside its window) |
| `marks` | the `Stilebase-Collect` and `Stilebase-Probe` header values and their checks, and the target's one encoding |
| `challenge` | the install proof: the challenge's signature, the answer, `proof_answer` |
| `settings`, `decide`, `answer`, `enroll` | the settings, decide, settle, answer and enroll documents, read leniently with unknown fields ignored (SPEC.md sections 3, 6, 7, 11) |
| `headers`, `address` | which headers from Stilebase a gate may send; the visitor's address and the reported host, normalized |

The crate holds no clock, network or environment: callers pass the time (unix seconds) and the nonces in.

## Tests

```bash
cd protocol-rs
cargo fmt --check && cargo clippy --all-targets -- -D warnings -W clippy::pedantic && cargo test
```

`tests/conformance.rs` runs `../conformance/vectors.json`: signing, site keys, install keys, the client address, the
reported host, the install proof, settings, decide bodies, answers and enroll answers. The other sections describe a
gate's own behaviour (skipped paths, remember keys, the address in a header, the answers a gate sends, a proxy's
answers); they belong to the gate. `tests/wire.rs` covers what the vectors do not: refusals, the collect and probe
headers, rotation and the round trips.

## Status

Version 0.1.0, not published (`publish = false`): a gate takes it by path or git until a release is cut.
