//! The wire pieces of Stilebase's gate protocol, as [SPEC.md](../../SPEC.md) describes them.
//!
//! A gate (a proxy or a package) and Stilebase's server both speak the same few documents and sign the same calls.
//! This crate holds exactly those pieces, nothing that decides anything:
//!
//! - [`signing`]: the `Stilebase-Timestamp` and `Stilebase-Signature: v2=...` headers (section 2);
//! - [`keys`]: site keys (`sbk_...`) and install keys (`sbi_...`) (sections 1 and 11), and [`rotation`], which of a
//!   gateway's key versions a server accepts;
//! - [`marks`] and [`challenge`]: the HMACs behind the `Stilebase-Collect` and `Stilebase-Probe` request headers
//!   and the install proof (section 11);
//! - [`settings`], [`decide`], [`answer`], [`enroll`]: the documents (sections 3, 6, 7 and 11), read leniently
//!   and with unknown fields ignored, as SPEC.md requires;
//! - [`headers`] and [`address`]: the small normalizations those documents rely on.
//!
//! The shared cases in `conformance/vectors.json` are run against all of it by `tests/conformance.rs`.
//!
//! Pattern: a pure core. Nothing here reads a clock, the network or the environment; callers pass the time and the
//! nonces in. Secrets never appear in `Debug` output.

#![no_std]

extern crate alloc;

pub mod address;
pub mod answer;
pub mod challenge;
pub mod decide;
pub mod enroll;
pub mod error;
pub mod headers;
pub mod keys;
pub mod marks;
pub mod rotation;
pub mod settings;
pub mod signing;

mod json;
mod mac;
