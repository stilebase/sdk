//! Signing calls to Stilebase (SPEC.md section 2).
//!
//! Every call carries `Stilebase-Timestamp` (unix seconds) and `Stilebase-Signature: v2=<hex>`, the HMAC-SHA256,
//! keyed with the whole secret, of five lines joined with `\n`: `v2`, the timestamp, the upper-case method, the API
//! path and the hex SHA-256 of the exact body bytes.

use crate::error::SignatureError;
use crate::keys::Secret;
use crate::mac::{hmac_hex, hmac_matches, sha256_hex};
use alloc::{
    format,
    string::{String, ToString},
};

/// The signature scheme's name, the first line of the canonical string and the signature's prefix.
pub const SIGNATURE_VERSION: &str = "v2";
/// Header carrying the unix seconds.
pub const HEADER_TIMESTAMP: &str = "Stilebase-Timestamp";
/// Header carrying `v2=<hex>`.
pub const HEADER_SIGNATURE: &str = "Stilebase-Signature";
/// How far a timestamp may be from now, in seconds, either way.
pub const TOLERANCE_SECONDS: u64 = 300;

/// The values of the two signature headers.
#[derive(Clone)]
pub struct SignedHeaders {
    /// Value of [`HEADER_TIMESTAMP`].
    pub timestamp: String,
    /// Value of [`HEADER_SIGNATURE`].
    pub signature: String,
}

impl core::fmt::Debug for SignedHeaders {
    /// Never shows the signature: it is good for a replay within the window.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedHeaders")
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SignedCall<'_> {
    /// Never shows the signature.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedCall")
            .field("method", &self.method)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// The string that is signed (SPEC.md section 2).
#[must_use]
pub fn canonical_string(timestamp: u64, method: &str, path: &str, body: &[u8]) -> String {
    format!(
        "{SIGNATURE_VERSION}\n{timestamp}\n{}\n{path}\n{}",
        method.to_ascii_uppercase(),
        sha256_hex(body)
    )
}

/// What a caller sends: the headers for a call made at `timestamp`, the clock's unix seconds rounded down (as both
/// SDKs do). The method is upper-cased as ASCII; real methods are ASCII.
#[must_use]
pub fn sign(
    secret: &Secret,
    method: &str,
    path: &str,
    body: &[u8],
    timestamp: u64,
) -> SignedHeaders {
    let mac = hmac_hex(
        secret.expose(),
        &canonical_string(timestamp, method, path, body),
    );
    SignedHeaders {
        timestamp: timestamp.to_string(),
        signature: format!("{SIGNATURE_VERSION}={mac}"),
    }
}

/// Whether `signature` has the form `v2=` and 64 lowercase hex characters, and the hex.
fn signature_hex(signature: &str) -> Option<&str> {
    let hex = signature.strip_prefix("v2=")?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hex)
}

/// A call as a server received it: the two signature headers' values (a missing header is an empty string) and
/// the request's method, API path and exact body bytes.
#[derive(Clone, Copy)]
pub struct SignedCall<'a> {
    /// Value of [`HEADER_TIMESTAMP`].
    pub timestamp: &'a str,
    /// Value of [`HEADER_SIGNATURE`].
    pub signature: &'a str,
    /// The request's method.
    pub method: &'a str,
    /// The API path, as signed.
    pub path: &'a str,
    /// The body bytes, as received.
    pub body: &'a [u8],
}

/// Checks a call: well-formed headers, a timestamp within five minutes of `now` (unix seconds, the clock rounded down), and a signature
/// equal (compared in constant time) to the one `secret` makes for exactly this method, path and body.
///
/// This crate's own rule, deliberately strict in three places: the timestamp is ASCII digits only (no Unicode digits),
/// the signature must be exactly `v2=` and 64 lowercase hex characters (no trailing newline, no upper case), and a
/// timestamp that does not fit 64 bits is malformed. A gate that signs correctly is never refused by this.
///
/// # Errors
/// The first thing wrong, as a [`SignatureError`].
pub fn verify(secret: &Secret, call: &SignedCall<'_>, now: u64) -> Result<(), SignatureError> {
    let sent =
        if !call.timestamp.is_empty() && call.timestamp.bytes().all(|b| b.is_ascii_digit()) {
            call.timestamp.parse::<u64>().ok()
        } else {
            None
        }
        .ok_or(SignatureError::MalformedTimestamp)?;
    let hex = signature_hex(call.signature).ok_or(SignatureError::MalformedSignature)?;
    if now.abs_diff(sent) > TOLERANCE_SECONDS {
        return Err(SignatureError::OutsideWindow);
    }
    if hmac_matches(
        secret.expose(),
        &canonical_string(sent, call.method, call.path, call.body),
        hex,
    ) {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}
