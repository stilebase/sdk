//! The `Stilebase-Collect` and `Stilebase-Probe` request headers: a request Stilebase makes to a site's own gate,
//! signed for that one request so the gate's answer can tell it from a visitor's.
//!
//! The value is `t=<unix seconds>,n=<nonce, 32 lowercase hex>,v1=<hex HMAC-SHA256>` of
//! `<purpose>\n<t>\n<n>\n<METHOD>\n<target>`, keyed with the gateway's signing secret. A collect header is bound to
//! the request's method and target ([`canonical_target`]); a probe header is not (a proxy may rewrite the path) and
//! uses another purpose, so one is never taken for the other. Each is good for [`WINDOW_SECONDS`]; the server
//! refuses a nonce it has seen (one use each), which is the caller's to keep.

use crate::keys::Secret;
use crate::mac::{hmac_hex, hmac_matches};
use alloc::{borrow::ToOwned, format, string::String};

/// Header of Stilebase's collector.
pub const HEADER_COLLECT: &str = "Stilebase-Collect";
/// Header of Stilebase's integration check.
pub const HEADER_PROBE: &str = "Stilebase-Probe";
/// How old a value may be, in seconds, either way.
pub const WINDOW_SECONDS: u64 = 120;

const PURPOSE_COLLECT: &str = "collect";
const PURPOSE_PROBE: &str = "probe";

/// The pieces of a well-formed value.
struct Parts<'a> {
    timestamp: u64,
    nonce: &'a str,
    mac: &'a str,
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Stricter than the server in two places, deliberately: the value is trimmed of Unicode whitespace but not of the
/// ASCII separators `\x1c` to `\x1f` (which the server also trims), and the timestamp is ASCII digits only. A header the
/// collector or the check made is never refused for either.
fn parse(value: &str) -> Option<Parts<'_>> {
    let rest = value.trim().strip_prefix("t=")?;
    let (timestamp, rest) = rest.split_once(",n=")?;
    let (nonce, mac) = rest.split_once(",v1=")?;
    let digits = !timestamp.is_empty()
        && timestamp.len() <= 12
        && timestamp.bytes().all(|b| b.is_ascii_digit());
    (digits && is_lower_hex(nonce, 32) && is_lower_hex(mac, 64)).then(|| Parts {
        timestamp: timestamp.parse().unwrap_or(0),
        nonce,
        mac,
    })
}

fn message(purpose: &str, timestamp: u64, nonce: &str, method: &str, target: &str) -> String {
    format!(
        "{purpose}\n{timestamp}\n{nonce}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_target(target)
    )
}

fn header(
    secret: &Secret,
    purpose: &str,
    method: &str,
    target: &str,
    now: u64,
    nonce: &str,
) -> String {
    let mac = hmac_hex(
        secret.expose(),
        &message(purpose, now, nonce, method, target),
    );
    format!("t={now},n={nonce},v1={mac}")
}

fn nonce_if_valid(
    secret: &Secret,
    purpose: &str,
    value: &str,
    method: &str,
    target: &str,
    now: u64,
) -> Option<String> {
    let parts = parse(value)?;
    if now.abs_diff(parts.timestamp) > WINDOW_SECONDS {
        return None;
    }
    hmac_matches(
        secret.expose(),
        &message(purpose, parts.timestamp, parts.nonce, method, target),
        parts.mac,
    )
    .then(|| parts.nonce.to_owned())
}

/// The `Stilebase-Collect` value for one request (`nonce`: 32 lowercase hex, never reused).
#[must_use]
pub fn collect_header(
    secret: &Secret,
    method: &str,
    target: &str,
    now: u64,
    nonce: &str,
) -> String {
    header(secret, PURPOSE_COLLECT, method, target, now, nonce)
}

/// The nonce when `value` is the collector's signature for exactly this request, made within the window. `now` is unix
/// seconds, rounded down from the clock.
///
/// Checks against the one secret given. A value comes from a visitor's request, so the secret must be one of
/// [`crate::rotation::KeyVersions::trusted`]: use [`crate::rotation::KeyVersions::collector_nonce`], which does.
#[must_use]
pub fn collector_nonce(
    secret: &Secret,
    value: &str,
    method: &str,
    target: &str,
    now: u64,
) -> Option<String> {
    nonce_if_valid(secret, PURPOSE_COLLECT, value, method, target, now)
}

/// The `Stilebase-Probe` value for one request of the integration check's. Not bound to the request's target.
#[must_use]
pub fn probe_header(secret: &Secret, now: u64, nonce: &str) -> String {
    header(secret, PURPOSE_PROBE, "GET", "/", now, nonce)
}

/// The nonce when `value` is the integration check's signature, made within the window. Only with a trusted secret, as
/// [`collector_nonce`]: use [`crate::rotation::KeyVersions::probe_nonce`].
#[must_use]
pub fn probe_nonce(secret: &Secret, value: &str, now: u64) -> Option<String> {
    nonce_if_valid(secret, PURPOSE_PROBE, value, "GET", "/", now)
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// One encoding of `part`: escapes of unreserved characters decoded, every other byte that is not `structural`
/// escaped (UTF-8, upper-case hex); a structural character and its escape stay different.
fn normalized(part: &str, structural: &[u8]) -> String {
    let raw = part.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let byte = raw[i];
        let decoded = (byte == b'%' && i + 2 < raw.len())
            .then(|| hex::decode(&raw[i + 1..i + 3]).ok())
            .flatten()
            .and_then(|v| v.first().copied());
        if let Some(value) = decoded {
            if unreserved(value) {
                out.push(char::from(value));
            } else {
                out.push('%');
                out.push_str(&hex::encode_upper([value]));
            }
            i += 3;
        } else {
            if unreserved(byte) || structural.contains(&byte) {
                out.push(char::from(byte));
            } else {
                out.push('%');
                out.push_str(&hex::encode_upper([byte]));
            }
            i += 1;
        }
    }
    out
}

/// The target (path with its query) in one encoding (RFC 3986's normalization): gates, frameworks and CDNs re-encode
/// a path on their way, and any of those is the same request. `/` and `?` keep their meaning in the path, `&` and `=`
/// in the query, against their escapes.
#[must_use]
pub fn canonical_target(target: &str) -> String {
    match target.split_once('?') {
        Some((path, query)) => format!("{}?{}", normalized(path, b"/"), normalized(query, b"&=")),
        None => normalized(target, b"/"),
    }
}
