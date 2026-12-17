//! Which headers from Stilebase a gate may send (SPEC.md section 6, "Reading an answer").

use alloc::collections::BTreeMap;
use alloc::{string::String, vec::Vec};

/// Never taken from Stilebase: hop-by-hop headers (a server refuses or rewrites them) and the body's length (the
/// gate sets the real one).
const DROPPED: [&str; 11] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Whether a header from Stilebase is kept: the name an HTTP token (all of it), the value printable ASCII only
/// (`0x20` to `0x7e`, no tabs) without leading or trailing spaces, and not hop-by-hop or `content-length`.
#[must_use]
pub fn is_acceptable(name: &str, value: &str) -> bool {
    is_token(name)
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && value == value.trim_matches(' ')
        && !DROPPED.contains(&name.to_ascii_lowercase().as_str())
}

/// The headers of a Stilebase answer a gate may send; the others are left out and the rest of the answer stands.
#[must_use]
pub fn acceptable(headers: Vec<(String, String)>) -> BTreeMap<String, String> {
    headers
        .into_iter()
        .filter(|(name, value)| is_acceptable(name, value))
        .collect()
}

/// A header's bytes as the SDKs send them: every byte is the character of the same code point (Latin-1), as ASGI,
/// WSGI and Node give header text. Use it on raw header bytes before building a [`crate::decide::VisitorRequest`]
/// (its headers are text). Never fails; a byte above 0x7f becomes the matching character, not a replacement.
#[must_use]
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}
