//! The install proof (SPEC.md section 11): Stilebase fetches `/.well-known/stilebase-verify.txt?n=<nonce>&s=<sig>`
//! from a host; a gate holding the install key answers with `stilebase-verify=<hex>`, which only a live gate with
//! the key can make for a fresh nonce.
//!
//! `s` is the hex HMAC-SHA256 of `challenge:<host>:<n>` and the answer's hex that of `verify:<host>:<n>`, both keyed
//! with the install secret.

use crate::keys::Secret;
use crate::mac::{hmac_hex, hmac_matches};
use alloc::{format, string::String, vec::Vec};

/// Where Stilebase asks.
pub const PROOF_PATH: &str = "/.well-known/stilebase-verify.txt";

/// The `s` a challenge for `host` and `nonce` carries.
#[must_use]
pub fn challenge_signature(secret: &Secret, host: &str, nonce: &str) -> String {
    hmac_hex(secret.expose(), &format!("challenge:{host}:{nonce}"))
}

/// The value a gate answers the challenge with, without the `stilebase-verify=` prefix.
#[must_use]
pub fn challenge_answer(secret: &Secret, host: &str, nonce: &str) -> String {
    hmac_hex(secret.expose(), &format!("verify:{host}:{nonce}"))
}

/// Percent-decoded as a query is: `+` is a space, and bytes that are not UTF-8 become U+FFFD, so a value is never
/// skipped for being malformed (it is read, and then refused by its shape).
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() && hex::decode(&bytes[i + 1..i + 3]).is_ok() => {
                out.extend(hex::decode(&bytes[i + 1..i + 3]).unwrap_or_default());
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The first value of `name` in a query string, percent-decoded; a later value of the same name is never read.
fn first_value(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(key) == name).then(|| percent_decode(value))
    })
}

fn is_nonce(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The body of the proof's answer when the request is a valid challenge for `host`; `None` otherwise (the request
/// then goes on to the site). `path_and_query` is the request target, query included.
///
/// A `GET` or `HEAD` of [`PROOF_PATH`] whose query has `n` (1 to 128 of `A-Z a-z 0-9 - _`) and `s` (64 lowercase
/// hex) equal to [`challenge_signature`], compared in constant time.
#[must_use]
pub fn proof_answer(
    secret: &Secret,
    host: &str,
    method: &str,
    path_and_query: &str,
) -> Option<String> {
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        || host.is_empty()
    {
        return None;
    }
    let (target, query) = path_and_query.split_once('?')?;
    if target != PROOF_PATH {
        return None;
    }
    let nonce = first_value(query, "n")?;
    let given = first_value(query, "s")?;
    let well_formed = given.len() == 64
        && given
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_nonce(&nonce) || !well_formed {
        return None;
    }
    hmac_matches(
        secret.expose(),
        &format!("challenge:{host}:{nonce}"),
        &given,
    )
    .then(|| {
        format!(
            "stilebase-verify={}",
            challenge_answer(secret, host, &nonce)
        )
    })
}
