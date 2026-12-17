//! HMAC-SHA256 without a fallible constructor: HMAC accepts a key of any length, so the key block is built here.

use alloc::string::String;
use hmac::digest::generic_array::GenericArray;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

const BLOCK: usize = 64;

type HmacSha256 = Hmac<Sha256>;

/// The key as HMAC defines it: hashed when longer than one block, then zero-padded to the block size.
fn key_block(key: &[u8]) -> [u8; BLOCK] {
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    block
}

/// The library's own constructor from a slice is fallible in its type only (HMAC accepts a key of any length), and
/// this crate may not unwrap, so the block-sized key it takes infallibly is built here, as HMAC defines it.
fn start(key: &str) -> HmacSha256 {
    <HmacSha256 as hmac::digest::KeyInit>::new(&GenericArray::from(key_block(key.as_bytes())))
}

/// Lowercase hex HMAC-SHA256 of `message` under `key`.
pub(crate) fn hmac_hex(key: &str, message: &str) -> String {
    let mut mac = start(key);
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Whether `given_hex` is the HMAC of `message` under `key`, compared in constant time.
pub(crate) fn hmac_matches(key: &str, message: &str, given_hex: &str) -> bool {
    let Ok(given) = hex::decode(given_hex) else {
        return false;
    };
    let mut mac = start(key);
    mac.update(message.as_bytes());
    mac.verify_slice(&given).is_ok()
}

/// Lowercase hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
