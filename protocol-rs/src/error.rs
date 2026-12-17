//! Errors, as values. Nothing in this crate panics or logs.

use thiserror::Error;

/// Why a signed call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SignatureError {
    /// The timestamp header is missing or is not a count of seconds.
    #[error("the timestamp header is missing or malformed")]
    MalformedTimestamp,
    /// The signature header is missing or is not `v2=` and 64 lowercase hex characters.
    #[error("the signature header is missing or malformed")]
    MalformedSignature,
    /// The timestamp is more than five minutes from now.
    #[error("the timestamp is outside the accepted window")]
    OutsideWindow,
    /// The signature is well formed but is not the one for this call and secret.
    #[error("the signature does not match")]
    Mismatch,
}

/// Why a value is not a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    /// Not `sbk_` + 32 lowercase hex + `_` + 64 lowercase hex.
    #[error("not a site key")]
    NotASiteKey,
    /// Not `sbi_` + 32 lowercase hex + `_` + 64 lowercase hex.
    #[error("not an install key")]
    NotAnInstallKey,
}

/// Why a document is unusable. A gate treats every one of these as "pass" (or, with a payment, an unknown payment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DocumentError {
    /// The document is not a JSON object.
    #[error("the document is not an object")]
    NotAnObject,
    /// The HTTP status is not 200.
    #[error("the status is not 200")]
    BadStatus,
    /// `action` is missing or is not one this version knows.
    #[error("the action is missing or unknown")]
    UnknownAction,
    /// A field that must be present has the wrong type or an out-of-range value.
    #[error("a field is missing, of the wrong type or out of range: {0}")]
    BadField(&'static str),
    /// The enroll answer's `status` is missing or unknown.
    #[error("the status is missing or unknown")]
    UnknownStatus,
}
