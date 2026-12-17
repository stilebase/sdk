//! The answer to `decide` and `settle` (SPEC.md section 6, step 5), read the way a gate must: anything it does not
//! understand is an error, and a gate then passes the request (or, with a payment, answers 503).
//!
//! Fields this version does not know are ignored. Headers from Stilebase are kept only when every server accepts
//! them ([`crate::headers`]).

use crate::error::DocumentError;
use crate::headers::acceptable;
use crate::json::{integral, object, positive, string_map};
use alloc::collections::BTreeMap;
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use serde_json::{json, Map, Value};

/// `retry_after` when the answer's is not an integer from 1 to 3600.
pub const DEFAULT_RETRY_AFTER: u64 = 5;
const MAX_RETRY_AFTER: i64 = 3600;

/// A paid answer is held up to this many bytes, and then settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleAfter {
    /// The largest answer held; a positive integer.
    pub max_bytes: u64,
}

/// A request for a copy of the site's answer (SPEC.md section 9).
#[derive(Clone)]
pub struct Capture {
    /// Names the copy when it is sent back.
    pub token: String,
    /// The most bytes of the body to copy.
    pub max_bytes: u64,
}

impl core::fmt::Debug for Capture {
    /// Never shows the token: it authorises the copy.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Capture")
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

/// `action: pass`.
#[derive(Debug, Clone, Default)]
pub struct Pass {
    /// Headers to set on the site's answer (only the acceptable ones).
    pub response_headers: BTreeMap<String, String>,
    /// Hold the site's answer and settle.
    pub settle_after: Option<SettleAfter>,
    /// A copy of the site's answer is wanted.
    pub capture: Option<Capture>,
    /// Remember this pass for this many seconds (never for a request with a payment).
    pub remember_seconds: Option<u64>,
}

/// `action: respond`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Respond {
    /// 200 to 599.
    pub status: u16,
    /// Headers to send (only the acceptable ones).
    pub headers: BTreeMap<String, String>,
    /// The body, a UTF-8 string.
    pub body: String,
}

/// What Stilebase says to do.
#[derive(Debug, Clone)]
pub enum DecideAnswer {
    /// Let the request through.
    Pass(Pass),
    /// Answer with exactly this; the site is not called.
    Respond(Respond),
    /// A payment whose outcome is not known: answer 503 with `Retry-After`.
    UnknownPayment {
        /// Seconds, 1 to 3600.
        retry_after: u64,
    },
}

/// Reads an answer: an HTTP 200 whose body is a JSON object.
///
/// # Errors
/// [`DocumentError`] when the answer is unusable.
pub fn read_answer(http_status: u16, body: &Value) -> Result<DecideAnswer, DocumentError> {
    if http_status != 200 {
        return Err(DocumentError::BadStatus);
    }
    let map = body.as_object().ok_or(DocumentError::NotAnObject)?;
    match map.get("action").and_then(Value::as_str) {
        Some("respond") => read_respond(map).map(DecideAnswer::Respond),
        Some("unknown_payment") => {
            let retry_after = map
                .get("retry_after")
                .and_then(integral)
                .filter(|n| (1..=MAX_RETRY_AFTER).contains(n))
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(DEFAULT_RETRY_AFTER);
            Ok(DecideAnswer::UnknownPayment { retry_after })
        }
        Some("pass") => read_pass(map).map(DecideAnswer::Pass),
        _ => Err(DocumentError::UnknownAction),
    }
}

fn read_respond(map: &Map<String, Value>) -> Result<Respond, DocumentError> {
    let status = map
        .get("status")
        .and_then(integral)
        .filter(|s| (200..=599).contains(s))
        .and_then(|s| u16::try_from(s).ok())
        .ok_or(DocumentError::BadField("status"))?;
    let headers = match map.get("headers") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => string_map(value).ok_or(DocumentError::BadField("headers"))?,
    };
    let body = match map.get("body") {
        None => String::new(),
        Some(value) => value
            .as_str()
            .ok_or(DocumentError::BadField("body"))?
            .to_owned(),
    };
    Ok(Respond {
        status,
        headers: acceptable(headers),
        body,
    })
}

fn read_pass(map: &Map<String, Value>) -> Result<Pass, DocumentError> {
    let response_headers = match map.get("response_headers") {
        None => Vec::new(),
        Some(value) => string_map(value).ok_or(DocumentError::BadField("response_headers"))?,
    };
    let settle_after = match map.get("settle_after") {
        None => None,
        Some(value) => {
            let max_bytes = object(Some(value))
                .and_then(|o| o.get("max_bytes"))
                .and_then(positive)
                .ok_or(DocumentError::BadField("settle_after"))?;
            Some(SettleAfter { max_bytes })
        }
    };
    // A malformed capture or remember is ignored, never an error.
    let capture = object(map.get("capture")).and_then(|order| {
        let token = order.get("token")?.as_str()?.to_owned();
        Some(Capture {
            token,
            max_bytes: positive(order.get("max_bytes")?)?,
        })
    });
    let remember_seconds = object(map.get("remember"))
        .and_then(|r| r.get("seconds"))
        .and_then(positive);
    Ok(Pass {
        response_headers: acceptable(response_headers),
        settle_after,
        capture,
        remember_seconds,
    })
}

impl DecideAnswer {
    /// The answer as the server writes it (the document [`read_answer`] reads).
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Pass(pass) => {
                let mut map = Map::new();
                map.insert("action".into(), json!("pass"));
                if !pass.response_headers.is_empty() {
                    map.insert("response_headers".into(), json!(pass.response_headers));
                }
                if let Some(hold) = pass.settle_after {
                    map.insert(
                        "settle_after".into(),
                        json!({ "max_bytes": hold.max_bytes }),
                    );
                }
                if let Some(capture) = &pass.capture {
                    map.insert(
                        "capture".into(),
                        json!({ "token": capture.token, "max_bytes": capture.max_bytes }),
                    );
                }
                if let Some(seconds) = pass.remember_seconds {
                    map.insert("remember".into(), json!({ "seconds": seconds }));
                }
                Value::Object(map)
            }
            Self::Respond(r) => {
                json!({ "action": "respond", "status": r.status, "headers": r.headers, "body": r.body })
            }
            Self::UnknownPayment { retry_after } => {
                json!({ "action": "unknown_payment", "retry_after": retry_after })
            }
        }
    }
}
