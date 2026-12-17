//! Enrolling an install key (SPEC.md section 11): the request a gate sends and the answer it reads.

use crate::error::DocumentError;
use crate::json::{integral, object, trim_js};
use crate::keys::parse_site_key;
use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A gate waits at least this long, in seconds, before asking about a host again.
pub const MIN_RETRY_SECONDS: u64 = 30;
/// An answer whose `retry_seconds` is unreadable is asked again after this long.
pub const UNREADABLE_RETRY_SECONDS: u64 = 60;
/// The longest wait, a day.
pub const MAX_RETRY_SECONDS: u64 = 86_400;

/// Where the gate took the host it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// From `STILEBASE_DOMAIN` (or its list): the owner named it.
    Domain,
    /// From a request's `Host`, which a visitor chooses.
    Request,
}

/// The body of `POST /v1/gate/keys/<key id>/enroll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The host reported.
    pub host: String,
    /// 32 lowercase hex, random, new for every call.
    pub nonce: String,
    /// Left out, Stilebase reads `request`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// With `STILEBASE_DOMAINS`: the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
}

/// What an enroll answer says about the host reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollStatus {
    /// The host's site and key are in the answer.
    Ready,
    /// Stilebase is checking the host.
    Verifying,
    /// The check failed.
    Failed,
    /// The host is not one Stilebase serves (a port, a made-up name).
    Ignored,
    /// The host belongs to another account.
    Claimed,
    /// The owner has to say yes in the dashboard.
    Waiting,
}

/// A site an answer names: its host, gateway and a key that belongs to that gateway.
#[derive(Clone)]
pub struct Site {
    /// The host.
    pub host: String,
    /// The gateway's id with dashes, lower-case.
    pub gateway_id: String,
    /// The site key, surrounding whitespace removed.
    pub site_key: String,
}

impl core::fmt::Debug for Site {
    /// Never shows the site key: it holds the signing secret.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Site")
            .field("host", &self.host)
            .field("gateway_id", &self.gateway_id)
            .finish_non_exhaustive()
    }
}

/// An enroll answer, read.
#[derive(Debug, Clone)]
pub struct EnrollAnswer {
    /// About the host reported.
    pub status: EnrollStatus,
    /// When to ask again, in seconds, within [`MIN_RETRY_SECONDS`] and [`MAX_RETRY_SECONDS`].
    pub ask_again_seconds: u64,
    /// The key's primary site, when it has one and the entry is readable.
    pub primary: Option<Site>,
    /// With `ready`: the reported host's own site (its `host` is empty).
    pub own: Option<Site>,
    /// With `STILEBASE_DOMAINS`: the readable entries of `sites`.
    pub sites: Vec<Site>,
    /// With `waiting`, `failed` and `ignored`: why, in words for the owner.
    pub reason: Option<String>,
}

/// Reads an enroll answer (the body of a 200).
///
/// # Errors
/// [`DocumentError::NotAnObject`] or [`DocumentError::UnknownStatus`]: unreadable; the gate keeps what it holds and
/// asks again later.
pub fn read_enroll_answer(document: &Value) -> Result<EnrollAnswer, DocumentError> {
    let map = document.as_object().ok_or(DocumentError::NotAnObject)?;
    let status = match map.get("status").and_then(Value::as_str) {
        Some("ready") => EnrollStatus::Ready,
        Some("verifying") => EnrollStatus::Verifying,
        Some("failed") => EnrollStatus::Failed,
        Some("ignored") => EnrollStatus::Ignored,
        Some("claimed") => EnrollStatus::Claimed,
        Some("waiting") => EnrollStatus::Waiting,
        _ => return Err(DocumentError::UnknownStatus),
    };
    let own = (status == EnrollStatus::Ready)
        .then(|| read_site(document, Some("")))
        .flatten();
    let sites = map
        .get("sites")
        .and_then(Value::as_array)
        .map_or_default(|list| list.iter().filter_map(|v| read_site(v, None)).collect());
    Ok(EnrollAnswer {
        status,
        ask_again_seconds: ask_again(map.get("retry_seconds")),
        primary: map.get("primary").and_then(|v| read_site(v, None)),
        own,
        sites,
        reason: map.get("reason").and_then(Value::as_str).map(str::to_owned),
    })
}

impl EnrollAnswer {
    /// A listed domain's site: the entry for that very domain. A twin's (`www.` or not) is never taken: the domain
    /// may have a site of its own the key has not proved yet, and its own enroll call says.
    #[must_use]
    pub fn site_for(&self, domain: &str) -> Option<&Site> {
        self.sites.iter().find(|s| s.host == domain)
    }
}

fn ask_again(retry: Option<&Value>) -> u64 {
    let Some(value) = retry else {
        return UNREADABLE_RETRY_SECONDS;
    };
    if let Some(n) = integral(value) {
        return u64::try_from(n).map_or(MIN_RETRY_SECONDS, |n| {
            n.clamp(MIN_RETRY_SECONDS, MAX_RETRY_SECONDS)
        });
    }
    match value.as_f64() {
        Some(f) if f.is_finite() => {
            // ceil(f) <= 30 exactly when f <= 30, and >= 86400 exactly when f > 86399.
            if f <= 30.0 {
                MIN_RETRY_SECONDS
            } else if f > 86_399.0 {
                MAX_RETRY_SECONDS
            } else {
                // Display never uses an exponent: a fraction shows as a '.', and the next whole second is the ceiling.
                let text = format!("{f}");
                let (whole, fraction) = text
                    .split_once('.')
                    .map_or((text.as_str(), false), |(w, _)| (w, true));
                whole
                    .parse::<u64>()
                    .map_or(UNREADABLE_RETRY_SECONDS, |w| w + u64::from(fraction))
            }
        }
        _ => UNREADABLE_RETRY_SECONDS,
    }
}

/// A site entry: strings for `host`, `gateway_id` and `site_key`, the key a site key for that very gateway.
/// `host` is replaced when given (the answer's own site has no host of its own).
fn read_site(value: &Value, host: Option<&str>) -> Option<Site> {
    let map = object(Some(value))?;
    let host = match host {
        Some(h) => h.to_owned(),
        None => map.get("host")?.as_str()?.to_owned(),
    };
    let gateway_id = map.get("gateway_id")?.as_str()?;
    let site_key = map.get("site_key")?.as_str()?;
    let parsed = parse_site_key(site_key).ok()?;
    (parsed.gateway_id == gateway_id.to_lowercase()).then(|| Site {
        host,
        gateway_id: parsed.gateway_id,
        site_key: trim_js(site_key).to_owned(),
    })
}
