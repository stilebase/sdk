//! The `decide` request body (SPEC.md section 6, step 4) and the `settle` request body (section 7).
//!
//! Never the request's own body, cookies other than the settings' `forward_cookies`, or the stripped headers. The
//! types read and write the exact field names; fields a reader does not know are ignored.

use crate::address::normalize_ip;
use crate::json::trim_js;
use crate::settings::Settings;
use serde::{Deserialize, Serialize};

/// The most headers sent.
pub const MAX_HEADERS: usize = 100;
/// Never sent, whatever `strip_headers` says.
const ALWAYS_STRIPPED: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];

/// The request as Stilebase is told of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLine {
    /// Upper-case method.
    pub method: String,
    /// How the visitor reached the site: `https` or `http`.
    pub scheme: String,
    /// The path with its query, with a leading `/`; never the host.
    pub path: String,
    /// With an install key only: the host the gate reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// What the platform an adapter runs on reports about the connection, only the fields known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    /// The visitor's autonomous system number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u64>,
    /// `HTTP/2` and the like.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_protocol: Option<String>,
}

impl Edge {
    fn is_empty(&self) -> bool {
        self.asn.is_none() && self.http_protocol.is_none()
    }
}

/// The body of `POST .../decide`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideBody {
    /// Method, scheme and path.
    pub request: RequestLine,
    /// The visitor's address, or `null` when there is no usable one.
    #[serde(default)]
    pub client_ip: Option<String>,
    /// Header name (lower-case) and value pairs, in order; at most [`MAX_HEADERS`].
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Only the forwarded cookies found in the `Cookie` header.
    #[serde(default)]
    pub cookies: std::collections::BTreeMap<String, String>,
    /// The request carried a `Cookie` or `Authorization` header (never sent).
    #[serde(default)]
    pub credentials: bool,
    /// Present only when the platform reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<Edge>,
}

/// What a site's response was, sent with a payment to settle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// The site's status.
    pub status: u16,
    /// The body's bytes.
    pub size: u64,
    /// Lower-case hex SHA-256 of the body.
    pub sha256: String,
}

impl Delivery {
    /// The delivery of a held answer.
    #[must_use]
    pub fn of(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            size: u64::try_from(body.len()).unwrap_or(u64::MAX),
            sha256: crate::mac::sha256_hex(body),
        }
    }
}

/// The body of `POST .../settle`: the same as `decide`'s (the payment header included) plus the delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleBody {
    /// The decide body.
    #[serde(flatten)]
    pub decide: DecideBody,
    /// What the site answered.
    pub delivery: Delivery,
}

/// A visitor's request as an adapter has it.
#[derive(Clone, Copy)]
pub struct VisitorRequest<'a> {
    /// The method, any case.
    pub method: &'a str,
    /// The scheme the app saw (`http` or `https`).
    pub scheme: &'a str,
    /// The path with its query, as the framework gives it.
    pub path: &'a str,
    /// The address as the adapter reports it.
    pub client_ip: Option<&'a str>,
    /// Every header, names in any case, values as received.
    pub headers: &'a [(String, String)],
    /// What the platform reports, when it does.
    pub edge: Option<&'a Edge>,
    /// With an install key: the host to report.
    pub host: Option<&'a str>,
}

/// Builds the decide body for `request` under `settings`. `assume_https` (on by default) sends `https` whatever
/// the app saw, for apps behind a TLS-terminating proxy.
#[must_use]
pub fn decide_body(
    request: &VisitorRequest<'_>,
    settings: &Settings,
    assume_https: bool,
) -> DecideBody {
    let stripped = |name: &str| {
        ALWAYS_STRIPPED.contains(&name)
            || settings
                .strip_headers
                .iter()
                .any(|s| s.to_lowercase() == name)
    };
    let mut cookies = std::collections::BTreeMap::new();
    let mut credentials = false;
    let mut headers = Vec::new();
    for (name, value) in request.headers {
        let lowered = name.to_lowercase();
        if lowered == "cookie" || lowered == "authorization" {
            credentials = true;
        }
        if lowered == "cookie" {
            for part in value.split(';') {
                let Some((cookie, content)) = part.split_once('=') else {
                    continue;
                };
                let cookie = trim_js(cookie);
                if settings.forward_cookies.iter().any(|f| f == cookie)
                    && !cookies.contains_key(cookie)
                {
                    cookies.insert(cookie.to_owned(), trim_js(content).to_owned());
                }
            }
        }
        if !stripped(&lowered) {
            headers.push((lowered, value.clone()));
        }
    }
    headers.truncate(MAX_HEADERS);
    let path = if request.path.starts_with('/') {
        request.path.to_owned()
    } else {
        format!("/{}", request.path)
    };
    let scheme = if assume_https {
        "https".to_owned()
    } else if request.scheme.is_empty() {
        "http".to_owned()
    } else {
        request.scheme.to_lowercase()
    };
    DecideBody {
        request: RequestLine {
            method: request.method.to_uppercase(),
            scheme,
            path,
            host: request.host.map(str::to_owned),
        },
        client_ip: normalize_ip(request.client_ip),
        headers,
        cookies,
        credentials,
        edge: request.edge.filter(|e| !e.is_empty()).cloned(),
    }
}

impl std::fmt::Debug for DecideBody {
    /// Shows header and cookie names, never their values: a payment, a pass cookie or a token travels in them.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("DecideBody")
            .field("request", &self.request)
            .field("header_names", &names)
            .field("cookie_names", &self.cookies.keys().collect::<Vec<_>>())
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for VisitorRequest<'_> {
    /// Shows header names, never values (see [`DecideBody`]).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("VisitorRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("header_names", &names)
            .finish_non_exhaustive()
    }
}
