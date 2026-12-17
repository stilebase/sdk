//! The `decide` request body (SPEC.md section 6, step 4) and the `settle` request body (section 7).
//!
//! Never the request's own body, cookies other than the settings' `forward_cookies`, or the stripped headers.
//!
//! The types are written with their exact field names. They are *read* by [`DecideBody::read`] and
//! [`SettleBody::read`], never by a derived deserializer, so there is one way in. A server reading a `decide` body
//! must never refuse one it could use (a refused call lets the visitor through unpaid): [`DecideBody::read`] is
//! lenient, as [`Settings::read`] is. [`Delivery::read`] is the opposite, because money depends on it.
//!
//! Limits (SPEC.md states the first and the last two; the others are this crate's own, chosen to match what a
//! server accepts, and over-long values are cut, never refused): at most [`MAX_HEADERS`] headers; names to
//! [`MAX_HEADER_NAME`] characters; values to [`MAX_HEADER_VALUE`]; the path to [`MAX_PATH`]; the method and scheme to
//! [`MAX_METHOD`]; the host to [`MAX_HOST`]; the protocol to [`MAX_HTTP_PROTOCOL`]; [`MAX_COOKIES`] cookies with names to
//! [`MAX_HEADER_NAME`] and values to [`MAX_COOKIE_VALUE`]; an address longer than [`MAX_CLIENT_IP`] counts as none.
//! A delivery's size is at most [`MAX_DELIVERY_BYTES`] (SPEC.md's default for the largest answer a gate holds).

use crate::address::normalize_ip;
use crate::error::DocumentError;
use crate::json::{integral, object, trim_js};
use crate::settings::Settings;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The most headers sent (SPEC.md section 6).
pub const MAX_HEADERS: usize = 100;
/// A header name is cut to this many characters on reading.
pub const MAX_HEADER_NAME: usize = 100;
/// A header value is cut to this many characters on reading (a payment header can be long).
pub const MAX_HEADER_VALUE: usize = 16_384;
/// The path with its query is cut to this many characters on reading.
pub const MAX_PATH: usize = 4096;
/// The method and the scheme are cut to this many characters on reading.
pub const MAX_METHOD: usize = 10;
/// The reported host is cut to this many characters on reading.
pub const MAX_HOST: usize = 300;
/// The edge's protocol is cut to this many characters on reading.
pub const MAX_HTTP_PROTOCOL: usize = 20;
/// Cookies kept on reading; the rest are dropped. A gate sends only the cookies its settings name.
pub const MAX_COOKIES: usize = 5;
/// A cookie value is cut to this many characters on reading.
pub const MAX_COOKIE_VALUE: usize = 512;
/// An address longer than this is not one (the longest IPv6 text) and reads as none.
pub const MAX_CLIENT_IP: usize = 45;
/// The largest answer a gate holds, so the largest delivery size (SPEC.md section 3's default).
pub const MAX_DELIVERY_BYTES: u64 = 10_485_760;
/// Never sent, whatever `strip_headers` says.
const ALWAYS_STRIPPED: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];

/// The request as Stilebase is told of it.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct RequestLine {
    /// Upper-case method.
    pub method: String,
    /// How the visitor reached the site: `https` or `http`.
    pub scheme: String,
    /// The path with its query, with a leading `/`; never the host.
    pub path: String,
    /// With an install key only: the host the gate reports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// What the platform an adapter runs on reports about the connection, only the fields known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Edge {
    /// The visitor's autonomous system number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u64>,
    /// `HTTP/2` and the like.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_protocol: Option<String>,
}

impl Edge {
    fn is_empty(&self) -> bool {
        self.asn.is_none() && self.http_protocol.is_none()
    }
}

/// The body of `POST .../decide`.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DecideBody {
    /// Method, scheme and path.
    pub request: RequestLine,
    /// The visitor's address, or `null` when there is no usable one.
    pub client_ip: Option<String>,
    /// Header name (lower-case) and value pairs, in order; at most [`MAX_HEADERS`].
    pub headers: Vec<(String, String)>,
    /// Only the forwarded cookies found in the `Cookie` header.
    pub cookies: BTreeMap<String, String>,
    /// The request carried a `Cookie` or `Authorization` header (never sent).
    pub credentials: bool,
    /// Present only when the platform reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge: Option<Edge>,
}

/// What a site's response was, sent with a payment to settle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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

/// Builds the decide body for `request` under `settings`. The method is upper-cased as Unicode text, as the SDKs do
/// (a signed call upper-cases it as ASCII, [`crate::signing::canonical_string`]: real methods are ASCII, so both agree). `assume_https` (on by default) sends `https` whatever
/// the app saw, for apps behind a TLS-terminating proxy.
#[must_use]
pub fn decide_body(
    request: &VisitorRequest<'_>,
    settings: &Settings,
    assume_https: bool,
) -> DecideBody {
    let strip_list: Vec<String> = settings
        .strip_headers
        .iter()
        .map(|s| s.to_lowercase())
        .collect();
    let stripped =
        |name: &str| ALWAYS_STRIPPED.contains(&name) || strip_list.iter().any(|s| s == name);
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
            .field("path", &without_query(self.path))
            .field("header_names", &names)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RequestLine {
    /// Shows the path without its query: a token can ride in it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestLine")
            .field("method", &self.method)
            .field("scheme", &self.scheme)
            .field("path", &without_query(&self.path))
            .field("host", &self.host)
            .finish()
    }
}

fn without_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(before, _)| before)
}

/// The first `limit` characters (characters, not bytes: the server cuts text the same way).
fn cut(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn text_or(value: Option<&Value>, limit: usize, default: &str) -> String {
    value
        .and_then(Value::as_str)
        .map_or_else(|| default.to_owned(), |t| cut(t, limit))
}

fn text_option(value: Option<&Value>, limit: usize) -> Option<String> {
    value.and_then(Value::as_str).map(|t| cut(t, limit))
}

impl DecideBody {
    /// Reads a `decide` body the way a server must: leniently, never refusing what it could use.
    ///
    /// A `null` is a field left out; a missing method is `GET`, a missing scheme `https`; a value of the wrong
    /// kind is treated as absent (a header entry that is not a pair of strings is skipped); long values and lists are
    /// cut to the limits in the module's docs; fields not known are ignored. The one thing it needs is the request
    /// line with a `path`.
    ///
    /// Cookies are kept in the document's key order only when the document keeps one; with more than
    /// [`MAX_COOKIES`] this crate keeps the first five by name (a gate sends only its settings' cookies).
    ///
    /// # Errors
    /// [`DocumentError::NotAnObject`] when the document is not an object, and [`DocumentError::BadField`] when
    /// `request` or its `path` is missing or not of the right kind.
    pub fn read(document: &Value) -> Result<Self, DocumentError> {
        let map = document.as_object().ok_or(DocumentError::NotAnObject)?;
        let line = object(map.get("request")).ok_or(DocumentError::BadField("request"))?;
        let path = line
            .get("path")
            .and_then(Value::as_str)
            .ok_or(DocumentError::BadField("request.path"))?;
        let client_ip = map
            .get("client_ip")
            .and_then(Value::as_str)
            .filter(|ip| ip.chars().count() <= MAX_CLIENT_IP)
            .map(str::to_owned);
        Ok(Self {
            request: RequestLine {
                method: text_or(line.get("method"), MAX_METHOD, "GET"),
                scheme: text_or(line.get("scheme"), MAX_METHOD, "https"),
                path: cut(path, MAX_PATH),
                host: text_option(line.get("host"), MAX_HOST),
            },
            client_ip,
            headers: read_headers(map.get("headers")),
            cookies: read_cookies(map.get("cookies")),
            credentials: map
                .get("credentials")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            edge: object(map.get("edge")).map(|edge| Edge {
                asn: edge
                    .get("asn")
                    .and_then(integral)
                    .and_then(|n| u64::try_from(n).ok()),
                http_protocol: text_option(edge.get("http_protocol"), MAX_HTTP_PROTOCOL),
            }),
        })
    }

    /// The request's payment header, as a gate and the server read it (see [`payment`]).
    #[must_use]
    pub fn payment(&self) -> Option<String> {
        payment(self)
    }
}

fn read_headers(value: Option<&Value>) -> Vec<(String, String)> {
    let Some(list) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .take(MAX_HEADERS)
        .filter_map(|entry| {
            let pair = entry.as_array().filter(|p| p.len() == 2)?;
            Some((
                cut(pair[0].as_str()?, MAX_HEADER_NAME),
                cut(pair[1].as_str()?, MAX_HEADER_VALUE),
            ))
        })
        .collect()
}

fn read_cookies(value: Option<&Value>) -> BTreeMap<String, String> {
    let empty = Map::new();
    object(value)
        .unwrap_or(&empty)
        .iter()
        .take(MAX_COOKIES)
        .filter_map(|(name, content)| {
            Some((
                cut(name, MAX_HEADER_NAME),
                cut(content.as_str()?, MAX_COOKIE_VALUE),
            ))
        })
        .collect()
}

impl Delivery {
    /// Reads a delivery strictly, because a payment is settled on it: `status` an integer from 100 to 599, `size` an
    /// integer from 0 to [`MAX_DELIVERY_BYTES`], `sha256` exactly 64 lowercase hex characters. Anything else is an
    /// error and nothing is settled.
    ///
    /// # Errors
    /// [`DocumentError::NotAnObject`] or [`DocumentError::BadField`] naming the field.
    pub fn read(document: &Value) -> Result<Self, DocumentError> {
        let map = document.as_object().ok_or(DocumentError::NotAnObject)?;
        let status = map
            .get("status")
            .and_then(integral)
            .filter(|s| (100..=599).contains(s))
            .and_then(|s| u16::try_from(s).ok())
            .ok_or(DocumentError::BadField("delivery.status"))?;
        let size = map
            .get("size")
            .and_then(integral)
            .and_then(|n| u64::try_from(n).ok())
            .filter(|n| *n <= MAX_DELIVERY_BYTES)
            .ok_or(DocumentError::BadField("delivery.size"))?;
        let sha256 = map
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or(DocumentError::BadField("delivery.sha256"))?;
        Ok(Self {
            status,
            size,
            sha256: sha256.to_owned(),
        })
    }
}

impl SettleBody {
    /// Reads a `settle` body: the request as [`DecideBody::read` ](DecideBody::read) reads it, and the delivery as
    /// [`Delivery::read`] does, strictly.
    ///
    /// # Errors
    /// The decide part's or the delivery's error; a missing `delivery` is `BadField("delivery")`.
    pub fn read(document: &Value) -> Result<Self, DocumentError> {
        let decide = DecideBody::read(document)?;
        let delivery = document
            .get("delivery")
            .ok_or(DocumentError::BadField("delivery"))?;
        Ok(Self {
            decide,
            delivery: Delivery::read(delivery)?,
        })
    }
}

/// The header names that carry a payment, in the order they win.
const PAYMENT_HEADERS: [&str; 2] = ["payment-signature", "x-payment"];

/// The request's payment: the value of `PAYMENT-SIGNATURE`, else the v1 `X-PAYMENT` (names in any case; a header
/// sent on several lines is one value, its lines joined with `", "`). A header with an empty value is none.
///
/// A value of only whitespace is the one input the implementations disagree on: the server and the Python SDK read it
/// as no payment, the TypeScript SDK as one. This function reports it as a payment unless another header carries a
/// real one (when in doubt a payment is reported, never missed: a request without one that is taken for one gets a
/// 503 it can retry, a payment taken for none is lost). Repeated lines with an empty first line join into a
/// non-empty value and are a payment, as in both SDKs and the server.
#[must_use]
pub fn payment(body: &DecideBody) -> Option<String> {
    let joined = |name: &str| {
        let lines: Vec<&str> = body
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect();
        (!lines.is_empty()).then(|| lines.join(", "))
    };
    let found: Vec<String> = PAYMENT_HEADERS
        .iter()
        .filter_map(|n| joined(n))
        .filter(|v| !v.is_empty())
        .collect();
    found
        .iter()
        .find(|v| !v.trim().is_empty())
        .or_else(|| found.first())
        .cloned()
}
