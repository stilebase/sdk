//! The `decide` request body (SPEC.md section 6, step 4) and the `settle` request body (section 7).
//!
//! Never the request's own body, cookies other than the settings' `forward_cookies`, or the stripped headers.
//!
//! The types are written with their exact field names. They are *read* by [`DecideBody::read`] and
//! [`SettleBody::read`], never by a derived deserializer, so there is one way in. A server reading a `decide` body
//! must never refuse one it could use (a refused call lets the visitor through unpaid): [`DecideBody::read`] is
//! lenient, as [`Settings::read`] is. [`Delivery::read`] is the opposite, because money depends on it.
//!
//! Limits (SPEC.md states the first and the last two; the others are this crate's own, and over-long values are
//! cut, never refused): at most [`MAX_HEADERS`] headers; names to
//! [`MAX_HEADER_NAME`] characters; values to [`MAX_HEADER_VALUE`]; the path to [`MAX_PATH`]; the method and scheme to
//! [`MAX_METHOD`]; the host to [`MAX_HOST`]; the protocol to [`MAX_HTTP_PROTOCOL`]; [`MAX_COOKIES`] cookies with names to
//! [`MAX_HEADER_NAME`] and values to [`MAX_COOKIE_VALUE`]; an address longer than [`MAX_CLIENT_IP`] counts as none.
//! A delivery's size is at most [`MAX_DELIVERY_BYTES`] (SPEC.md's default for the largest answer a gate holds).

use crate::address::normalize_ip;
use crate::error::DocumentError;
use crate::json::{integral, integral_exact, object, trim_js};
use crate::settings::Settings;
use alloc::collections::BTreeMap;
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::Serialize;
use serde_json::{Map, Value};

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
    /// The method as sent (a gate sends it upper-case; a reader cuts it and does not change it).
    pub method: String,
    /// How the visitor reached the site, as sent (`https` or `http`; a reader cuts it and does not change it).
    pub scheme: String,
    /// The path with its query, never the host: with a leading `/` as a gate sends it; a reader cuts it and does not
    /// change it.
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
#[derive(Clone, Serialize)]
pub struct DecideBody {
    /// Method, scheme and path.
    pub request: RequestLine,
    /// The visitor's address, or `null` when there is no usable one.
    pub client_ip: Option<String>,
    /// Header name (lower-case) and value pairs, in order; at most [`MAX_HEADERS`]. The credentials a gate never
    /// sends (`cookie`, `authorization`, `proxy-authorization`) are dropped on reading, in any case.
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
#[derive(Debug, Clone, Serialize)]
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
    let mut cookies = alloc::collections::BTreeMap::new();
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

impl core::fmt::Debug for DecideBody {
    /// Shows header and cookie names, never their values: a payment, a pass cookie or a token travels in them.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("DecideBody")
            .field("request", &self.request)
            .field("header_names", &names)
            .field("cookie_names", &self.cookies.keys().collect::<Vec<_>>())
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for VisitorRequest<'_> {
    /// Shows header names, never values (see [`DecideBody`]).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("VisitorRequest")
            .field("method", &self.method)
            .field("path", &without_query(self.path))
            .field("header_names", &names)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for RequestLine {
    /// Shows the path without its query: a token can ride in it.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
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

/// The first `limit` characters (characters, not bytes).
fn cut(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned(); // at most `limit` bytes is at most `limit` characters
    }
    text.chars().take(limit).collect()
}

/// How a field of the wrong kind is met: `Lenient` treats it as absent, `Strict` is an error.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Lenient,
    Strict,
}

impl Mode {
    /// A field of the wrong kind: absent when lenient, an error when strict.
    fn wrong_kind<T>(self, field: &'static str) -> Result<Option<T>, DocumentError> {
        match self {
            Self::Lenient => Ok(None),
            Self::Strict => Err(DocumentError::BadField(field)),
        }
    }

    /// A `null`: a field left out where that is allowed (absent in both modes), the same as a wrong kind where it
    /// is not (the method, the scheme).
    fn null<T>(self, field: &'static str, allowed: bool) -> Result<Option<T>, DocumentError> {
        if allowed {
            Ok(None)
        } else {
            self.wrong_kind(field)
        }
    }

    /// Text cut to `limit` characters; absent when missing; a `null` as `null_allowed` says; any other kind as
    /// [`Mode::wrong_kind`].
    fn text(
        self,
        map: &Map<String, Value>,
        key: &'static str,
        limit: usize,
        null_allowed: bool,
    ) -> Result<Option<String>, DocumentError> {
        match map.get(key) {
            None => Ok(None),
            Some(Value::Null) => self.null(key, null_allowed),
            Some(Value::String(text)) => Ok(Some(cut(text, limit))),
            Some(_) => self.wrong_kind(key),
        }
    }
}

impl DecideBody {
    /// Reads a `decide` body the way a server must: leniently, never refusing what it could use.
    ///
    /// A `null` is a field left out; a missing method is `GET`, a missing scheme `https`; a value of the wrong
    /// kind is treated as absent (a header entry that is not a pair of strings is skipped, an address that is not one
    /// is dropped); long values and lists are cut to the limits in the module's docs; fields not known are ignored.
    /// The one thing it needs is the request line with a `path`.
    ///
    /// The text must parse into a [`Value`] first: a JSON text with a lone surrogate (`\ud800`) does not, and is
    /// refused before this reader sees it. Header names are lower-cased and the credential headers dropped; the
    /// method, scheme and path are kept as sent, cut (the caller normalises them).
    ///
    /// Cookies are kept in the document's key order only when the document keeps one; with more than
    /// [`MAX_COOKIES`] this crate keeps the first five by name (a gate sends only its settings' cookies).
    ///
    /// # Errors
    /// [`DocumentError::NotAnObject`] when the document is not an object, and [`DocumentError::BadField`] when
    /// `request` or its `path` is missing or not of the right kind.
    pub fn read(document: &Value) -> Result<Self, DocumentError> {
        Self::read_with(document, Mode::Lenient)
    }

    fn read_with(document: &Value, mode: Mode) -> Result<Self, DocumentError> {
        let map = document.as_object().ok_or(DocumentError::NotAnObject)?;
        let line = object(map.get("request")).ok_or(DocumentError::BadField("request"))?;
        let path = line
            .get("path")
            .and_then(Value::as_str)
            .ok_or(DocumentError::BadField("request.path"))?;
        let client_ip = mode
            .text(map, "client_ip", usize::MAX, true)?
            .as_deref()
            .and_then(canonical_ip);
        Ok(Self {
            request: RequestLine {
                method: mode
                    .text(line, "method", MAX_METHOD, false)?
                    .unwrap_or_else(|| "GET".to_owned()),
                scheme: mode
                    .text(line, "scheme", MAX_METHOD, false)?
                    .unwrap_or_else(|| "https".to_owned()),
                path: cut(path, MAX_PATH),
                host: mode.text(line, "host", MAX_HOST, true)?,
            },
            client_ip,
            headers: read_headers(map.get("headers"), mode)?,
            cookies: read_cookies(map.get("cookies"), mode)?,
            credentials: match map.get("credentials") {
                Some(Value::Bool(flag)) => *flag,
                None => false,
                Some(Value::Null) => mode.null::<bool>("credentials", true)?.unwrap_or(false),
                Some(_) => mode.wrong_kind::<bool>("credentials")?.unwrap_or(false),
            },
            edge: read_edge(map.get("edge"), mode)?,
        })
    }

    /// The request's payment header, as a gate reads it (see [`payment`]).
    #[must_use]
    pub fn payment(&self) -> Option<String> {
        payment(self)
    }
}

/// The address as canonical text: trimmed, parsed as an IPv4 or IPv6 address, an IPv4-mapped IPv6 address as IPv4;
/// `None` for anything that is not an address or is longer than [`MAX_CLIENT_IP`] characters.
fn canonical_ip(text: &str) -> Option<String> {
    if text.chars().count() > MAX_CLIENT_IP {
        return None;
    }
    let address: core::net::IpAddr = text.trim_matches(is_blank_char).parse().ok()?;
    Some(address.to_canonical().to_string())
}

fn read_edge(value: Option<&Value>, mode: Mode) -> Result<Option<Edge>, DocumentError> {
    let edge = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(edge)) => edge,
        Some(_) => return mode.wrong_kind("edge"),
    };
    let asn = match edge.get("asn") {
        None | Some(Value::Null) => None,
        Some(value) => match (match mode {
            Mode::Lenient => integral(value),
            Mode::Strict => integral_exact(value), // a whole number beyond i64 is refused, never saturated
        })
        .and_then(|n| u64::try_from(n).ok())
        {
            Some(n) => Some(n),
            None => mode.wrong_kind("edge.asn")?,
        },
    };
    Ok(Some(Edge {
        asn,
        http_protocol: mode.text(edge, "http_protocol", MAX_HTTP_PROTOCOL, true)?,
    }))
}

/// The first [`MAX_HEADERS`] entries of the list, each a pair of strings (cut); one that is not a pair is skipped
/// when lenient and an error when strict.
fn read_headers(value: Option<&Value>, mode: Mode) -> Result<Vec<(String, String)>, DocumentError> {
    let list = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Ok(mode.wrong_kind("headers")?.unwrap_or_default()),
    };
    let mut headers = Vec::new();
    for entry in list.iter().take(MAX_HEADERS) {
        let pair = entry
            .as_array()
            .filter(|p| p.len() == 2)
            .and_then(|p| Some((p[0].as_str()?, p[1].as_str()?)));
        match pair {
            Some((name, content)) => {
                let name = cut(name, MAX_HEADER_NAME).to_ascii_lowercase();
                if !ALWAYS_STRIPPED.contains(&name.as_str()) {
                    headers.push((name, cut(content, MAX_HEADER_VALUE)));
                }
            }
            None => {
                mode.wrong_kind::<()>("headers")?;
            }
        }
    }
    Ok(headers)
}

/// The first [`MAX_COOKIES`] cookies; a value that is not a string is skipped when lenient and an error when strict.
fn read_cookies(
    value: Option<&Value>,
    mode: Mode,
) -> Result<BTreeMap<String, String>, DocumentError> {
    let map = match value {
        None | Some(Value::Null) => return Ok(BTreeMap::new()),
        Some(Value::Object(map)) => map,
        Some(_) => return Ok(mode.wrong_kind("cookies")?.unwrap_or_default()),
    };
    if mode == Mode::Strict && map.values().any(|content| !content.is_string()) {
        return Err(DocumentError::BadField("cookies")); // every value, not only the first five
    }
    let mut cookies = BTreeMap::new();
    for (name, content) in map.iter().take(MAX_COOKIES) {
        if let Some(text) = content.as_str() {
            cookies.insert(cut(name, MAX_HEADER_NAME), cut(text, MAX_COOKIE_VALUE));
        }
    }
    Ok(cookies)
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
    /// Reads a `settle` body: the request and the delivery both strictly: a field of the wrong
    /// kind anywhere (a header entry that is not a pair of strings, cookies that are not an object, a method that is
    /// not a text, an edge value of the wrong kind) is an error, because a settle that is refused charges nothing.
    /// Limits cut as [`DecideBody::read`] cuts them.
    ///
    /// # Errors
    /// The decide part's or the delivery's error; a missing `delivery` is `BadField("delivery")`.
    pub fn read(document: &Value) -> Result<Self, DocumentError> {
        let decide = DecideBody::read_with(document, Mode::Strict)?;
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
/// Blank means only whitespace: Unicode `White_Space` and the separators U+001C to U+001F. A value of only
/// whitespace is reported as a payment unless another header carries a real one: when in doubt a payment is reported,
/// never missed (a request without one that is taken for one gets a 503 it can retry; a payment taken for none is
/// lost). Repeated lines with an empty first line join into a non-empty value and are a payment.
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
        .find(|v| !is_blank(v))
        .or_else(|| found.first())
        .cloned()
}

/// Only whitespace: Unicode `White_Space` or U+001C to U+001F.
fn is_blank(text: &str) -> bool {
    text.chars().all(is_blank_char)
}

fn is_blank_char(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
