//! Small normalizations of what a gate reports: the visitor's address and the host (SPEC.md sections 4 and 11).

use crate::json::trim_js;
use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

/// The visitor's address as Stilebase expects it: trimmed, an IPv4-mapped IPv6 address (`::ffff:8.8.8.8`, how
/// dual-stack servers report IPv4 visitors) as plain IPv4; `None` when nothing is left.
#[must_use]
pub fn normalize_ip(ip: Option<&str>) -> Option<String> {
    let trimmed = trim_js(ip.unwrap_or(""));
    if let Some(tail) = strip_prefix_ignore_case(trimmed, "::ffff:") {
        if is_dotted_quad(tail) {
            return Some(tail.to_owned());
        }
    }
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Four groups of one to three digits, joined by dots.
fn is_dotted_quad(text: &str) -> bool {
    let groups: Vec<&str> = text.split('.').collect();
    groups.len() == 4
        && groups
            .iter()
            .all(|g| (1..=3).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_digit()))
}

/// A request's host as an install key's gate reports it: trimmed, lower-cased, a default port (`:443`, `:80`)
/// dropped, then a trailing `.` dropped (before any other port too). Any other port is kept.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    let mut value = trim_js(host).to_lowercase();
    for port in [":443", ":80"] {
        let bracketed = value.starts_with('[');
        if value.ends_with(port) && (!bracketed || value.ends_with(&format!("]{port}"))) {
            value.truncate(value.len() - port.len());
            break;
        }
    }
    if !value.starts_with('[') && value.matches(':').count() == 1 {
        if let Some((name, port)) = value.split_once(':') {
            return format!("{}:{port}", name.trim_end_matches('.'));
        }
    }
    value.trim_end_matches('.').to_owned()
}

/// `STILEBASE_DOMAIN`'s value as a bare domain (lower-cased): at least two labels of letters, digits and `-`, none
/// starting or ending with `-`, none longer than 63, the whole at most 253. `None` otherwise.
#[must_use]
pub fn bare_domain(value: &str) -> Option<String> {
    let domain = trim_js(value).to_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    (labels.len() >= 2 && labels.iter().all(|l| is_label(l))).then_some(domain)
}

fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match (bytes.first(), bytes.last()) {
        (Some(&first), Some(&last)) => {
            bytes.len() <= 63
                && edge(first)
                && edge(last)
                && bytes.iter().all(|&b| edge(b) || b == b'-')
        }
        _ => false,
    }
}
