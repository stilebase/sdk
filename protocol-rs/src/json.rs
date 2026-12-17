//! Reading JSON the way SPEC.md says: loosely typed fields fall back, never fail.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
use serde_json::{Map, Value};

/// 2^63, the first float outside `i64`.
const I64_LIMIT: f64 = 9_223_372_036_854_775_808.0;

/// The largest integer a JSON number can carry without losing precision in JavaScript.
const SAFE_INTEGER: f64 = 9_007_199_254_740_992.0;

/// An integer as JSON carries one (`600` or `600.0`, as JavaScript reads both); never a boolean or a fraction.
pub(crate) fn integral(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
    if let Some(n) = number.as_i64() {
        return Some(n);
    }
    if number.as_u64().is_some() {
        return Some(i64::MAX);
    }
    let f = number.as_f64()?;
    if !f.is_finite() || has_fraction(f) {
        return None;
    }
    if (-SAFE_INTEGER..=SAFE_INTEGER).contains(&f) {
        format!("{f}").parse().ok()
    } else {
        Some(if f > 0.0 { i64::MAX } else { i64::MIN })
    }
}

/// Like [`integral`], but a whole number outside `i64` is `None`, never saturated.
pub(crate) fn integral_exact(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
    if let Some(n) = number.as_i64() {
        return Some(n);
    }
    if number.as_u64().is_some() {
        return None;
    }
    let f = number.as_f64()?;
    if !f.is_finite() || has_fraction(f) || !(-I64_LIMIT..I64_LIMIT).contains(&f) {
        return None;
    }
    format!("{f}").parse().ok()
}

/// Whether a finite float has a fractional part. `Display` never uses an exponent, so a fraction shows as a `.`: this
/// needs no floating-point maths, which `core` does not have.
pub(crate) fn has_fraction(f: f64) -> bool {
    format!("{f}").contains('.')
}

/// A positive integer, or `None`.
pub(crate) fn positive(value: &Value) -> Option<u64> {
    integral(value)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|n| *n > 0)
}

/// The value as an object, or `None`.
pub(crate) fn object(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value.and_then(Value::as_object)
}

/// A list of strings, or `None` when it is not a list or any entry is not a string.
pub(crate) fn string_list(value: Option<&Value>) -> Option<Vec<String>> {
    value?
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

/// An object whose values are all strings, or `None`.
pub(crate) fn string_map(value: &Value) -> Option<Vec<(String, String)>> {
    value
        .as_object()?
        .iter()
        .map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
        .collect()
}

/// The characters JavaScript's `trim()` removes (the SDKs trim keys, hosts and addresses the same way).
pub(crate) fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// `text` without surrounding JavaScript whitespace.
pub(crate) fn trim_js(text: &str) -> &str {
    text.trim_matches(is_js_whitespace)
}
