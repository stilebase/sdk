//! The settings document a gate fetches (SPEC.md section 3): `GET /v1/gate/sites/<id>/settings`.
//!
//! Reading is lenient by rule: only `settings_version` (the integer 1) and `enabled` (a boolean) must be right, or
//! everyone passes. Any other field that is missing, of the wrong type or (for a number) not a positive integer takes
//! its default. Fields this version does not know are ignored.

use crate::json::{integral, object, positive, string_list};
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use serde::Serialize;
use serde_json::Value;

/// The only settings version this crate reads.
pub const SETTINGS_VERSION: u64 = 1;

const DEFAULT_REFRESH_SECONDS: u64 = 300;
const DEFAULT_TIMEOUT_MS: u64 = 1000;
const DEFAULT_SETTLE_TIMEOUT_MS: u64 = 65_000;
const DEFAULT_BREAKER_FAILURES: u64 = 5;
const DEFAULT_BREAKER_OPEN_SECONDS: u64 = 30;
const DEFAULT_CACHE_MAX_ENTRIES: u64 = 10_000;
const DEFAULT_SETTLE_MAX_BYTES: u64 = 10_485_760;
const DEFAULT_REMEMBER_BY: [&str; 3] = ["client_ip", "user-agent", "path"];

/// When the gate stops asking after failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Breaker {
    /// Failures in a row that open it.
    pub failures: u64,
    /// How long it stays open.
    pub open_seconds: u64,
}

/// Paths passed without asking (SPEC.md section 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkipPaths {
    /// Path prefixes.
    pub prefixes: Vec<String>,
    /// File extensions.
    pub extensions: Vec<String>,
}

/// The largest paid answer a gate holds (SPEC.md section 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettleAfterLimit {
    /// Bytes.
    pub max_bytes: u64,
}

/// What a gate runs on, every default filled in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Settings {
    /// Always [`SETTINGS_VERSION`].
    pub settings_version: u64,
    /// `false`: everyone passes, nothing is asked.
    pub enabled: bool,
    /// Seconds between fetches (a gate never fetches more often than every 30).
    pub refresh_seconds: u64,
    /// The whole budget for a decision, in milliseconds.
    pub timeout_ms: u64,
    /// The budget for a call about a payment, in milliseconds.
    pub settle_timeout_ms: u64,
    /// The circuit breaker.
    pub breaker: Breaker,
    /// The fields of the remember key, in order.
    pub remember_by: Vec<String>,
    /// The most remembered answers kept.
    pub cache_max_entries: u64,
    /// Headers never sent to Stilebase (`cookie`, `authorization` and `proxy-authorization` never are either way).
    pub strip_headers: Vec<String>,
    /// The only cookies sent, by name.
    pub forward_cookies: Vec<String>,
    /// Paths passed without asking.
    pub skip_paths: SkipPaths,
    /// The largest paid answer held.
    pub settle_after: SettleAfterLimit,
}

impl Settings {
    /// Reads a settings document. `None` means everyone passes: not an object, `settings_version` not the integer
    /// 1, or `enabled` not a boolean.
    #[must_use]
    pub fn read(document: &Value) -> Option<Self> {
        let map = document.as_object()?;
        map.get("settings_version")
            .and_then(integral)
            .filter(|v| *v == 1)?;
        let enabled = map.get("enabled")?.as_bool()?;
        let number =
            |value: Option<&Value>, default: u64| value.and_then(positive).unwrap_or(default);
        let breaker = object(map.get("breaker"));
        let skip = object(map.get("skip_paths"));
        let settle = object(map.get("settle_after"));
        let list = |value: Option<&Value>| string_list(value).unwrap_or_default();
        let remember_by = string_list(map.get("remember_by"))
            .filter(|fields| !fields.is_empty())
            .unwrap_or_else(|| {
                DEFAULT_REMEMBER_BY
                    .iter()
                    .map(|f| (*f).to_owned())
                    .collect()
            });
        Some(Self {
            settings_version: SETTINGS_VERSION,
            enabled,
            refresh_seconds: number(map.get("refresh_seconds"), DEFAULT_REFRESH_SECONDS),
            timeout_ms: number(map.get("timeout_ms"), DEFAULT_TIMEOUT_MS),
            settle_timeout_ms: number(map.get("settle_timeout_ms"), DEFAULT_SETTLE_TIMEOUT_MS),
            breaker: Breaker {
                failures: number(
                    breaker.and_then(|b| b.get("failures")),
                    DEFAULT_BREAKER_FAILURES,
                ),
                open_seconds: number(
                    breaker.and_then(|b| b.get("open_seconds")),
                    DEFAULT_BREAKER_OPEN_SECONDS,
                ),
            },
            remember_by,
            cache_max_entries: number(map.get("cache_max_entries"), DEFAULT_CACHE_MAX_ENTRIES),
            strip_headers: list(map.get("strip_headers")),
            forward_cookies: list(map.get("forward_cookies")),
            skip_paths: SkipPaths {
                prefixes: list(skip.and_then(|s| s.get("prefixes"))),
                extensions: list(skip.and_then(|s| s.get("extensions"))),
            },
            settle_after: SettleAfterLimit {
                max_bytes: number(
                    settle.and_then(|s| s.get("max_bytes")),
                    DEFAULT_SETTLE_MAX_BYTES,
                ),
            },
        })
    }
}
