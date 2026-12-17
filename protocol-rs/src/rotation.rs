//! Which versions of a gateway's key a server accepts while a key is being rotated (server side).
//!
//! Rotation without downtime: next to the `current` version a `pending` one is accepted until a gate first signs
//! with it (the caller then makes it current), and the `previous` one until `previous_until`. A previous version
//! replaced after a leak (`previous_leaked`) is accepted for calls only the gate itself makes, never for what a
//! visitor brings (a cookie, a collector's header): [`KeyVersions::trusted`] leaves it out.
//!
//! Times are unix seconds. The type holds the window; the server holds the state and the secrets' derivation.

use crate::error::SignatureError;
use crate::keys::Secret;
use crate::marks::{collector_nonce, probe_nonce};
use crate::signing::{verify, SignedCall};
use alloc::{string::String, vec, vec::Vec};

/// The versions of one gateway's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyVersions {
    /// The version in use.
    pub current: u32,
    /// A version issued ahead of use, accepted next to `current`.
    pub pending: Option<u32>,
    /// The version before `current`.
    pub previous: Option<u32>,
    /// Until when `previous` is accepted (unix seconds); `None` means it is not.
    pub previous_until: Option<i64>,
    /// `previous` was replaced after a leak.
    pub previous_leaked: bool,
}

impl KeyVersions {
    /// A key at version `current`, never rotated: no pending or previous version.
    #[must_use]
    pub const fn new(current: u32) -> Self {
        Self {
            current,
            pending: None,
            previous: None,
            previous_until: None,
            previous_leaked: false,
        }
    }

    /// The versions a call may be signed with at `now`, the current one first.
    #[must_use]
    pub fn accepted(&self, now: i64) -> Vec<u32> {
        let mut versions = vec![self.current];
        versions.extend(self.pending);
        if let (Some(previous), Some(until)) = (self.previous, self.previous_until) {
            if now < until {
                versions.push(previous);
            }
        }
        versions
    }

    /// The versions what visitors bring may be signed with: those accepted, never a key replaced after a leak.
    #[must_use]
    pub fn trusted(&self, now: i64) -> Vec<u32> {
        self.accepted(now)
            .into_iter()
            .filter(|v| !(self.previous_leaked && Some(*v) == self.previous))
            .collect()
    }

    /// The nonce of a `Stilebase-Collect` value signed with a *trusted* version (`trusted`): never a key replaced
    /// after a leak, which only the gate's own calls may still use. Use this, not [`collector_nonce`] with a secret of
    /// your choosing, wherever a visitor's request brings the value. `now` is unix seconds, rounded down.
    #[must_use]
    pub fn collector_nonce(
        &self,
        now: i64,
        secret_for: impl Fn(u32) -> Secret,
        value: &str,
        method: &str,
        target: &str,
    ) -> Option<String> {
        let seconds = u64::try_from(now).unwrap_or(0);
        self.trusted(now).into_iter().find_map(|version| {
            collector_nonce(&secret_for(version), value, method, target, seconds)
        })
    }

    /// The nonce of a `Stilebase-Probe` value signed with a *trusted* version, as [`Self::collector_nonce`].
    #[must_use]
    pub fn probe_nonce(
        &self,
        now: i64,
        secret_for: impl Fn(u32) -> Secret,
        value: &str,
    ) -> Option<String> {
        let seconds = u64::try_from(now).unwrap_or(0);
        self.trusted(now)
            .into_iter()
            .find_map(|version| probe_nonce(&secret_for(version), value, seconds))
    }

    /// The version a call was signed with: the first accepted one whose secret verifies it, or `None`. A caller
    /// seeing `pending` returned makes it current. Any accepted version (a leaked previous one included) may sign
    /// a gate's own call; for what a visitor brings use [`Self::collector_nonce`] and [`Self::probe_nonce`].
    ///
    /// `secret_for` derives a version's secret; it is called once per accepted version, current first.
    ///
    /// # Errors
    /// A malformed or stale call's error at once; otherwise [`SignatureError::Mismatch`].
    pub fn verifying_version(
        &self,
        now: i64,
        secret_for: impl Fn(u32) -> Secret,
        call: &SignedCall<'_>,
    ) -> Result<u32, SignatureError> {
        let seconds = u64::try_from(now).unwrap_or(0);
        let mut last = SignatureError::Mismatch;
        for version in self.accepted(now) {
            match verify(&secret_for(version), call, seconds) {
                Ok(()) => return Ok(version),
                // A malformed or stale call fails for every version alike: say so at once.
                Err(
                    e @ (SignatureError::MalformedTimestamp
                    | SignatureError::MalformedSignature
                    | SignatureError::OutsideWindow),
                ) => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}
