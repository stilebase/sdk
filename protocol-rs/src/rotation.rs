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
use crate::signing::{verify, SignedCall};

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
    /// A key never rotated: version 1 only.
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

    /// The version a call was signed with: the first accepted one whose secret verifies it, or `None`. A caller
    /// seeing `pending` returned makes it current.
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
