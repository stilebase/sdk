//! Site keys and install keys (SPEC.md sections 1 and 11). A key is `<prefix>_<id, 32 lowercase hex>_<secret, 64
//! lowercase hex>`; the secret that signs calls is the same hex behind another prefix. Keys never appear in `Debug`,
//! and none of these types implements `PartialEq`: an equality on a secret is not constant time, so compare with a
//! MAC check (`signing::verify`), never with `==`.

use crate::error::KeyError;
use crate::json::trim_js;
use alloc::{borrow::ToOwned, format, string::String};
use core::fmt;

/// What a site key starts with.
pub const SITE_KEY_PREFIX: &str = "sbk_";
/// The site signing secret's prefix.
pub const SITE_SECRET_PREFIX: &str = "sbsec_";
/// The install key's prefix.
pub const INSTALL_KEY_PREFIX: &str = "sbi_";
/// The install secret's prefix.
pub const INSTALL_SECRET_PREFIX: &str = "sbisec_";

/// A signing secret, whole (`sbsec_...` or `sbisec_...`). It signs calls; it is shown nowhere.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret given in full.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret itself, for signing. Keep it out of logs and errors.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// A site key read: the gateway it belongs to and the secret that signs its calls.
#[derive(Clone)]
pub struct SiteKey {
    /// The gateway's id with dashes, lowercase (`8f14e45f-ceea-467a-9575-1e2a5e4c8a01`).
    pub gateway_id: String,
    /// `sbsec_` + the key's 64 hex.
    pub secret: Secret,
}

/// An install key read: the key's id (with dashes) and the secret for its calls and its proof.
#[derive(Clone)]
pub struct InstallKey {
    /// The key's id with dashes, lowercase.
    pub key_id: String,
    /// `sbisec_` + the key's 64 hex.
    pub secret: Secret,
}

impl fmt::Debug for SiteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteKey")
            .field("gateway_id", &self.gateway_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for InstallKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `8f14e45fceea467a95751e2a5e4c8a01` as `8f14e45f-ceea-467a-9575-1e2a5e4c8a01`.
fn dashed(id: &str) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

/// Splits `<prefix><32 hex>_<64 hex>` into the dashed id and the 64 hex.
fn split(key: &str, prefix: &str) -> Option<(String, String)> {
    let rest = trim_js(key).strip_prefix(prefix)?;
    let (id, secret) = rest.split_once('_')?;
    (is_lower_hex(id, 32) && is_lower_hex(secret, 64)).then(|| (dashed(id), secret.to_owned()))
}

/// Reads a site key. Surrounding whitespace is ignored; anything else that is not exactly a site key is an error.
///
/// # Errors
/// [`KeyError::NotASiteKey`] for any other value, including an install key and a bare secret.
pub fn parse_site_key(key: &str) -> Result<SiteKey, KeyError> {
    let (gateway_id, hex) = split(key, SITE_KEY_PREFIX).ok_or(KeyError::NotASiteKey)?;
    Ok(SiteKey {
        gateway_id,
        secret: Secret::new(format!("{SITE_SECRET_PREFIX}{hex}")),
    })
}

/// Reads an install key, as [`parse_site_key`] reads a site key.
///
/// # Errors
/// [`KeyError::NotAnInstallKey`] for any other value.
pub fn parse_install_key(key: &str) -> Result<InstallKey, KeyError> {
    let (key_id, hex) = split(key, INSTALL_KEY_PREFIX).ok_or(KeyError::NotAnInstallKey)?;
    Ok(InstallKey {
        key_id,
        secret: Secret::new(format!("{INSTALL_SECRET_PREFIX}{hex}")),
    })
}
