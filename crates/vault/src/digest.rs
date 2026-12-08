//! SHA-256 content addresses.

use std::fmt::{self, Write as _};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::path::VPath;

/// Lowercase hex SHA-256 of a blob; the blob's storage address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl Digest {
    /// Hashes `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(hex(digest(&SHA256, bytes).as_ref()))
    }

    /// Full 64-character hex form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// First 12 hex characters, for display and derived names.
    #[must_use]
    pub fn short(&self) -> &str {
        self.0.get(..12).unwrap_or(&self.0)
    }

    /// `<root>/objects/<2 hex>/<62 hex>`.
    pub(crate) fn object_path(&self, root: &VPath) -> Result<VPath> {
        let (dir, rest) = self.0.split_at(2);
        root.join(&format!("objects/{dir}/{rest}"))
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a `String` cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

impl TryFrom<String> for Digest {
    type Error = VaultError;

    fn try_from(value: String) -> Result<Self> {
        if value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            Ok(Self(value))
        } else {
            Err(VaultError::InvalidDigest(value))
        }
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
