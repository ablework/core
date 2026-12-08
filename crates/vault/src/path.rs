//! Validated virtual paths.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// Longest accepted path, in bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// Longest accepted path segment, in bytes (common filesystem limit).
pub const MAX_SEGMENT_BYTES: usize = 255;

/// A relative, `/`-separated path that cannot escape its sandbox.
///
/// Rejected: empty paths, absolute paths, empty / `.` / `..` segments,
/// backslashes, `:`, control characters, and over-long paths or segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VPath(String);

impl VPath {
    /// Validates `raw` as a virtual path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidPath`] when `raw` is not a safe relative path.
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        match validate(&raw) {
            Ok(()) => Ok(Self(raw)),
            Err(reason) => Err(VaultError::InvalidPath { path: raw, reason }),
        }
    }

    /// The path as a `/`-separated string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Path segments, in order.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    /// Final segment.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    /// Appends one or more `/`-separated segments.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidPath`] when the joined path is invalid.
    pub fn join(&self, child: &str) -> Result<Self> {
        Self::new(format!("{}/{child}", self.0))
    }

    /// `true` when `prefix` is this path or one of its ancestors.
    #[must_use]
    pub fn starts_with(&self, prefix: &VPath) -> bool {
        self.strip_prefix(prefix).is_some() || self == prefix
    }

    /// The remainder after a proper ancestor `prefix`, without a leading `/`.
    #[must_use]
    pub fn strip_prefix(&self, prefix: &VPath) -> Option<&str> {
        self.0
            .strip_prefix(prefix.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
    }
}

fn validate(raw: &str) -> std::result::Result<(), &'static str> {
    if raw.is_empty() {
        return Err("empty path");
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err("path too long");
    }
    if raw.starts_with('/') {
        return Err("absolute path");
    }
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err("empty segment");
        }
        if segment == "." || segment == ".." {
            return Err("dot segment");
        }
        if segment.len() > MAX_SEGMENT_BYTES {
            return Err("segment too long");
        }
        if segment
            .chars()
            .any(|ch| ch == '\\' || ch == ':' || ch.is_control())
        {
            return Err("forbidden character");
        }
    }
    Ok(())
}

impl TryFrom<String> for VPath {
    type Error = VaultError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<&str> for VPath {
    type Error = VaultError;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl From<VPath> for String {
    fn from(value: VPath) -> Self {
        value.0
    }
}

impl fmt::Display for VPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
