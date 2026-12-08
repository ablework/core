//! The stable result model shared by the engine, reporters, and integrations.
//!
//! This crate deliberately has no dependency on Oxc. Rule implementations convert
//! parser byte offsets into [`TextSpan`]s at the boundary so that the output schema
//! and integration surface do not inherit parser types.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A byte range in a UTF-8 source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TextSpan {
    pub start: u32,
    pub end: u32,
}

impl TextSpan {
    #[must_use]
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// Finding severity.
///
/// The ordering is meaningful: `Low < Medium < High < Critical`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    /// Maps a severity to the SARIF result level.
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(value)
    }
}

impl FromStr for Severity {
    type Err = ParseSeverityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" | "note" | "info" => Ok(Self::Low),
            "medium" | "warn" | "warning" => Ok(Self::Medium),
            "high" | "error" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            _ => Err(ParseSeverityError(value.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseSeverityError(pub String);

impl fmt::Display for ParseSeverityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown severity {:?} (expected low, medium, high, or critical)",
            self.0
        )
    }
}

impl std::error::Error for ParseSeverityError {}

/// Broad rule category. Specific rule IDs carry the fine-grained meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Correctness,
    Security,
    Secrets,
    Cryptography,
    Framework,
    SupplyChain,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Correctness => "correctness",
            Self::Security => "security",
            Self::Secrets => "secrets",
            Self::Cryptography => "cryptography",
            Self::Framework => "framework",
            Self::SupplyChain => "supply-chain",
        };
        f.write_str(value)
    }
}

/// How much confidence the engine has that a result is actionable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        };
        f.write_str(value)
    }
}

/// A 1-based source position. `column` counts UTF-16 code units, matching LSP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub line: u32,
    pub column: u32,
    /// 0-based byte offset from the beginning of the file.
    pub offset: u32,
}

/// Start and end positions for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub start: Point,
    pub end: Point,
}

/// A fully resolved result, ready for reporting or SARIF export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: Category,
    pub confidence: Confidence,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    /// Normalized path, relative to the scan root where possible, with `/` separators.
    pub path: String,
    pub location: Location,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// Stable identity for baselines and deduplication.
    pub fingerprint: String,
}

/// A rule result before the engine attaches a path, line/column, and snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFinding {
    pub rule_id: &'static str,
    pub span: TextSpan,
    pub message: String,
    pub help: Option<String>,
}

impl RawFinding {
    #[must_use]
    pub fn new(rule_id: &'static str, span: TextSpan, message: impl Into<String>) -> Self {
        Self {
            rule_id,
            span,
            message: message.into(),
            help: None,
        }
    }

    #[must_use]
    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }
}

/// A file-level problem (syntax error, unreadable file, or configuration issue).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileIssue {
    pub path: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

/// FNV-1a, used because stable baselines must not depend on Rust's `DefaultHasher`.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Computes a stable finding fingerprint from the rule, path, and normalized snippet.
///
/// Line numbers are deliberately excluded so that unrelated edits above a finding do
/// not invalidate an entire baseline. Whitespace is normalized to a single separator
/// only where it joins two identifier-like tokens, so formatting churn does not change
/// the hash while `foo bar` and `foobar` remain distinct.
#[must_use]
pub fn fingerprint(rule_id: &str, path: &str, snippet: &str) -> String {
    let normalized = normalize_code_whitespace(snippet);
    let input = format!("{rule_id}\0{path}\0{normalized}");
    format!("{:016x}", fnv1a_64(input.as_bytes()))
}

fn normalize_code_whitespace(source: &str) -> String {
    let mut normalized = String::with_capacity(source.len());
    let mut pending_space = false;
    let mut previous: Option<char> = None;
    for character in source.chars() {
        if character.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space
            && previous.is_some_and(is_identifier_character)
            && is_identifier_character(character)
        {
            normalized.push(' ');
        }
        normalized.push(character);
        previous = Some(character);
        pending_space = false;
    }
    normalized
}

fn is_identifier_character(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '$')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_parsing() {
        assert!(Severity::Low < Severity::Critical);
        assert_eq!("warning".parse(), Ok(Severity::Medium));
        assert!("nope".parse::<Severity>().is_err());
    }

    #[test]
    fn fingerprint_ignores_whitespace_churn() {
        let first = fingerprint("sec/no-eval", "a.js", "eval(  input)");
        let second = fingerprint("sec/no-eval", "a.js", "eval(input)");
        assert_eq!(first, second);
    }
}
