//! Declarative security models (sources, sinks, sanitizers) across supported
//! JavaScript runtimes.

pub mod browser;
pub mod bun;
pub mod electron;
pub mod node;
pub mod webext;

use schema::finding::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::env::RuntimeEnv;

/// Canonical vulnerability classes analyzed by `crates/geist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VulnClass {
    DomXss,
    PostMessageOrigin,
    OpenRedirect,
    ClientSidePathTraversal,
    DomClobbering,
    UnsafeTrustedTypes,
    CommandInjection,
    CodeInjection,
    SqlInjection,
    PathTraversal,
    Ssrf,
    PrototypePollution,
    ExtensionPrivilegeEscalation,
    ElectronSecurity,
    SsrStateLeak,
    SensitiveStorageLeak,
}

impl VulnClass {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::DomXss => "geist/dom-xss",
            Self::PostMessageOrigin => "geist/postmessage-origin",
            Self::OpenRedirect => "geist/open-redirect",
            Self::ClientSidePathTraversal => "geist/cspt",
            Self::DomClobbering => "geist/dom-clobbering",
            Self::UnsafeTrustedTypes => "geist/unsafe-trusted-types",
            Self::CommandInjection => "geist/command-injection",
            Self::CodeInjection => "geist/code-injection",
            Self::SqlInjection => "geist/sql-injection",
            Self::PathTraversal => "geist/path-traversal",
            Self::Ssrf => "geist/ssrf",
            Self::PrototypePollution => "geist/prototype-pollution",
            Self::ExtensionPrivilegeEscalation => "geist/ext-privilege-escalation",
            Self::ElectronSecurity => "geist/electron-security",
            Self::SsrStateLeak => "geist/ssr-state-leak",
            Self::SensitiveStorageLeak => "geist/sensitive-storage-leak",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::DomXss => "DOM-based Cross-Site Scripting",
            Self::PostMessageOrigin => "Unverified or Bypassable postMessage Origin Check",
            Self::OpenRedirect => "Open Redirect / Untrusted URL Navigation",
            Self::ClientSidePathTraversal => "Client-Side Path Traversal (CSPT)",
            Self::DomClobbering => "DOM Clobbering Gadget",
            Self::UnsafeTrustedTypes => "Unsafe Pass-Through Trusted Types Policy",
            Self::CommandInjection => "OS Command Injection",
            Self::CodeInjection => "Dynamic Code Injection",
            Self::SqlInjection => "SQL Injection",
            Self::PathTraversal => "Filesystem Path Traversal",
            Self::Ssrf => "Server-Side Request Forgery",
            Self::PrototypePollution => "Prototype Pollution",
            Self::ExtensionPrivilegeEscalation => "Extension Privilege Escalation",
            Self::ElectronSecurity => "Electron Sandbox / IPC Security Misconfiguration",
            Self::SsrStateLeak => "SSR Cross-Request Shared Mutable State",
            Self::SensitiveStorageLeak => "Sensitive Data Written to Web Storage",
        }
    }

    #[must_use]
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::CommandInjection
            | Self::CodeInjection
            | Self::ExtensionPrivilegeEscalation
            | Self::ElectronSecurity => Severity::Critical,
            Self::SqlInjection
            | Self::DomXss
            | Self::Ssrf
            | Self::PathTraversal
            | Self::PrototypePollution
            | Self::ClientSidePathTraversal
            | Self::UnsafeTrustedTypes
            | Self::SsrStateLeak => Severity::High,
            Self::PostMessageOrigin
            | Self::OpenRedirect
            | Self::DomClobbering
            | Self::SensitiveStorageLeak => Severity::Medium,
        }
    }

    #[must_use]
    pub const fn default_confidence(self) -> Confidence {
        Confidence::High
    }
}

/// Descriptive source entry in a runtime model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpec {
    pub env: RuntimeEnv,
    pub pattern: &'static str,
    pub description: &'static str,
}

/// Descriptive sink entry in a runtime model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkSpec {
    pub env: RuntimeEnv,
    pub class: VulnClass,
    pub pattern: &'static str,
    pub description: &'static str,
}

/// Descriptive sanitizer entry in a runtime model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SanitizerSpec {
    pub env: RuntimeEnv,
    pub class: VulnClass,
    pub function_name: &'static str,
}

/// Returns all source models across all built-in runtimes.
#[must_use]
pub fn all_sources() -> Vec<SourceSpec> {
    let mut out = Vec::new();
    out.extend_from_slice(browser::SOURCES);
    out.extend_from_slice(node::SOURCES);
    out.extend_from_slice(bun::SOURCES);
    out.extend_from_slice(webext::SOURCES);
    out.extend_from_slice(electron::SOURCES);
    out
}

/// Returns all sink models across all built-in runtimes.
#[must_use]
pub fn all_sinks() -> Vec<SinkSpec> {
    let mut out = Vec::new();
    out.extend_from_slice(browser::SINKS);
    out.extend_from_slice(node::SINKS);
    out.extend_from_slice(bun::SINKS);
    out.extend_from_slice(webext::SINKS);
    out.extend_from_slice(electron::SINKS);
    out
}

/// Returns `true` when `callee` is a recognized sanitizer for `class`.
#[must_use]
pub fn is_sanitizer_for(class: VulnClass, callee: &str) -> bool {
    let leaf = callee.rsplit('.').next().unwrap_or(callee);
    browser::SANITIZERS
        .iter()
        .chain(node::SANITIZERS.iter())
        .chain(bun::SANITIZERS.iter())
        .chain(webext::SANITIZERS.iter())
        .chain(electron::SANITIZERS.iter())
        .any(|spec| {
            spec.class == class && (spec.function_name == leaf || spec.function_name == callee)
        })
}
