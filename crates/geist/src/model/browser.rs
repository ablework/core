//! Browser DOM and client-side JavaScript security model.

use crate::env::RuntimeEnv;

use super::{SanitizerSpec, SinkSpec, SourceSpec, VulnClass};

pub const SOURCES: &[SourceSpec] = &[
    SourceSpec {
        env: RuntimeEnv::Browser,
        pattern: "location.search / location.hash / window.location.href",
        description: "Browser URL query/fragment/path input",
    },
    SourceSpec {
        env: RuntimeEnv::Browser,
        pattern: "URLSearchParams",
        description: "Parsed URL query parameters",
    },
    SourceSpec {
        env: RuntimeEnv::Browser,
        pattern: "document.referrer / document.URL / window.name",
        description: "Cross-window or referrer-controlled browser strings",
    },
    SourceSpec {
        env: RuntimeEnv::Browser,
        pattern: "window.addEventListener(\"message\", ...)",
        description: "Cross-origin window message event payload (`event.data`)",
    },
];

pub const SINKS: &[SinkSpec] = &[
    SinkSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::DomXss,
        pattern: "innerHTML / outerHTML / insertAdjacentHTML / document.write",
        description: "Direct DOM HTML injection sinks",
    },
    SinkSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::DomXss,
        pattern: "dangerouslySetInnerHTML",
        description: "React raw HTML prop injection sink",
    },
    SinkSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::CodeInjection,
        pattern: "eval / Function / setTimeout(str) / setInterval(str)",
        description: "Dynamic client-side JavaScript evaluation",
    },
    SinkSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::OpenRedirect,
        pattern: "location.href / location.assign / location.replace / window.open",
        description: "Browser navigation redirection sinks",
    },
    SinkSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::PostMessageOrigin,
        pattern: "addEventListener(\"message\") without event.origin check",
        description: "Unauthenticated cross-window message listener",
    },
];

pub const SANITIZERS: &[SanitizerSpec] = &[
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::DomXss,
        function_name: "sanitize",
    },
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::DomXss,
        function_name: "sanitizeHtml",
    },
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::DomXss,
        function_name: "escapeHtml",
    },
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::DomXss,
        function_name: "encodeURIComponent",
    },
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::OpenRedirect,
        function_name: "encodeURIComponent",
    },
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::OpenRedirect,
        function_name: "isSafeRedirectUrl",
    },
    SanitizerSpec {
        env: RuntimeEnv::Browser,
        class: VulnClass::ClientSidePathTraversal,
        function_name: "encodeURIComponent",
    },
];
