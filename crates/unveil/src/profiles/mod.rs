//! Technology-specific hint profiles decoupled from the core JS deobfuscator.
//!
//! Core ECMAScript deobfuscation always runs without framework or vendor
//! assumptions. Optional platform, framework, telemetry, and obfuscator hint
//! tables live here so general passes (`format/deminify`, `format/rename`,
//! `format/audit`, `passes/antidebug`, `calls/scaffold`) stay technology-agnostic
//! and users can select `--profile generic|web|react|all`.

pub(crate) mod ecmascript;
pub(crate) mod obfuscators;
pub(crate) mod react;
pub(crate) mod telemetry;
pub(crate) mod web;
pub(crate) mod webext;

use oxc_ast::ast::CallExpression;

/// Which optional technology hint layers are enabled during deobfuscation.
///
/// Pure ECMAScript hints (`ecmascript.rs`) are always active; these flags
/// control host-environment, framework, extension, and telemetry profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileSet {
    /// Browser / Web Platform APIs (DOM, Canvas, Fetch, WebRTC, WebSockets).
    pub web: bool,
    /// React / React Compiler / JSX / hooks / frontend ecosystem hints.
    pub react: bool,
    /// Browser extension (`chrome.*` / `browser.*` WebExtensions) API hints.
    pub webext: bool,
    /// Telemetry wrapper signatures (e.g. Sentry) used when `--strip-telemetry` is set.
    pub telemetry: bool,
}

impl Default for ProfileSet {
    fn default() -> Self {
        Self::all()
    }
}

impl ProfileSet {
    /// Pure ECMAScript only — zero browser, framework, or vendor assumptions.
    #[must_use]
    pub const fn generic() -> Self {
        Self {
            web: false,
            react: false,
            webext: false,
            telemetry: false,
        }
    }

    /// Standard ECMAScript + Web Platform / Browser APIs without framework hints.
    #[must_use]
    pub const fn web() -> Self {
        Self {
            web: true,
            react: false,
            webext: false,
            telemetry: true,
        }
    }

    /// All built-in profiles (ECMAScript + Web Platform + React + WebExtensions + telemetry).
    #[must_use]
    pub const fn all() -> Self {
        Self {
            web: true,
            react: true,
            webext: true,
            telemetry: true,
        }
    }

    /// Parses a CLI profile specification such as `"generic"`, `"web"`, `"react"`,
    /// `"webext"`, `"all"`, or a comma-separated combination like `"web,webext"`.
    pub fn from_name(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty profile specification".to_owned());
        }
        let mut set = Self::generic();
        for token in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match token.to_ascii_lowercase().as_str() {
                "generic" | "ecmascript" | "es" | "none" => {}
                "web" | "browser" | "dom" => set.web = true,
                "react" | "frontend" => set.react = true,
                "webext" | "extension" | "chrome" => set.webext = true,
                "telemetry" => set.telemetry = true,
                "all" => return Ok(Self::all()),
                other => {
                    return Err(format!(
                        "unknown profile {other:?} (expected one of: generic, web, react, webext, telemetry, all)"
                    ));
                }
            }
        }
        Ok(set)
    }

    /// Returns true when `(0, obj.<prop>)(...)` can be safely unwrapped to
    /// `obj.<prop>(...)` according to the active profiles.
    #[must_use]
    pub(crate) fn is_this_free_export(self, prop: &str, call: &CallExpression<'_>) -> bool {
        self.react && react::is_this_free_export(prop, call)
    }

    /// Infers a readable local name when aliasing a known host global (`const d = document`).
    #[must_use]
    pub(crate) fn infer_global_alias_name(self, name: &str) -> Option<&'static str> {
        self.web
            .then(|| web::infer_global_alias_name(name))
            .flatten()
    }

    /// Infers a readable local name from a constructor call `new <ctor>(...)`.
    #[must_use]
    pub(crate) fn infer_ctor_name(self, ctor: &str) -> Option<&'static str> {
        ecmascript::infer_ctor_name(ctor)
            .or_else(|| self.web.then(|| web::infer_ctor_name(ctor)).flatten())
    }

    /// Infers a readable local name when aliasing a builtin property (`const x = g.TextEncoder`).
    #[must_use]
    pub(crate) fn infer_builtin_alias_name(self, prop: &str) -> Option<&'static str> {
        ecmascript::infer_builtin_alias_name(prop).or_else(|| {
            self.web
                .then(|| web::infer_builtin_alias_name(prop))
                .flatten()
        })
    }

    /// Infers a readable local name for a two-level static member alias (`g.Array.from`).
    #[must_use]
    pub(crate) fn infer_static_member_alias(self, owner: &str, prop: &str) -> Option<&'static str> {
        ecmascript::infer_static_member_alias(owner, prop)
    }

    /// Infers a readable local name from a direct identifier call `<name>(...)`.
    #[must_use]
    pub(crate) fn infer_ident_call_name(self, name: &str) -> Option<&'static str> {
        ecmascript::infer_ident_call_name(name)
            .or_else(|| self.web.then(|| web::infer_ident_call_name(name)).flatten())
            .or_else(|| {
                self.react
                    .then(|| react::infer_ident_call_name(name))
                    .flatten()
            })
    }

    /// Infers a readable local name from a member call `<owner>.<prop>(...)`.
    #[must_use]
    pub(crate) fn infer_member_call_name(
        self,
        owner: Option<&str>,
        prop: &str,
        call: &CallExpression<'_>,
    ) -> Option<&'static str> {
        if let Some(name) = ecmascript::infer_member_call_name(owner, prop, call) {
            return Some(name);
        }
        if self.web
            && let Some(name) = web::infer_member_call_name(owner, prop, call)
        {
            return Some(name);
        }
        if self.webext
            && let Some(name) = webext::infer_member_call_name(owner, prop, call)
        {
            return Some(name);
        }
        if self.react
            && let Some(name) = react::infer_member_call_name(prop, call)
        {
            return Some(name);
        }
        None
    }

    /// Infers a `(first, second)` pair of names for a 2-element array destructuring
    /// initialized from a call expression (for example `const [a, b] = useState(...)`).
    #[must_use]
    pub(crate) fn infer_destructured_pair(
        self,
        callee_name: &str,
    ) -> Option<(&'static str, &'static str)> {
        self.react
            .then(|| react::infer_destructured_pair(callee_name))
            .flatten()
    }

    /// Classifies a member property read/call on a minified local binding for
    /// usage-based renaming.
    #[must_use]
    pub(crate) fn classify_member_usage(self, prop: &str) -> Option<UsageKind> {
        if let Some(kind) = ecmascript::classify_member_usage(prop) {
            return Some(kind);
        }
        if self.web {
            return web::classify_member_usage(prop);
        }
        None
    }

    /// Active declarative telemetry wrapper patterns for `--strip-telemetry`.
    #[must_use]
    pub(crate) fn telemetry_patterns(self) -> &'static [telemetry::TelemetryPattern] {
        if self.telemetry {
            telemetry::PATTERNS
        } else {
            &[]
        }
    }
}

/// Semantic usage category inferred from property accesses on a local binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UsageKind {
    Dom,
    Canvas2d,
    Event,
    Response,
    Date,
    RegExp,
    Url,
    String,
    Array,
    Promise,
    MapGetHas,
    MapSet,
}

#[cfg(test)]
mod tests;
