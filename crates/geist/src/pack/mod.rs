//! Hot-loadable vulnerability manifest system (`RulePack`) supporting both
//! Lisp S-expressions (`.geist`) and machine-friendly `.json` manifests.

pub mod json;
pub mod runner;
pub mod sexp;

use std::fmt;
use std::fs;
use std::path::Path;

use regex::{Regex, RegexBuilder};
use schema::finding::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::env::RuntimeEnv;
use crate::model::VulnClass;

const MAX_REGEX_BYTES: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("S-expression syntax error at {line}:{col}: {message}")]
    Sexp {
        line: usize,
        col: usize,
        message: String,
    },
    #[error("invalid rulepack manifest: {0}")]
    Validation(String),
}

/// Supported rulepack serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackFormat {
    Sexp,
    Json,
}

impl PackFormat {
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "geist" | "sexp" | "lisp" | "scm" => Some(Self::Sexp),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// Custom taint source contributed by a rulepack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackSource {
    pub match_expr: String,
    #[serde(default = "default_source_label")]
    pub label: String,
}

fn default_source_label() -> String {
    "Custom manifest source".to_string()
}

/// Custom sanitizer declaration suppressing specified vulnerability classes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackSanitizer {
    pub callee: String,
    #[serde(default)]
    pub cleans: Vec<VulnClass>,
}

/// Composable, terminating predicate evaluated against Oxc AST nodes & taint state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Predicate {
    And {
        clauses: Vec<Predicate>,
    },
    Or {
        clauses: Vec<Predicate>,
    },
    Not {
        clause: Box<Predicate>,
    },
    Call {
        callee: String,
    },
    New {
        callee: String,
    },
    TaintedArg {
        #[serde(rename = "argIndex")]
        arg_index: usize,
        #[serde(default)]
        class: Option<VulnClass>,
    },
    ArgLiteral {
        #[serde(rename = "argIndex")]
        arg_index: usize,
        equals: String,
    },
    ArgRegex {
        #[serde(rename = "argIndex")]
        arg_index: usize,
        pattern: String,
    },
    ArgPropBool {
        #[serde(rename = "argIndex")]
        arg_index: usize,
        property: String,
        equals: bool,
    },
    AssignProp {
        property: String,
    },
    JsxAttr {
        name: String,
    },
    TaintedRhs {
        #[serde(default)]
        class: Option<VulnClass>,
    },
    SourceRegex {
        pattern: String,
    },
}

/// Declarative vulnerability detection rule inside a `RulePack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackRule {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    pub severity: Severity,
    #[serde(default = "default_confidence")]
    pub confidence: Confidence,
    #[serde(default)]
    pub class: Option<VulnClass>,
    #[serde(default = "default_cwe")]
    pub cwe: String,
    #[serde(default)]
    pub cwe_name: Option<String>,
    #[serde(default)]
    pub bugcrowd_vrt: Option<String>,
    #[serde(default)]
    pub hackerone_weakness: Option<String>,
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    pub message: String,
    pub when: Predicate,
}

fn default_confidence() -> Confidence {
    Confidence::High
}

fn default_cwe() -> String {
    "CWE-693".to_string()
}

/// Embedded positive/negative verification test inside a `RulePack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackTest {
    pub name: String,
    #[serde(default = "default_test_path")]
    pub path: String,
    pub code: String,
    #[serde(default)]
    pub expect: Vec<String>,
    #[serde(default)]
    pub forbid: Vec<String>,
}

fn default_test_path() -> String {
    "pack-test.js".to_string()
}

fn default_schema() -> u32 {
    1
}

/// Complete portable vulnerability rulepack manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePack {
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub runtime: Option<RuntimeEnv>,
    #[serde(default)]
    pub sources: Vec<PackSource>,
    #[serde(default)]
    pub sanitizers: Vec<PackSanitizer>,
    #[serde(default)]
    pub rules: Vec<PackRule>,
    #[serde(default)]
    pub tests: Vec<PackTest>,
}

impl RulePack {
    pub fn from_str(input: &str, format: PackFormat) -> Result<Self, PackError> {
        let pack = match format {
            PackFormat::Sexp => sexp::parse_sexp(input)?,
            PackFormat::Json => json::parse_json(input)?,
        };
        pack.validate()?;
        Ok(pack)
    }

    pub fn from_file(path: &Path) -> Result<Self, PackError> {
        let format = PackFormat::from_path(path).ok_or_else(|| {
            PackError::Validation(format!(
                "unsupported pack extension for '{}' (expected .geist, .sexp, .lisp, or .json)",
                path.display()
            ))
        })?;
        let text = fs::read_to_string(path)?;
        Self::from_str(&text, format)
    }

    pub fn to_string(&self, format: PackFormat) -> Result<String, PackError> {
        self.validate()?;
        match format {
            PackFormat::Sexp => Ok(sexp::format_sexp(self)),
            PackFormat::Json => json::format_json(self),
        }
    }

    pub fn validate(&self) -> Result<(), PackError> {
        if self.schema != 1 {
            return Err(PackError::Validation(format!(
                "unsupported schema version {} (expected 1)",
                self.schema
            )));
        }
        if self.name.trim().is_empty() {
            return Err(PackError::Validation("pack name must not be empty".into()));
        }
        for src in &self.sources {
            if src.match_expr.trim().is_empty() {
                return Err(PackError::Validation(
                    "source matchExpr must not be empty".into(),
                ));
            }
        }
        for san in &self.sanitizers {
            if san.callee.trim().is_empty() || san.cleans.is_empty() {
                return Err(PackError::Validation(format!(
                    "sanitizer '{}' must specify callee and at least one class",
                    san.callee
                )));
            }
        }
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(PackError::Validation("rule id must not be empty".into()));
            }
            if rule.message.trim().is_empty() {
                return Err(PackError::Validation(format!(
                    "rule '{}' message must not be empty",
                    rule.id
                )));
            }
            validate_predicate(&rule.when, &rule.id)?;
        }
        Ok(())
    }
}

fn validate_predicate(pred: &Predicate, rule_id: &str) -> Result<(), PackError> {
    match pred {
        Predicate::And { clauses } | Predicate::Or { clauses } => {
            if clauses.is_empty() {
                return Err(PackError::Validation(format!(
                    "rule '{rule_id}' has empty boolean combinator"
                )));
            }
            for c in clauses {
                validate_predicate(c, rule_id)?;
            }
        }
        Predicate::Not { clause } => validate_predicate(clause, rule_id)?,
        Predicate::ArgRegex { pattern, .. } | Predicate::SourceRegex { pattern } => {
            compile_bounded_regex(pattern).map_err(|e| {
                PackError::Validation(format!("rule '{rule_id}' invalid regex '{pattern}': {e}"))
            })?;
        }
        Predicate::Call { callee } | Predicate::New { callee } => {
            if callee.trim().is_empty() {
                return Err(PackError::Validation(format!(
                    "rule '{rule_id}' has empty callee matcher"
                )));
            }
        }
        Predicate::AssignProp { property } | Predicate::JsxAttr { name: property } => {
            if property.trim().is_empty() {
                return Err(PackError::Validation(format!(
                    "rule '{rule_id}' has empty property/attribute matcher"
                )));
            }
        }
        Predicate::TaintedArg { .. }
        | Predicate::ArgLiteral { .. }
        | Predicate::ArgPropBool { .. }
        | Predicate::TaintedRhs { .. } => {}
    }
    Ok(())
}

pub(crate) fn compile_bounded_regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .build()
}

/// Collection of loaded custom rulepacks active during a `geist` scan.
#[derive(Debug, Clone, Default)]
pub struct RulePackSet {
    pub packs: Vec<RulePack>,
}

impl RulePackSet {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
    }

    #[must_use]
    pub fn from_pack(pack: RulePack) -> Self {
        Self { packs: vec![pack] }
    }

    pub fn add_pack(&mut self, pack: RulePack) {
        self.packs.push(pack);
    }

    pub fn load_file(&mut self, path: &Path) -> Result<(), PackError> {
        self.packs.push(RulePack::from_file(path)?);
        Ok(())
    }

    pub fn load_dir(&mut self, dir: &Path) -> Result<usize, PackError> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() && PackFormat::from_path(&path).is_some() {
                paths.push(path);
            }
        }
        paths.sort();
        let count = paths.len();
        for p in paths {
            self.load_file(&p)?;
        }
        Ok(count)
    }

    #[must_use]
    pub fn match_source(&self, canonical: &str) -> Option<&PackSource> {
        for pack in &self.packs {
            for src in &pack.sources {
                if matches_pattern(&src.match_expr, canonical) {
                    return Some(src);
                }
            }
        }
        None
    }

    #[must_use]
    pub fn sanitized_classes(&self, canonical: &str) -> Vec<VulnClass> {
        let mut out = Vec::new();
        for pack in &self.packs {
            for san in &pack.sanitizers {
                if matches_pattern(&san.callee, canonical) {
                    out.extend_from_slice(&san.cleans);
                }
            }
        }
        out
    }
}

/// Matches an exact dotted identifier or `"*.suffix"` / `"suffix"` wildcard pattern.
#[must_use]
pub fn matches_pattern(pattern: &str, actual: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        actual == suffix || actual.ends_with(&format!(".{suffix}"))
    } else {
        actual == pattern
    }
}

/// Parses a `VulnClass` from canonical kebab-case or concise alias strings.
pub(crate) fn parse_vuln_class_str(raw: &str) -> Result<VulnClass, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dom-xss" | "xss" => Ok(VulnClass::DomXss),
        "post-message-origin" | "postmessage-origin" => Ok(VulnClass::PostMessageOrigin),
        "open-redirect" => Ok(VulnClass::OpenRedirect),
        "client-side-path-traversal" | "cspt" => Ok(VulnClass::ClientSidePathTraversal),
        "dom-clobbering" => Ok(VulnClass::DomClobbering),
        "unsafe-trusted-types" => Ok(VulnClass::UnsafeTrustedTypes),
        "command-injection" | "cmdi" => Ok(VulnClass::CommandInjection),
        "code-injection" | "rce" => Ok(VulnClass::CodeInjection),
        "sql-injection" | "sqli" => Ok(VulnClass::SqlInjection),
        "path-traversal" => Ok(VulnClass::PathTraversal),
        "ssrf" => Ok(VulnClass::Ssrf),
        "prototype-pollution" => Ok(VulnClass::PrototypePollution),
        "extension-privilege-escalation" | "ext-privilege-escalation" => {
            Ok(VulnClass::ExtensionPrivilegeEscalation)
        }
        "electron-security" | "electron" => Ok(VulnClass::ElectronSecurity),
        "ssr-state-leak" => Ok(VulnClass::SsrStateLeak),
        "sensitive-storage-leak" => Ok(VulnClass::SensitiveStorageLeak),
        other => Err(format!("unknown vulnerability class '{other}'")),
    }
}

pub(crate) fn vuln_class_slug(class: VulnClass) -> &'static str {
    match class {
        VulnClass::DomXss => "dom-xss",
        VulnClass::PostMessageOrigin => "post-message-origin",
        VulnClass::OpenRedirect => "open-redirect",
        VulnClass::ClientSidePathTraversal => "cspt",
        VulnClass::DomClobbering => "dom-clobbering",
        VulnClass::UnsafeTrustedTypes => "unsafe-trusted-types",
        VulnClass::CommandInjection => "command-injection",
        VulnClass::CodeInjection => "code-injection",
        VulnClass::SqlInjection => "sql-injection",
        VulnClass::PathTraversal => "path-traversal",
        VulnClass::Ssrf => "ssrf",
        VulnClass::PrototypePollution => "prototype-pollution",
        VulnClass::ExtensionPrivilegeEscalation => "ext-privilege-escalation",
        VulnClass::ElectronSecurity => "electron-security",
        VulnClass::SsrStateLeak => "ssr-state-leak",
        VulnClass::SensitiveStorageLeak => "sensitive-storage-leak",
    }
}

impl fmt::Display for PackFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sexp => f.write_str("geist"),
            Self::Json => f.write_str("json"),
        }
    }
}
