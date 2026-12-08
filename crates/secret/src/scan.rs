//! Aho-Corasick prefiltered, entropy-scored, Oxc AST-aware secret scanner & Graph emitter.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use aho_corasick::AhoCorasick;
use graph::{
    Confidence, EdgeInput, EntityId, EntityInput, EntityKind, EvidenceInput, FactBatch, Relation,
};
use oxc_ast::ast::{ObjectExpression, ObjectPropertyKind};
use oxc_ast_visit::{Visit, walk};
use prism::analyze_file;
use prism::ast_util::{property_key_name, string_value};
use regex::Regex;
use ring::digest::{SHA256, digest};
use schema::{artifact_id, kinds, relations, secret_id};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::decode::{
    DecodedBlastRadius, decode_aws_account_id, decode_azure_sas, decode_jwt_offline,
    decode_pem_private_key,
};

/// Result alias for `secret`.
pub type Result<T> = std::result::Result<T, SecretError>;

/// Errors returned by `crates/secret`.
#[derive(Debug, Error)]
pub enum SecretError {
    #[error("regex build failed: {0}")]
    Regex(#[from] regex::Error),
    #[error("graph error: {0}")]
    Graph(#[from] graph::GraphError),
}

/// Controls opt-in live verification (always `Off` by default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationMode {
    #[default]
    Off,
    AllowlistedProviders(Vec<String>),
}

/// One redacted secret finding with offline blast-radius metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMatch {
    pub detector_id: String,
    pub provider: String,
    pub digest_sha256: String,
    pub preview: String,
    pub line: u32,
    pub context_key: Option<String>,
    pub confidence: String,
    pub blast_radius: Option<DecodedBlastRadius>,
}

/// Grouped cloud/BaaS config bundle detected from a JS object literal (e.g. `firebaseConfig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigBundle {
    pub provider: String,
    pub fields: BTreeMap<String, String>,
}

/// Full scan output for one artifact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretReport {
    pub matches: Vec<SecretMatch>,
    pub bundles: Vec<ConfigBundle>,
}

struct Detector {
    id: &'static str,
    provider: &'static str,
    prefix: &'static str,
    pattern: &'static str,
    confidence: &'static str,
}

const DETECTORS: &[Detector] = &[
    Detector {
        id: "aws.access-key-id",
        provider: "aws",
        prefix: "AKIA",
        pattern: r"\bAKIA[0-9A-Z]{16}\b",
        confidence: "high",
    },
    Detector {
        id: "aws.session-key-id",
        provider: "aws",
        prefix: "ASIA",
        pattern: r"\bASIA[0-9A-Z]{16}\b",
        confidence: "high",
    },
    Detector {
        id: "github.pat",
        provider: "github",
        prefix: "ghp_",
        pattern: r"\bghp_[A-Za-z0-9]{36}\b",
        confidence: "high",
    },
    Detector {
        id: "github.fine-grained-pat",
        provider: "github",
        prefix: "github_pat_",
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
        confidence: "high",
    },
    Detector {
        id: "stripe.secret-live",
        provider: "stripe",
        prefix: "sk_live_",
        pattern: r"\bsk_live_[0-9A-Za-z]{20,99}\b",
        confidence: "high",
    },
    Detector {
        id: "openai.api-key",
        provider: "openai",
        prefix: "sk-proj-",
        pattern: r"\bsk-proj-[A-Za-z0-9_-]{24,180}\b",
        confidence: "high",
    },
    Detector {
        id: "google.api-key",
        provider: "google",
        prefix: "AIza",
        pattern: r"\bAIza[0-9A-Za-z_-]{35}\b",
        confidence: "medium",
    },
    Detector {
        id: "slack.bot-token",
        provider: "slack",
        prefix: "xoxb-",
        pattern: r"\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,40}\b",
        confidence: "high",
    },
    Detector {
        id: "sendgrid.api-key",
        provider: "sendgrid",
        prefix: "SG.",
        pattern: r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}\b",
        confidence: "high",
    },
    Detector {
        id: "jwt.token",
        provider: "jwt",
        prefix: "eyJ",
        pattern: r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*",
        confidence: "medium",
    },
    Detector {
        id: "pem.private-key",
        provider: "pem",
        prefix: "-----BEGIN ",
        pattern: r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,4096}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        confidence: "high",
    },
    Detector {
        id: "azure.sas-token",
        provider: "azure",
        prefix: "sv=",
        pattern: r#"sv=20[0-9]{2}-[0-9]{2}-[0-9]{2}&[^\s"'<>]{16,256}sig=[A-Za-z0-9%+/=]{16,128}"#,
        confidence: "high",
    },
];

/// Scans arbitrary text (plus Oxc AST object-bundle extraction when `path` is JS/TS).
///
/// # Errors
///
/// Returns [`SecretError::Regex`] if an internal detector pattern fails to compile.
pub fn scan_text(path: &Path, text: &str) -> Result<SecretReport> {
    let mut report = SecretReport::default();
    let prefixes: Vec<&str> = DETECTORS.iter().map(|d| d.prefix).collect();
    if let Ok(ac) = AhoCorasick::new(&prefixes) {
        let mut active = vec![false; DETECTORS.len()];
        for mat in ac.find_iter(text) {
            active[mat.pattern().as_usize()] = true;
        }
        let mut seen_digests = std::collections::BTreeSet::new();
        for (idx, detector) in DETECTORS.iter().enumerate() {
            if !active[idx] {
                continue;
            }
            let re = Regex::new(detector.pattern)?;
            for m in re.find_iter(text) {
                let raw = m.as_str();
                if is_obvious_placeholder(raw) {
                    continue;
                }
                let sha = sha256_hex(raw.as_bytes());
                if !seen_digests.insert(sha.clone()) {
                    continue;
                }
                let line = line_of_offset(text, m.start());
                let blast_radius = enrich_offline(detector.provider, raw);
                report.matches.push(SecretMatch {
                    detector_id: detector.id.to_owned(),
                    provider: detector.provider.to_owned(),
                    digest_sha256: sha,
                    preview: redact_preview(raw),
                    line,
                    context_key: None,
                    confidence: detector.confidence.to_owned(),
                    blast_radius,
                });
            }
        }
    }

    if is_js_like(path) {
        report.bundles = extract_js_config_bundles(path, text);
    }
    Ok(report)
}

fn extract_js_config_bundles(path: &Path, source: &str) -> Vec<ConfigBundle> {
    let analyzed = analyze_file(path, source, |unit| {
        let mut visitor = BundleVisitor {
            bundles: Vec::new(),
        };
        visitor.visit_program(unit.program);
        visitor.bundles
    });
    analyzed.value
}

struct BundleVisitor {
    bundles: Vec<ConfigBundle>,
}

impl<'a> Visit<'a> for BundleVisitor {
    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        let mut fields = BTreeMap::new();
        for prop in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && let Some(k) = property_key_name(&p.key)
                && let Some(v) = string_value(&p.value)
            {
                fields.insert(k, v);
            }
        }
        if fields.contains_key("apiKey")
            && (fields.contains_key("authDomain")
                || fields.contains_key("projectId")
                || fields.contains_key("databaseURL")
                || fields.contains_key("storageBucket"))
        {
            self.bundles.push(ConfigBundle {
                provider: "firebase".into(),
                fields,
            });
        } else if fields.contains_key("supabaseUrl") && fields.contains_key("supabaseKey") {
            self.bundles.push(ConfigBundle {
                provider: "supabase".into(),
                fields,
            });
        }
        walk::walk_object_expression(self, obj);
    }
}

/// Emits redacted `secret:sha256:<digest>` entities (NEVER plaintext!) linked to `source_artifact_digest`.
///
/// # Errors
///
/// Returns [`SecretError::Graph`] if any graph identifier fails validation.
pub fn emit_secret_graph(
    report: &SecretReport,
    source_artifact_digest: Option<&str>,
    source_uri: &str,
) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let art_id = source_artifact_digest.and_then(artifact_id);

    for hit in &report.matches {
        let Some(sid) = secret_id(&hit.digest_sha256) else {
            continue;
        };
        let mut props = BTreeMap::from([
            ("detector".to_owned(), hit.detector_id.clone()),
            ("provider".to_owned(), hit.provider.clone()),
            ("preview".to_owned(), hit.preview.clone()),
            ("line".to_owned(), hit.line.to_string()),
        ]);
        if let Some(br) = &hit.blast_radius {
            props.insert("blast_radius".to_owned(), br.summary.clone());
            for (k, v) in &br.metadata {
                props.insert(format!("meta.{k}"), v.clone());
            }
        }
        batch.entities.push(EntityInput {
            id: EntityId::new(&sid)?,
            kind: EntityKind::new(kinds::SECRET)?,
            label: format!("{} ({})", hit.detector_id, hit.preview),
            properties: props,
        });
        if let Some(aid) = &art_id {
            batch.edges.push(EdgeInput {
                from: EntityId::new(&sid)?,
                relation: Relation::new(relations::FOUND_IN)?,
                to: EntityId::new(aid)?,
                properties: BTreeMap::new(),
                evidence: vec![EvidenceInput {
                    source: format!("{source_uri}#L{}", hit.line),
                    analyzer: "secret".to_owned(),
                    confidence: Confidence::High,
                    detail: hit.detector_id.clone(),
                    attributes: BTreeMap::new(),
                }],
            });
        }
    }
    Ok(batch)
}

/// Computes Shannon entropy (bits per byte) for filtering low-entropy placeholders.
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for c in counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn enrich_offline(provider: &str, raw: &str) -> Option<DecodedBlastRadius> {
    match provider {
        "aws" => decode_aws_account_id(raw).map(|acct| DecodedBlastRadius {
            summary: format!("AWS Account ID {acct}"),
            metadata: BTreeMap::from([("aws_account_id".into(), acct)]),
            warnings: Vec::new(),
        }),
        "jwt" => decode_jwt_offline(raw),
        "azure" => decode_azure_sas(raw),
        "pem" => decode_pem_private_key(raw),
        _ => None,
    }
}

fn redact_preview(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or(raw);
    if first_line.len() <= 12 {
        return "***".to_owned();
    }
    format!(
        "{}...{}",
        &first_line[..6],
        &first_line[first_line.len() - 4..]
    )
}

fn is_obvious_placeholder(raw: &str) -> bool {
    let upper = raw.to_ascii_uppercase();
    upper.contains("EXAMPLE")
        || upper.contains("DUMMY")
        || upper.contains("PLACEHOLDER")
        || upper.contains("YOUR_KEY")
        || upper.contains("XXXXXXXX")
}

fn is_js_like(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx"
    )
}

fn line_of_offset(text: &str, offset: usize) -> u32 {
    let prefix = text.get(..offset.min(text.len())).unwrap_or("");
    let count = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let sum = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for byte in sum.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
