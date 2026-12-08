//! Static extractor for inline `data:text/javascript` / `data:application/javascript`
//! URI payloads and `Blob` / inline worker scripts.
//!
//! Decodes embedded JavaScript payloads statically in pure Rust, recursively runs
//! the deobfuscation pipeline on each extracted payload, and emits recovered
//! scripts under `embedded/script_N.js` plus `embedded/summary.json`.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use serde::Serialize;

const MAX_DATA_URI_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedScript {
    pub index: usize,
    pub source_module: String,
    pub encoding: String,
    pub bytes_raw: usize,
    pub bytes_recovered: usize,
    pub path: String,
    #[serde(skip)]
    pub code: String,
}

/// Scans `module_code` for inline `data:` JavaScript URIs and `Blob` / worker
/// payloads, decodes them, and runs static deobfuscation on each valid script.
pub fn extract_from_module(
    module_path: &str,
    module_code: &str,
    options: &crate::Options,
    next_index: &mut usize,
) -> Vec<EmbeddedScript> {
    if !module_code.contains("data:text/javascript")
        && !module_code.contains("data:application/javascript")
        && !module_code.contains("data:application/gzip")
        && !module_code.contains("data:application/octet-stream")
        && !module_code.contains("H4sI")
        && !module_code.contains("new Blob")
        && !module_code.contains("self.onmessage")
        && !module_code.contains("self.onconnect")
    {
        return Vec::new();
    }

    let mut raw_scripts: Vec<(String, String)> = Vec::new();
    let _ = prism::analyze_file(Path::new("data_uri_scan.js"), module_code, |unit| {
        let mut scan = DataUriScan {
            found: &mut raw_scripts,
            string_vars: BTreeMap::new(),
            member_strings: BTreeMap::new(),
            has_worker: module_code.contains("Worker")
                || module_code.contains("createObjectURL")
                || module_code.contains("new Blob"),
        };
        scan.visit_program(unit.program);
    });

    let mut seen_payloads: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (encoding, decoded) in raw_scripts {
        if decoded.is_empty() || decoded.len() > MAX_DATA_URI_BYTES {
            continue;
        }
        if !seen_payloads.insert(decoded.clone()) {
            continue;
        }
        let check = prism::analyze_file(Path::new("embedded.js"), &decoded, |_| ());
        if check.fatal_error {
            continue;
        }
        let outcome = crate::transform::run_with_profiles(
            &decoded,
            options.fold,
            options.prune,
            options.pretty,
            options.profiles,
        );
        let index = *next_index;
        *next_index += 1;
        let path = format!("embedded/script_{index}.js");
        out.push(EmbeddedScript {
            index,
            source_module: module_path.to_owned(),
            encoding,
            bytes_raw: decoded.len(),
            bytes_recovered: outcome.code.len(),
            path,
            code: outcome.code,
        });
    }
    out
}

struct DataUriScan<'b> {
    found: &'b mut Vec<(String, String)>,
    string_vars: BTreeMap<String, String>,
    member_strings: BTreeMap<(String, String), String>,
    has_worker: bool,
}

impl<'a> Visit<'a> for DataUriScan<'_> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &decl.id
            && let Some(Expression::StringLiteral(lit)) = &decl.init
            && let Some(s) = lit.value.as_str()
        {
            self.string_vars
                .insert(id.name.as_str().to_owned(), s.to_owned());
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if let Expression::StringLiteral(lit) = crate::util::strip_parens(&assign.right)
            && let Some(s) = lit.value.as_str()
        {
            match &assign.left {
                AssignmentTarget::AssignmentTargetIdentifier(id) => {
                    self.string_vars
                        .insert(id.name.as_str().to_owned(), s.to_owned());
                }
                AssignmentTarget::ComputedMemberExpression(m) => {
                    if let Expression::Identifier(obj) = crate::util::strip_parens(&m.object)
                        && let Some(key) = crate::util::static_member_key(&m.expression)
                    {
                        self.member_strings
                            .insert((obj.name.as_str().to_owned(), key), s.to_owned());
                    }
                }
                AssignmentTarget::StaticMemberExpression(m) => {
                    if let Expression::Identifier(obj) = crate::util::strip_parens(&m.object) {
                        self.member_strings.insert(
                            (
                                obj.name.as_str().to_owned(),
                                m.property.name.as_str().to_owned(),
                            ),
                            s.to_owned(),
                        );
                    }
                }
                _ => {}
            }
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &expr.callee
            && id.name.as_str() == "Blob"
            && let Some(Expression::ArrayExpression(arr)) =
                expr.arguments.first().and_then(Argument::as_expression)
        {
            let mut parts = Vec::new();
            let mut all_str = !arr.elements.is_empty();
            for elem in &arr.elements {
                match elem.as_expression().map(crate::util::strip_parens) {
                    Some(Expression::StringLiteral(lit)) => {
                        if let Some(s) = lit.value.as_str() {
                            parts.push(s.to_owned());
                        } else {
                            all_str = false;
                            break;
                        }
                    }
                    Some(Expression::Identifier(var_id)) => {
                        if let Some(val) = self.string_vars.get(var_id.name.as_str()) {
                            parts.push(val.clone());
                        } else {
                            all_str = false;
                            break;
                        }
                    }
                    Some(Expression::ComputedMemberExpression(m)) => {
                        if let Expression::Identifier(obj) = crate::util::strip_parens(&m.object)
                            && let Some(key) = crate::util::static_member_key(&m.expression)
                            && let Some(val) = self
                                .member_strings
                                .get(&(obj.name.as_str().to_owned(), key))
                        {
                            parts.push(val.clone());
                        } else {
                            all_str = false;
                            break;
                        }
                    }
                    Some(Expression::StaticMemberExpression(m)) => {
                        if let Expression::Identifier(obj) = crate::util::strip_parens(&m.object)
                            && let Some(val) = self.member_strings.get(&(
                                obj.name.as_str().to_owned(),
                                m.property.name.as_str().to_owned(),
                            ))
                        {
                            parts.push(val.clone());
                        } else {
                            all_str = false;
                            break;
                        }
                    }
                    _ => {
                        all_str = false;
                        break;
                    }
                }
            }
            if all_str {
                let is_js_type = expr
                    .arguments
                    .get(1)
                    .and_then(Argument::as_expression)
                    .and_then(|e| match e {
                        Expression::ObjectExpression(obj) => obj.properties.iter().find_map(|p| {
                            if let ObjectPropertyKind::ObjectProperty(prop) = p
                                && crate::util::static_key(&prop.key).as_deref() == Some("type")
                                && let Expression::StringLiteral(t) = &prop.value
                            {
                                t.value
                                    .as_str()
                                    .map(|s| s.to_ascii_lowercase().contains("javascript"))
                            } else {
                                None
                            }
                        }),
                        _ => None,
                    })
                    .unwrap_or(false);
                let joined = parts.concat();
                let looks_like_worker = joined.contains("onmessage")
                    || joined.contains("onconnect")
                    || joined.contains("postMessage")
                    || joined.contains("importScripts");
                if (is_js_type || (self.has_worker && looks_like_worker))
                    && !joined.trim().is_empty()
                {
                    let label = if self.has_worker || looks_like_worker {
                        "blob-worker"
                    } else {
                        "blob-js"
                    };
                    self.found.push((label.to_owned(), joined));
                }
            }
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        let Some(s) = lit.value.as_str() else {
            return;
        };
        if let Some((enc, decoded)) = parse_js_data_uri(s) {
            self.found.push((enc.to_owned(), decoded));
        } else if self.has_worker
            && s.len() >= 40
            && (s.contains("self.onmessage=")
                || s.contains("self.onmessage =")
                || s.contains("self.onconnect=")
                || s.contains("self.onconnect ="))
        {
            self.found.push(("blob-worker".to_owned(), s.to_owned()));
        }
    }
}

fn parse_js_data_uri(uri: &str) -> Option<(&'static str, String)> {
    // 1. Explicit `data:` URI (text/javascript, application/javascript, gzip, octet-stream)
    if let Some(rest) = uri
        .strip_prefix("data:text/javascript")
        .or_else(|| uri.strip_prefix("data:application/javascript"))
    {
        let (meta, body) = rest.split_once(',')?;
        if meta.to_ascii_lowercase().contains(";base64") {
            let bytes = crate::util::base64_decode_bytes(body)?;
            if let Some((comp, inflated)) =
                super::inflate::decompress_auto(&bytes, MAX_DATA_URI_BYTES)
            {
                let text = String::from_utf8(inflated).ok()?;
                let label = if comp == "gzip" {
                    "base64+gzip"
                } else {
                    "base64+zlib"
                };
                return Some((label, text));
            }
            return Some(("base64", String::from_utf8(bytes).ok()?));
        }
        return Some(("percent", percent_decode(body)?));
    }
    if let Some(rest) = uri
        .strip_prefix("data:application/gzip")
        .or_else(|| uri.strip_prefix("data:application/octet-stream"))
    {
        let (meta, body) = rest.split_once(',')?;
        if meta.to_ascii_lowercase().contains(";base64") {
            let bytes = crate::util::base64_decode_bytes(body)?;
            let (comp, inflated) = super::inflate::decompress_auto(&bytes, MAX_DATA_URI_BYTES)?;
            let text = String::from_utf8(inflated).ok()?;
            let label = if comp == "gzip" {
                "base64+gzip"
            } else {
                "base64+zlib"
            };
            return Some((label, text));
        }
        return None;
    }
    // 2. Standalone base64-encoded gzip blob (`H4sI...` = 0x1F 0x8B 0x08 header),
    //    commonly passed to `pako.inflate(atob("H4sI..."))` or `DecompressionStream`.
    if uri.starts_with("H4sI") && uri.len() >= 32 && uri.len() <= MAX_DATA_URI_BYTES {
        let bytes = crate::util::base64_decode_bytes(uri)?;
        let inflated = super::inflate::inflate_gzip(&bytes, MAX_DATA_URI_BYTES).ok()?;
        let text = String::from_utf8(inflated).ok()?;
        if text.contains('(') || text.contains('=') || text.contains("function") {
            return Some(("base64+gzip", text));
        }
    }
    None
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
