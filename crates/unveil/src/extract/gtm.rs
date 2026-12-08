//! Static Google Tag Manager (`gtm.js`) container extractor.
//!
//! Parses `var data = { "resource": { "macros": [...], "tags": [...],
//! "predicates": [...], "rules": [...] } }` AST containers to extract Custom
//! JavaScript macros (`vtp_javascript`) and Custom HTML tag scripts (`vtp_html`).

use std::path::Path;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use serde::Serialize;

use crate::extract::html::extract_from_html;
use crate::util::{static_key, strip_parens};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GtmMacro {
    pub name: String,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GtmTag {
    pub name: String,
    pub scripts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GtmContainer {
    pub macros: Vec<GtmMacro>,
    pub tags: Vec<GtmTag>,
    pub predicate_count: usize,
    pub rule_count: usize,
}

/// Scans `source` for a GTM `resource` container object and extracts Custom JS
/// macros, Custom HTML tag scripts, and predicate/rule counts.
#[must_use]
pub fn extract_gtm_container(source: &str) -> Option<GtmContainer> {
    if !source.contains("resource") || (!source.contains("macros") && !source.contains("tags")) {
        return None;
    }
    let analyzed = prism::analyze_file(Path::new("gtm.js"), source, |unit| {
        let mut scan = GtmScan { container: None };
        scan.visit_program(unit.program);
        scan.container
    });
    if analyzed.fatal_error {
        return None;
    }
    analyzed.value
}

struct GtmScan {
    container: Option<GtmContainer>,
}

impl<'a> Visit<'a> for GtmScan {
    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        if self.container.is_some() {
            return;
        }
        let mut resource_obj: Option<&ObjectExpression<'_>> = None;
        for p in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(prop) = p else {
                continue;
            };
            if static_key(&prop.key).as_deref() == Some("resource")
                && let Expression::ObjectExpression(res) = strip_parens(&prop.value)
            {
                resource_obj = Some(res);
                break;
            }
        }
        if let Some(res) = resource_obj
            && let Some(parsed) = parse_resource_object(res)
        {
            self.container = Some(parsed);
            return;
        }
        walk::walk_object_expression(self, obj);
    }
}

fn parse_resource_object(res: &ObjectExpression<'_>) -> Option<GtmContainer> {
    let mut macros_arr = None;
    let mut tags_arr = None;
    let mut predicate_count = 0usize;
    let mut rule_count = 0usize;
    let mut saw_marker = false;

    for p in &res.properties {
        let ObjectPropertyKind::ObjectProperty(prop) = p else {
            continue;
        };
        let Some(key) = static_key(&prop.key) else {
            continue;
        };
        if let Expression::ArrayExpression(arr) = strip_parens(&prop.value) {
            match key.as_str() {
                "macros" => {
                    macros_arr = Some(arr);
                    saw_marker = true;
                }
                "tags" => {
                    tags_arr = Some(arr);
                    saw_marker = true;
                }
                "predicates" => {
                    predicate_count = arr.elements.len();
                    saw_marker = true;
                }
                "rules" => {
                    rule_count = arr.elements.len();
                    saw_marker = true;
                }
                _ => {}
            }
        }
    }
    if !saw_marker {
        return None;
    }

    let mut macros = Vec::new();
    if let Some(arr) = macros_arr {
        for (idx, el) in arr.elements.iter().enumerate() {
            let Some(Expression::ObjectExpression(item)) = el.as_expression().map(strip_parens)
            else {
                continue;
            };
            if let Some(code) = find_string_prop(item, "vtp_javascript") {
                let name = find_string_prop(item, "function")
                    .or_else(|| find_string_prop(item, "name"))
                    .unwrap_or_else(|| format!("macro_{idx}"));
                macros.push(GtmMacro { name, code });
            }
        }
    }

    let mut tags = Vec::new();
    if let Some(arr) = tags_arr {
        for (idx, el) in arr.elements.iter().enumerate() {
            let Some(Expression::ObjectExpression(item)) = el.as_expression().map(strip_parens)
            else {
                continue;
            };
            let mut scripts = Vec::new();
            if let Some(html) = find_string_prop(item, "vtp_html") {
                for extracted in extract_from_html(&html) {
                    scripts.push(extracted.code);
                }
            }
            if let Some(js) = find_string_prop(item, "vtp_javascript") {
                scripts.push(js);
            }
            if !scripts.is_empty() {
                let name = find_string_prop(item, "function")
                    .or_else(|| find_string_prop(item, "name"))
                    .unwrap_or_else(|| format!("tag_{idx}"));
                tags.push(GtmTag { name, scripts });
            }
        }
    }

    Some(GtmContainer {
        macros,
        tags,
        predicate_count,
        rule_count,
    })
}

fn find_string_prop(obj: &ObjectExpression<'_>, wanted: &str) -> Option<String> {
    for p in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(prop) = p else {
            continue;
        };
        if static_key(&prop.key).as_deref() == Some(wanted)
            && let Expression::StringLiteral(s) = strip_parens(&prop.value)
        {
            return s.value.as_str().map(ToOwned::to_owned);
        }
    }
    None
}
