//! Tier 2: Pure-static HTML, `<form>`, HTMX, PHP/CGI/ASPX endpoint extractor.

use std::collections::BTreeSet;

use crate::model::{ParamLocation, ParamSpec, Pathway, PathwayReport};
use crate::normalize::{is_sensitive_param, normalize_url};

/// Extracts links, forms (with inputs/file-uploads/CSRF fields), and HTMX attributes from HTML.
#[must_use]
pub fn extract_from_html(html: &str, page_url: &str, source_tag: &str) -> PathwayReport {
    let mut report = PathwayReport::default();
    let default_origin = origin_of(page_url);

    extract_forms(html, default_origin.as_deref(), source_tag, &mut report);
    extract_htmx_and_links(html, default_origin.as_deref(), source_tag, &mut report);
    report
}

fn extract_forms(
    html: &str,
    default_origin: Option<&str>,
    source_tag: &str,
    report: &mut PathwayReport,
) {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;

    while let Some(rel) = lower[cursor..].find("<form") {
        let start = cursor + rel;
        let Some(gt_rel) = lower[start..].find('>') else {
            break;
        };
        let open_tag = &html[start..=(start + gt_rel)];
        let after_open = start + gt_rel + 1;
        let end = lower[after_open..]
            .find("</form>")
            .map_or(html.len(), |c| after_open + c);
        let body = &html[after_open..end];

        let action = attr_value(open_tag, "action").unwrap_or_else(|| "/".to_owned());
        let mut method = attr_value(open_tag, "method")
            .unwrap_or_else(|| "GET".to_owned())
            .to_ascii_uppercase();
        let enctype = attr_value(open_tag, "enctype");

        let initial_method = method.clone();
        let (mut params, mut accepts_upload, mut auth_hint) =
            extract_form_fields(body, &initial_method, source_tag, &mut method);
        if enctype
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("multipart/form-data"))
        {
            accepts_upload = true;
        }
        if let Some(norm) = normalize_url(&action, default_origin, source_tag) {
            let mut sensitive = BTreeSet::new();
            for p in norm
                .path_params
                .iter()
                .chain(&norm.query_params)
                .chain(&params)
            {
                if is_sensitive_param(&p.name) {
                    sensitive.insert(p.name.clone());
                }
            }
            let mut all_params = norm.path_params;
            all_params.extend(norm.query_params);
            all_params.append(&mut params);
            if auth_hint.is_none()
                && all_params
                    .iter()
                    .any(|p| p.name.to_ascii_lowercase().contains("csrf"))
            {
                auth_hint = Some("csrf_form_field".to_owned());
            }

            report.merge_pathway(Pathway {
                origin: norm.origin,
                protocol: norm.protocol,
                method,
                path_template: norm.path_template,
                operation: norm.operation_hint,
                params: all_params,
                response_fields: BTreeSet::new(),
                content_type: enctype,
                auth_hint,
                with_credentials: true,
                accepts_upload,
                guard_hints: BTreeSet::new(),
                examples: BTreeSet::from([action]),
                sources: BTreeSet::from([source_tag.to_owned()]),
                sensitive_params: sensitive,
            });
        }
        cursor = (end + 7).min(html.len());
    }
}

fn extract_form_fields(
    body: &str,
    initial_method: &str,
    source_tag: &str,
    method_out: &mut String,
) -> (Vec<ParamSpec>, bool, Option<String>) {
    let lower = body.to_ascii_lowercase();
    let mut params = Vec::new();
    let mut accepts_upload = false;
    let mut auth_hint = None;
    let loc = if initial_method == "GET" {
        ParamLocation::Query
    } else {
        ParamLocation::Body
    };

    for tag_name in ["<input", "<select", "<textarea"] {
        let mut cur = 0usize;
        while let Some(rel) = lower[cur..].find(tag_name) {
            let start = cur + rel;
            let Some(gt_rel) = lower[start..].find('>') else {
                break;
            };
            let tag = &body[start..=(start + gt_rel)];
            if let Some(name) = attr_value(tag, "name") {
                let ftype = attr_value(tag, "type").unwrap_or_else(|| "string".to_owned());
                let val = attr_value(tag, "value");
                let is_file = ftype.eq_ignore_ascii_case("file");
                if is_file {
                    accepts_upload = true;
                }
                // Rails / Laravel / PHP `_method=DELETE|PUT|PATCH` override!
                if name == "_method"
                    && let Some(override_method) = &val
                {
                    *method_out = override_method.to_ascii_uppercase();
                }
                if name.to_ascii_lowercase().contains("csrf") || name == "_token" {
                    auth_hint = Some(format!("csrf:{name}"));
                }
                params.push(ParamSpec {
                    name,
                    location: loc,
                    inferred_type: ftype.to_ascii_lowercase(),
                    required: tag.to_ascii_lowercase().contains(" required"),
                    is_file_upload: is_file,
                    sample_values: val.into_iter().filter(|v| !v.is_empty()).collect(),
                    sources: BTreeSet::from([source_tag.to_owned()]),
                });
            }
            cur = start + gt_rel + 1;
        }
    }
    (params, accepts_upload, auth_hint)
}

fn extract_htmx_and_links(
    html: &str,
    default_origin: Option<&str>,
    source_tag: &str,
    report: &mut PathwayReport,
) {
    const ATTRS: &[(&str, &str)] = &[
        ("hx-get", "GET"),
        ("hx-post", "POST"),
        ("hx-put", "PUT"),
        ("hx-patch", "PATCH"),
        ("hx-delete", "DELETE"),
        ("href", "GET"),
        ("src", "GET"),
    ];
    let lower = html.to_ascii_lowercase();
    let mut cur = 0usize;
    while let Some(lt_rel) = lower[cur..].find('<') {
        let start = cur + lt_rel;
        let Some(gt_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..=(start + gt_rel)];
        for &(attr, method) in ATTRS {
            if let Some(raw_url) = attr_value(tag, attr)
                && !raw_url.starts_with('#')
                && !std::path::Path::new(&raw_url).extension().is_some_and(|e| {
                    e.eq_ignore_ascii_case("css")
                        || e.eq_ignore_ascii_case("png")
                        || e.eq_ignore_ascii_case("svg")
                })
                && let Some(norm) = normalize_url(&raw_url, default_origin, source_tag)
            {
                let mut sensitive = BTreeSet::new();
                for p in norm.path_params.iter().chain(&norm.query_params) {
                    if is_sensitive_param(&p.name) {
                        sensitive.insert(p.name.clone());
                    }
                }
                let mut params = norm.path_params;
                params.extend(norm.query_params);
                report.merge_pathway(Pathway {
                    origin: norm.origin,
                    protocol: norm.protocol,
                    method: method.to_owned(),
                    path_template: norm.path_template,
                    operation: norm.operation_hint,
                    params,
                    response_fields: BTreeSet::new(),
                    content_type: None,
                    auth_hint: None,
                    with_credentials: false,
                    accepts_upload: false,
                    guard_hints: BTreeSet::new(),
                    examples: BTreeSet::from([raw_url]),
                    sources: BTreeSet::from([format!("{source_tag}:{attr}")]),
                    sensitive_params: sensitive,
                });
            }
        }
        cur = start + gt_rel + 1;
    }
}

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    (!authority.is_empty()).then(|| {
        format!(
            "{}://{}",
            scheme.to_ascii_lowercase(),
            authority.to_ascii_lowercase()
        )
    })
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{name}=");
    let pos = lower.find(&needle)?;
    if pos > 0 && !lower.as_bytes()[pos - 1].is_ascii_whitespace() {
        return None;
    }
    let rest = tag[pos + needle.len()..].trim_start();
    if let Some(after) = rest.strip_prefix('"') {
        let end = after.find('"')?;
        return Some(after[..end].trim().to_owned());
    }
    if let Some(after) = rest.strip_prefix('\'') {
        let end = after.find('\'')?;
        return Some(after[..end].trim().to_owned());
    }
    let end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '>')
        .unwrap_or(rest.len());
    let val = rest[..end].trim();
    (!val.is_empty()).then(|| val.to_owned())
}
