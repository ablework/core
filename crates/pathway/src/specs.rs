//! Tier 3: `OpenAPI` 3 / Swagger 2, GraphQL SDL/Introspection, SOAP WSDL, `robots.txt`, `sitemap.xml`, and HAR 1.2 parsers.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::model::{ParamLocation, ParamSpec, Pathway, PathwayReport, Protocol, Result};
use crate::normalize::{is_sensitive_param, normalize_url};

/// Parses an `OpenAPI` 3.x or Swagger 2.0 JSON document into canonical [`Pathway`] contracts.
///
/// # Errors
///
/// Returns [`crate::PathwayError::Json`] if `raw_json` is invalid JSON.
pub fn parse_openapi_json(raw_json: &[u8], default_origin: Option<&str>) -> Result<PathwayReport> {
    const METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];
    let doc: Value = serde_json::from_slice(raw_json)?;
    let mut report = PathwayReport::default();
    let origin = doc
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("url"))
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .map(str::to_owned)
        .or_else(|| default_origin.map(str::to_owned));

    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Ok(report);
    };

    for (raw_path, item) in paths {
        let Some(item_obj) = item.as_object() else {
            continue;
        };
        for &m in METHODS {
            let Some(op) = item_obj.get(m).and_then(Value::as_object) else {
                continue;
            };
            let Some(norm) = normalize_url(raw_path, origin.as_deref(), "openapi") else {
                continue;
            };
            let mut params = norm.path_params;
            collect_openapi_params(op.get("parameters"), &mut params);
            let (body_params, content_type, accepts_upload) =
                collect_openapi_body(op.get("requestBody"));
            params.extend(body_params);
            let response_fields = collect_openapi_response_fields(op.get("responses"));
            let mut sensitive = BTreeSet::new();
            for p in &params {
                if is_sensitive_param(&p.name) {
                    sensitive.insert(p.name.clone());
                }
            }
            let auth_hint = op
                .get("security")
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty())
                .map(|_| "openapi_security".to_owned());

            report.merge_pathway(Pathway {
                origin: norm.origin,
                protocol: Protocol::Http,
                method: m.to_ascii_uppercase(),
                path_template: norm.path_template,
                operation: op
                    .get("operationId")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                params,
                response_fields,
                content_type,
                auth_hint,
                with_credentials: false,
                accepts_upload,
                guard_hints: BTreeSet::new(),
                examples: BTreeSet::from([raw_path.clone()]),
                sources: BTreeSet::from(["openapi".to_owned()]),
                sensitive_params: sensitive,
            });
        }
    }
    Ok(report)
}

fn collect_openapi_params(val: Option<&Value>, out: &mut Vec<ParamSpec>) {
    let Some(arr) = val.and_then(Value::as_array) else {
        return;
    };
    for p in arr {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let loc = match p.get("in").and_then(Value::as_str) {
            Some("path") => ParamLocation::Path,
            Some("header") => ParamLocation::Header,
            Some("cookie") => ParamLocation::Cookie,
            _ => ParamLocation::Query,
        };
        let ty = p
            .get("schema")
            .and_then(|s| s.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("string");
        out.push(ParamSpec {
            name: name.to_owned(),
            location: loc,
            inferred_type: ty.to_owned(),
            required: p.get("required").and_then(Value::as_bool).unwrap_or(false),
            is_file_upload: false,
            sample_values: Vec::new(),
            sources: BTreeSet::from(["openapi".to_owned()]),
        });
    }
}

fn collect_openapi_body(val: Option<&Value>) -> (Vec<ParamSpec>, Option<String>, bool) {
    let mut params = Vec::new();
    let Some(content) = val
        .and_then(|b| b.get("content"))
        .and_then(Value::as_object)
    else {
        return (params, None, false);
    };
    let ct = content.keys().next().cloned();
    let mut upload = false;
    for (mime, media) in content {
        if mime.contains("multipart/form-data") {
            upload = true;
        }
        if let Some(props) = media
            .get("schema")
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object)
        {
            for (k, v) in props {
                let ty = v.get("type").and_then(Value::as_str).unwrap_or("string");
                let is_file = v.get("format").and_then(Value::as_str) == Some("binary");
                upload |= is_file;
                params.push(ParamSpec {
                    name: k.clone(),
                    location: ParamLocation::Body,
                    inferred_type: ty.to_owned(),
                    required: false,
                    is_file_upload: is_file,
                    sample_values: Vec::new(),
                    sources: BTreeSet::from(["openapi".to_owned()]),
                });
            }
        }
    }
    (params, ct, upload)
}

fn collect_openapi_response_fields(val: Option<&Value>) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    let Some(resps) = val.and_then(Value::as_object) else {
        return fields;
    };
    for resp in resps.values() {
        let Some(content) = resp.get("content").and_then(Value::as_object) else {
            continue;
        };
        for media in content.values() {
            if let Some(props) = media
                .get("schema")
                .and_then(|s| s.get("properties"))
                .and_then(Value::as_object)
            {
                fields.extend(props.keys().cloned());
            }
        }
    }
    fields
}

/// Parses a GraphQL introspection JSON response (`{"data":{"__schema":...}}`) into GraphQL [`Pathway`]s.
///
/// # Errors
///
/// Returns [`crate::PathwayError::Json`] if invalid JSON.
pub fn parse_graphql_introspection(raw_json: &[u8], endpoint_url: &str) -> Result<PathwayReport> {
    let doc: Value = serde_json::from_slice(raw_json)?;
    let mut report = PathwayReport::default();
    let schema = doc
        .get("data")
        .and_then(|d| d.get("__schema"))
        .or_else(|| doc.get("__schema"));
    let Some(schema) = schema else {
        return Ok(report);
    };
    let Some(norm) = normalize_url(endpoint_url, None, "graphql_introspection") else {
        return Ok(report);
    };
    let query_name = schema
        .get("queryType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);
    let mutation_name = schema
        .get("mutationType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);
    let sub_name = schema
        .get("subscriptionType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);

    let Some(types) = schema.get("types").and_then(Value::as_array) else {
        return Ok(report);
    };
    for ty in types {
        let Some(tname) = ty.get("name").and_then(Value::as_str) else {
            continue;
        };
        let op_kind = if Some(tname) == query_name {
            "query"
        } else if Some(tname) == mutation_name {
            "mutation"
        } else if Some(tname) == sub_name {
            "subscription"
        } else {
            continue;
        };
        let Some(fields) = ty.get("fields").and_then(Value::as_array) else {
            continue;
        };
        for field in fields {
            let Some(fname) = field.get("name").and_then(Value::as_str) else {
                continue;
            };
            let mut params = Vec::new();
            if let Some(args) = field.get("args").and_then(Value::as_array) {
                for arg in args {
                    if let Some(aname) = arg.get("name").and_then(Value::as_str) {
                        params.push(ParamSpec {
                            name: aname.to_owned(),
                            location: ParamLocation::Body,
                            inferred_type: "graphql_arg".to_owned(),
                            required: false,
                            is_file_upload: false,
                            sample_values: Vec::new(),
                            sources: BTreeSet::from(["graphql_introspection".to_owned()]),
                        });
                    }
                }
            }
            report.merge_pathway(Pathway {
                origin: norm.origin.clone(),
                protocol: Protocol::Graphql,
                method: "POST".to_owned(),
                path_template: norm.path_template.clone(),
                operation: Some(format!("{op_kind}:{fname}")),
                params,
                response_fields: BTreeSet::new(),
                content_type: Some("application/json".to_owned()),
                auth_hint: None,
                with_credentials: false,
                accepts_upload: false,
                guard_hints: BTreeSet::new(),
                examples: BTreeSet::from([endpoint_url.to_owned()]),
                sources: BTreeSet::from(["graphql_introspection".to_owned()]),
                sensitive_params: BTreeSet::new(),
            });
        }
    }
    Ok(report)
}

/// Parses `robots.txt` `Disallow:` / `Allow:` paths and `Sitemap:` URLs.
#[must_use]
pub fn parse_robots_txt(text: &str, origin: &str) -> PathwayReport {
    let mut report = PathwayReport::default();
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let lower = trimmed.to_ascii_lowercase();
        let path_val = if let Some(rest) = lower.strip_prefix("disallow:") {
            Some(&trimmed[trimmed.len() - rest.len()..])
        } else if let Some(rest) = lower.strip_prefix("allow:") {
            Some(&trimmed[trimmed.len() - rest.len()..])
        } else {
            lower
                .strip_prefix("sitemap:")
                .map(|rest| &trimmed[trimmed.len() - rest.len()..])
        };
        if let Some(raw) = path_val
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "/")
            && let Some(norm) = normalize_url(raw, Some(origin), "robots_txt")
        {
            report.merge_pathway(Pathway {
                origin: norm.origin,
                protocol: norm.protocol,
                method: "GET".to_owned(),
                path_template: norm.path_template,
                operation: norm.operation_hint,
                params: norm.path_params,
                response_fields: BTreeSet::new(),
                content_type: None,
                auth_hint: None,
                with_credentials: false,
                accepts_upload: false,
                guard_hints: BTreeSet::new(),
                examples: BTreeSet::from([raw.to_owned()]),
                sources: BTreeSet::from(["robots_txt".to_owned()]),
                sensitive_params: BTreeSet::new(),
            });
        }
    }
    report
}

/// Parses XML `sitemap.xml` `<loc>...</loc>` entries.
#[must_use]
pub fn parse_sitemap_xml(xml: &str) -> PathwayReport {
    let mut report = PathwayReport::default();
    let lower = xml.to_ascii_lowercase();
    let mut cur = 0usize;
    while let Some(rel) = lower[cur..].find("<loc>") {
        let start = cur + rel + 5;
        let Some(end_rel) = lower[start..].find("</loc>") else {
            break;
        };
        let url = xml[start..start + end_rel].trim();
        if let Some(norm) = normalize_url(url, None, "sitemap_xml") {
            let mut params = norm.path_params;
            params.extend(norm.query_params);
            report.merge_pathway(Pathway {
                origin: norm.origin,
                protocol: norm.protocol,
                method: "GET".to_owned(),
                path_template: norm.path_template,
                operation: norm.operation_hint,
                params,
                response_fields: BTreeSet::new(),
                content_type: None,
                auth_hint: None,
                with_credentials: false,
                accepts_upload: false,
                guard_hints: BTreeSet::new(),
                examples: BTreeSet::from([url.to_owned()]),
                sources: BTreeSet::from(["sitemap_xml".to_owned()]),
                sensitive_params: BTreeSet::new(),
            });
        }
        cur = start + end_rel + 6;
    }
    report
}

/// Parses SOAP WSDL `<operation name="...">` / `soapAction="..."` definitions.
#[must_use]
pub fn parse_wsdl_xml(xml: &str, endpoint_url: &str) -> PathwayReport {
    let mut report = PathwayReport::default();
    let Some(norm) = normalize_url(endpoint_url, None, "wsdl") else {
        return report;
    };
    let mut cur = 0usize;
    while let Some(rel) = xml[cur..].find("soapAction=") {
        let start = cur + rel + 11;
        let rest = &xml[start..];
        let quote = rest.as_bytes().first().copied();
        if matches!(quote, Some(b'"' | b'\''))
            && let Some(end) = rest[1..].find(quote.map_or('"', char::from))
        {
            let action = rest[1..=end].trim();
            if !action.is_empty() {
                report.merge_pathway(Pathway {
                    origin: norm.origin.clone(),
                    protocol: Protocol::Soap,
                    method: "POST".to_owned(),
                    path_template: norm.path_template.clone(),
                    operation: Some(action.to_owned()),
                    params: Vec::new(),
                    response_fields: BTreeSet::new(),
                    content_type: Some("text/xml".to_owned()),
                    auth_hint: None,
                    with_credentials: false,
                    accepts_upload: false,
                    guard_hints: BTreeSet::new(),
                    examples: BTreeSet::from([endpoint_url.to_owned()]),
                    sources: BTreeSet::from(["wsdl".to_owned()]),
                    sensitive_params: BTreeSet::new(),
                });
            }
            cur = start + end + 2;
            continue;
        }
        cur = start;
    }
    report
}

/// Parses a HAR 1.2 JSON capture into canonical [`Pathway`] contracts (with observed JSON keys!).
///
/// # Errors
///
/// Returns [`crate::PathwayError::Json`] if `raw_json` is invalid JSON.
pub fn parse_har_json(raw_json: &[u8]) -> Result<PathwayReport> {
    let doc: Value = serde_json::from_slice(raw_json)?;
    let mut report = PathwayReport::default();
    let Some(entries) = doc
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(Value::as_array)
    else {
        return Ok(report);
    };

    for entry in entries {
        let Some(req) = entry.get("request") else {
            continue;
        };
        let Some(url) = req.get("url").and_then(Value::as_str) else {
            continue;
        };
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let Some(norm) = normalize_url(url, None, "har") else {
            continue;
        };
        let mut params = norm.path_params;
        params.extend(norm.query_params);
        let mut response_fields = BTreeSet::new();
        if let Some(body_text) = req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body_text)
        {
            for k in map.keys() {
                params.push(ParamSpec {
                    name: k.clone(),
                    location: ParamLocation::Body,
                    inferred_type: "json".to_owned(),
                    required: false,
                    is_file_upload: false,
                    sample_values: Vec::new(),
                    sources: BTreeSet::from(["har".to_owned()]),
                });
            }
        }
        if let Some(resp_text) = entry
            .get("response")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(resp_text)
        {
            response_fields.extend(map.keys().cloned());
        }
        report.merge_pathway(Pathway {
            origin: norm.origin,
            protocol: norm.protocol,
            method,
            path_template: norm.path_template,
            operation: norm.operation_hint,
            params,
            response_fields,
            content_type: None,
            auth_hint: None,
            with_credentials: false,
            accepts_upload: false,
            guard_hints: BTreeSet::new(),
            examples: BTreeSet::from([url.to_owned()]),
            sources: BTreeSet::from(["har".to_owned()]),
            sensitive_params: BTreeSet::new(),
        });
    }
    Ok(report)
}
