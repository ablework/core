//! URL & path-template normalization (REST, GraphQL, PHP brackets, CGI `;`, Java matrix params).

use std::collections::BTreeSet;

use crate::model::{ParamLocation, ParamSpec, Protocol};

const SENSITIVE_PARAM_HINTS: &[&str] = &[
    "url",
    "uri",
    "redirect",
    "redirect_uri",
    "return_url",
    "next",
    "callback",
    "file",
    "filename",
    "path",
    "filepath",
    "template",
    "cmd",
    "exec",
    "query",
    "role",
    "is_admin",
    "isadmin",
    "admin",
    "account_id",
    "org_id",
    "user_id",
    "impersonate",
    "debug",
    "token",
];

/// Decomposed URL with canonicalized path template, query/matrix params, and protocol hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedUrl {
    pub origin: Option<String>,
    pub protocol: Protocol,
    pub path_template: String,
    pub path_params: Vec<ParamSpec>,
    pub query_params: Vec<ParamSpec>,
    pub operation_hint: Option<String>,
}

/// Parses and normalizes any absolute, protocol-relative, or relative URL / route template.
#[must_use]
pub fn normalize_url(
    raw: &str,
    default_origin: Option<&str>,
    source_tag: &str,
) -> Option<NormalizedUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("data:") || trimmed.starts_with("javascript:") {
        return None;
    }
    let (origin, rest, protocol) = split_origin_and_protocol(trimmed, default_origin)?;
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (raw_path, raw_query) = no_frag.split_once('?').unwrap_or((no_frag, ""));
    let (path_template, path_params, matrix_params) = normalize_path_template(raw_path, source_tag);
    let mut query_params = parse_query_params(raw_query, source_tag);
    query_params.extend(matrix_params);

    let operation_hint = extract_operation_hint(&path_template, &query_params);
    let final_protocol = refine_protocol(protocol, origin.as_deref(), &path_template);

    Some(NormalizedUrl {
        origin,
        protocol: final_protocol,
        path_template,
        path_params,
        query_params,
        operation_hint,
    })
}

fn split_origin_and_protocol<'a>(
    raw: &'a str,
    default_origin: Option<&str>,
) -> Option<(Option<String>, &'a str, Protocol)> {
    if let Some((scheme, rest)) = raw.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        let proto = match lower_scheme.as_str() {
            "http" | "https" => Protocol::Http,
            "ws" | "wss" => Protocol::WebSocket,
            _ if lower_scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) =>
            {
                Protocol::DeepLink
            }
            _ => return None,
        };
        let (authority, path_rest) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return None;
        }
        let origin = format!("{lower_scheme}://{}", authority.to_ascii_lowercase());
        return Some((Some(origin), path_rest, proto));
    }
    if raw.starts_with('/') || raw.starts_with("./") || raw.starts_with("../") {
        return Some((default_origin.map(str::to_owned), raw, Protocol::Http));
    }
    None
}

/// Normalizes concrete IDs and code template markers into `{name}` slots.
#[must_use]
pub fn normalize_path_template(
    raw_path: &str,
    source_tag: &str,
) -> (String, Vec<ParamSpec>, Vec<ParamSpec>) {
    let mut segments = Vec::new();
    let mut path_params = Vec::new();
    let mut matrix_params = Vec::new();

    for raw_seg in raw_path.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        // Handle Java/Servlet matrix parameters (`/items;jsessionid=abc;color=red`).
        let mut matrix_iter = raw_seg.split(';');
        let seg = matrix_iter.next().unwrap_or(raw_seg);
        for mat in matrix_iter {
            if let Some((k, v)) = mat.split_once('=')
                && !k.is_empty()
            {
                matrix_params.push(make_param(
                    k,
                    ParamLocation::Matrix,
                    "string",
                    Some(v),
                    source_tag,
                ));
            }
        }
        if let Some((slot_name, kind)) = classify_dynamic_segment(seg) {
            segments.push(format!("{{{slot_name}}}"));
            path_params.push(make_param(
                &slot_name,
                ParamLocation::Path,
                kind,
                None,
                source_tag,
            ));
        } else {
            segments.push(seg.to_owned());
        }
    }

    let template = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    };
    (template, path_params, matrix_params)
}

fn classify_dynamic_segment(seg: &str) -> Option<(String, &'static str)> {
    // Express `:id`, Next `[id]` / `[...slug]`, OpenAPI `{id}`, JS `${id}`, Flask `<int:id>`.
    if let Some(name) = seg.strip_prefix(':')
        && is_ident(name)
    {
        return Some((name.to_owned(), "string"));
    }
    if let Some(inner) = seg.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        let name = inner.rsplit('.').next().unwrap_or("param");
        return Some((sanitize_param_name(name), "string"));
    }
    if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
        && !inner.is_empty()
    {
        return Some((sanitize_param_name(inner), "string"));
    }
    if let Some(inner) = seg.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let clean = inner.trim_start_matches('.');
        if !clean.is_empty() {
            return Some((sanitize_param_name(clean), "string"));
        }
    }
    if let Some(inner) = seg.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        let name = inner.rsplit(':').next().unwrap_or(inner);
        return Some((sanitize_param_name(name), "string"));
    }
    // Concrete runtime IDs: pure integer, UUID, 24+ hex hash/ObjectId.
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        return Some(("id".to_owned(), "int"));
    }
    if is_uuid(seg) {
        return Some(("uuid".to_owned(), "uuid"));
    }
    if seg.len() >= 24 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(("hex_id".to_owned(), "hex"));
    }
    None
}

/// Parses query strings supporting standard `&`, CGI `;`, and PHP `filter[k]` / `ids[]`.
#[must_use]
pub fn parse_query_params(raw_query: &str, source_tag: &str) -> Vec<ParamSpec> {
    let mut out = Vec::new();
    for part in raw_query.split(['&', ';']) {
        if part.is_empty() {
            continue;
        }
        let (key_raw, val_opt) = match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        };
        let key = key_raw.trim();
        if key.is_empty() {
            continue;
        }
        let inferred_type = if key.ends_with("[]") {
            "array"
        } else if key.contains('[') && key.ends_with(']') {
            "object"
        } else if val_opt.is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())) {
            "int"
        } else {
            "string"
        };
        out.push(make_param(
            key,
            ParamLocation::Query,
            inferred_type,
            val_opt.filter(|v| !v.is_empty() && !v.starts_with("${")),
            source_tag,
        ));
    }
    out
}

/// Returns true if a parameter name matches known SSRF/IDOR/redirect/LFI/privilege hints.
#[must_use]
pub fn is_sensitive_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let base = lower.split('[').next().unwrap_or(&lower);
    SENSITIVE_PARAM_HINTS.contains(&base)
}

fn extract_operation_hint(path: &str, query: &[ParamSpec]) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with("admin-ajax.php")
        || std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("php"))
        || lower.contains("/cgi-bin/")
    {
        for p in query {
            if matches!(p.name.as_str(), "action" | "page" | "cmd" | "op" | "method")
                && let Some(val) = p.sample_values.first()
            {
                return Some(format!("{}={val}", p.name));
            }
        }
    }
    if let Some(trpc_proc) = path.strip_prefix("/api/trpc/")
        && !trpc_proc.is_empty()
    {
        return Some(trpc_proc.to_owned());
    }
    None
}

fn refine_protocol(base: Protocol, origin: Option<&str>, path: &str) -> Protocol {
    if matches!(base, Protocol::WebSocket | Protocol::DeepLink) {
        return base;
    }
    if let Some(orig) = origin
        && is_third_party_cloud_origin(orig)
    {
        return Protocol::ThirdPartyCloud;
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with("/graphql") || lower == "/graphql" || lower.contains("/graphql/") {
        return Protocol::Graphql;
    }
    if lower.starts_with("/api/trpc/") {
        return Protocol::Trpc;
    }
    if std::path::Path::new(&lower)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("asmx") || ext.eq_ignore_ascii_case("svc"))
    {
        return Protocol::Soap;
    }
    base
}

fn is_third_party_cloud_origin(origin: &str) -> bool {
    let lower = origin.to_ascii_lowercase();
    lower.contains(".amazonaws.com")
        || lower.contains("storage.googleapis.com")
        || lower.contains(".blob.core.windows.net")
        || lower.contains(".firebaseio.com")
        || lower.contains(".firebasedatabase.app")
        || lower.contains(".supabase.co")
        || lower.contains(".r2.dev")
        || lower.contains(".algolia.net")
}

fn make_param(
    name: &str,
    location: ParamLocation,
    inferred_type: &str,
    sample: Option<&str>,
    source_tag: &str,
) -> ParamSpec {
    ParamSpec {
        name: name.to_owned(),
        location,
        inferred_type: inferred_type.to_owned(),
        required: location == ParamLocation::Path,
        is_file_upload: false,
        sample_values: sample.map(|s| vec![s.to_owned()]).unwrap_or_default(),
        sources: BTreeSet::from([source_tag.to_owned()]),
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn sanitize_param_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();
    if cleaned.is_empty() {
        "param".to_owned()
    } else {
        cleaned
    }
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (i, b) in s.bytes().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}
