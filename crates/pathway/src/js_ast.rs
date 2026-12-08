//! Tier 1: Pure-static Oxc JS/TS AST endpoint, client-profile, GraphQL, gRPC-Web,
//! WebSocket/SSE, lazy-chunk, role-guard, and response-shape extractor (`prism`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Expression, IfStatement, ImportExpression,
    NewExpression, ObjectExpression, ObjectPropertyKind, TaggedTemplateExpression, TemplateLiteral,
    VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use prism::analyze_file;
use prism::ast_util::{member_property_name, object_property, property_key_name, string_value};

use crate::model::{ClientProfile, ParamLocation, ParamSpec, Pathway, PathwayReport, Protocol};
use crate::normalize::{is_sensitive_param, normalize_url};

/// Extracts canonical endpoints, client profiles, lazy JS chunks, and role guards from JS/TS source.
#[must_use]
pub fn extract_from_js(
    path: &Path,
    source: &str,
    default_origin: Option<&str>,
    source_tag: &str,
) -> PathwayReport {
    let analyzed = analyze_file(path, source, |unit| {
        let mut visitor = JsPathwayVisitor {
            source,
            default_origin,
            source_tag,
            consts: BTreeMap::new(),
            profiles: BTreeMap::new(),
            guard_stack: Vec::new(),
            report: PathwayReport::default(),
        };
        visitor.visit_program(unit.program);
        visitor.report.client_profiles = visitor.profiles.into_values().collect();
        visitor.report
    });
    analyzed.value
}

struct JsPathwayVisitor<'a> {
    source: &'a str,
    default_origin: Option<&'a str>,
    source_tag: &'a str,
    consts: BTreeMap<String, String>,
    profiles: BTreeMap<String, ClientProfile>,
    guard_stack: Vec<String>,
    report: PathwayReport,
}

impl<'a> JsPathwayVisitor<'a> {
    fn resolve_expr_str(&self, expr: &Expression<'a>) -> Option<String> {
        if let Some(s) = string_value(expr) {
            return Some(s);
        }
        match expr {
            Expression::Identifier(id) => self.consts.get(id.name.as_str()).cloned(),
            Expression::TemplateLiteral(tpl) => Some(self.render_template(tpl)),
            Expression::BinaryExpression(bin)
                if bin.operator == oxc_ast::ast::BinaryOperator::Addition =>
            {
                let lhs = self
                    .resolve_expr_str(&bin.left)
                    .unwrap_or_else(|| "${expr}".to_owned());
                let rhs = self
                    .resolve_expr_str(&bin.right)
                    .unwrap_or_else(|| "${expr}".to_owned());
                Some(format!("{lhs}{rhs}"))
            }
            _ => None,
        }
    }

    fn render_template(&self, tpl: &TemplateLiteral<'a>) -> String {
        let mut out = String::new();
        for (idx, quasi) in tpl.quasis.iter().enumerate() {
            if let Some(cooked) = quasi.value.cooked.as_ref().and_then(|c| c.as_str()) {
                out.push_str(cooked);
            } else {
                out.push_str(quasi.value.raw.as_str());
            }
            if let Some(expr) = tpl.expressions.get(idx) {
                if let Some(resolved) = self.resolve_expr_str(expr) {
                    out.push_str(&resolved);
                } else {
                    let placeholder = expr_placeholder_name(expr);
                    out.push_str("${");
                    out.push_str(&placeholder);
                    out.push('}');
                }
            }
        }
        out
    }

    fn record_http_call(
        &mut self,
        raw_url: &str,
        method: &str,
        opts_obj: Option<&ObjectExpression<'a>>,
        profile: Option<&ClientProfile>,
        protocol_override: Option<Protocol>,
        operation_override: Option<String>,
    ) {
        let combined = join_base_url(profile.and_then(|p| p.base_url.as_deref()), raw_url);
        let Some(norm) = normalize_url(&combined, self.default_origin, self.source_tag) else {
            return;
        };
        let mut method_str = method.to_ascii_uppercase();
        let mut params = norm.path_params;
        params.extend(norm.query_params);
        let mut auth_hint = profile.and_then(|p| p.auth_hint.clone());
        let mut with_credentials = profile.is_some_and(|p| p.with_credentials);
        let mut content_type = None;

        if let Some(obj) = opts_obj {
            if let Some(m) = object_property(obj, "method").and_then(|e| self.resolve_expr_str(e)) {
                method_str = m.to_ascii_uppercase();
            }
            if let Some(Expression::BooleanLiteral(b)) = object_property(obj, "withCredentials") {
                with_credentials |= b.value;
            }
            if let Some(cred) =
                object_property(obj, "credentials").and_then(|e| self.resolve_expr_str(e))
                && cred.eq_ignore_ascii_case("include")
            {
                with_credentials = true;
            }
            if let Some(Expression::ObjectExpression(qobj)) = object_property(obj, "params") {
                collect_object_keys(qobj, ParamLocation::Query, self.source_tag, &mut params);
            }
            if let Some(body_expr) =
                object_property(obj, "body").or_else(|| object_property(obj, "data"))
            {
                collect_body_expr_keys(body_expr, self.source_tag, &mut params);
            }
            if let Some(Expression::ObjectExpression(hobj)) = object_property(obj, "headers") {
                inspect_headers_object(
                    hobj,
                    self.source_tag,
                    &mut params,
                    &mut auth_hint,
                    &mut content_type,
                );
            }
        }

        let mut sensitive = BTreeSet::new();
        for p in &params {
            if is_sensitive_param(&p.name) {
                sensitive.insert(p.name.clone());
            }
        }
        let guard_hints: BTreeSet<String> = self.guard_stack.iter().cloned().collect();
        self.report.merge_pathway(Pathway {
            origin: norm.origin,
            protocol: protocol_override.unwrap_or(norm.protocol),
            method: method_str,
            path_template: norm.path_template,
            operation: operation_override.or(norm.operation_hint),
            params,
            response_fields: BTreeSet::new(),
            content_type,
            auth_hint,
            with_credentials,
            accepts_upload: false,
            guard_hints,
            examples: BTreeSet::from([combined]),
            sources: BTreeSet::from([self.source_tag.to_owned()]),
            sensitive_params: sensitive,
        });
    }

    fn handle_axios_create(&mut self, binding: &str, call: &CallExpression<'a>) {
        let mut profile = ClientProfile {
            binding_name: binding.to_owned(),
            ..ClientProfile::default()
        };
        if let Some(Argument::ObjectExpression(obj)) = call.arguments.first() {
            profile.base_url =
                object_property(obj, "baseURL").and_then(|e| self.resolve_expr_str(e));
            if let Some(Expression::BooleanLiteral(b)) = object_property(obj, "withCredentials") {
                profile.with_credentials = b.value;
            }
            if let Some(Expression::ObjectExpression(hobj)) = object_property(obj, "headers") {
                for prop in &hobj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop
                        && let Some(k) = property_key_name(&p.key)
                    {
                        let val = self.resolve_expr_str(&p.value).unwrap_or_default();
                        if k.eq_ignore_ascii_case("authorization")
                            || k.to_ascii_lowercase().contains("api-key")
                            || k.to_ascii_lowercase().contains("csrf")
                        {
                            profile.auth_hint = Some(format!("header:{k}"));
                        }
                        profile.default_headers.insert(k, val);
                    }
                }
            }
        }
        self.profiles.insert(binding.to_owned(), profile);
    }

    fn handle_graphql_query(&mut self, raw_gql: &str) {
        for (op_kind, op_name, vars, fields) in parse_graphql_document(raw_gql) {
            let params: Vec<ParamSpec> = vars
                .into_iter()
                .map(|v| ParamSpec {
                    name: v,
                    location: ParamLocation::Body,
                    inferred_type: "graphql_var".to_owned(),
                    required: false,
                    is_file_upload: false,
                    sample_values: Vec::new(),
                    sources: BTreeSet::from([self.source_tag.to_owned()]),
                })
                .collect();
            self.report.merge_pathway(Pathway {
                origin: self.default_origin.map(str::to_owned),
                protocol: Protocol::Graphql,
                method: "POST".to_owned(),
                path_template: "/graphql".to_owned(),
                operation: Some(format!("{op_kind}:{op_name}")),
                params,
                response_fields: fields,
                content_type: Some("application/json".to_owned()),
                auth_hint: None,
                with_credentials: false,
                accepts_upload: false,
                guard_hints: self.guard_stack.iter().cloned().collect(),
                examples: BTreeSet::from([format!("{op_kind} {op_name}")]),
                sources: BTreeSet::from([self.source_tag.to_owned()]),
                sensitive_params: BTreeSet::new(),
            });
        }
    }
}

impl<'a> Visit<'a> for JsPathwayVisitor<'a> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(ident), Some(init)) = (&decl.id, &decl.init) {
            let name = ident.name.as_str();
            if let Some(s) = self.resolve_expr_str(init) {
                self.consts.insert(name.to_owned(), s);
            }
            if let Expression::CallExpression(call) = init
                && is_member_call(&call.callee, "axios", "create")
            {
                self.handle_axios_create(name, call);
            }
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        let guard_text = self
            .source
            .get(stmt.test.span().start as usize..stmt.test.span().end as usize)
            .map(str::trim)
            .filter(|s| looks_like_auth_or_flag_guard(s))
            .map(str::to_owned);
        if let Some(g) = &guard_text {
            self.guard_stack.push(g.clone());
        }
        self.visit_statement(&stmt.consequent);
        if guard_text.is_some() {
            self.guard_stack.pop();
        }
        if let Some(alt) = &stmt.alternate {
            self.visit_statement(alt);
        }
    }

    fn visit_import_expression(&mut self, expr: &ImportExpression<'a>) {
        if let Some(spec) = self.resolve_expr_str(&expr.source) {
            self.report.lazy_chunks.insert(spec);
        }
        walk::walk_import_expression(self, expr);
    }

    fn visit_tagged_template_expression(&mut self, tagged: &TaggedTemplateExpression<'a>) {
        let is_gql = matches!(&tagged.tag, Expression::Identifier(id) if id.name == "gql" || id.name == "graphql");
        if is_gql {
            let text = self.render_template(&tagged.quasi);
            self.handle_graphql_query(&text);
        }
        walk::walk_tagged_template_expression(self, tagged);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &expr.callee {
            match id.name.as_str() {
                "WebSocket" => {
                    if let Some(url) = expr
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(|e| self.resolve_expr_str(e))
                    {
                        self.record_http_call(
                            &url,
                            "CONNECT",
                            None,
                            None,
                            Some(Protocol::WebSocket),
                            None,
                        );
                    }
                }
                "EventSource" => {
                    if let Some(url) = expr
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(|e| self.resolve_expr_str(e))
                    {
                        self.record_http_call(&url, "GET", None, None, Some(Protocol::Sse), None);
                    }
                }
                "Request" => {
                    if let Some(url) = expr
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(|e| self.resolve_expr_str(e))
                    {
                        let opts = match expr.arguments.get(1) {
                            Some(Argument::ObjectExpression(o)) => Some(o.as_ref()),
                            _ => None,
                        };
                        self.record_http_call(&url, "GET", opts, None, None, None);
                    }
                }
                "MethodDescriptor" => {
                    if let Some(path) = expr
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(|e| self.resolve_expr_str(e))
                    {
                        self.record_http_call(
                            &path,
                            "POST",
                            None,
                            None,
                            Some(Protocol::GrpcWeb),
                            Some(path.clone()),
                        );
                    }
                }
                _ => {}
            }
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.inspect_call(call);
        walk::walk_call_expression(self, call);
    }
}

impl<'a> JsPathwayVisitor<'a> {
    fn inspect_call(&mut self, call: &CallExpression<'a>) {
        // 1. fetch(url, opts)
        if matches!(&call.callee, Expression::Identifier(id) if id.name == "fetch")
            || is_member_call(&call.callee, "window", "fetch")
            || is_member_call(&call.callee, "globalThis", "fetch")
        {
            if let Some(url) = arg_expr(call, 0).and_then(|e| self.resolve_expr_str(e)) {
                let opts = arg_object(call, 1);
                self.record_http_call(&url, "GET", opts, None, None, None);
            }
            return;
        }
        // 2. navigator.sendBeacon(url, data)
        if is_member_call(&call.callee, "navigator", "sendBeacon") {
            if let Some(url) = arg_expr(call, 0).and_then(|e| self.resolve_expr_str(e)) {
                self.record_http_call(&url, "POST", None, None, None, None);
            }
            return;
        }
        // 3. Member calls: axios.post, client.get, xhr.open, $.ajax, socket.emit
        if let Some((obj_name, prop)) = member_ident_and_prop(&call.callee) {
            let profile = self.profiles.get(obj_name).cloned();
            if (obj_name == "axios" || profile.is_some())
                && matches!(
                    prop.as_str(),
                    "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
                )
            {
                if let Some(url) = arg_expr(call, 0).and_then(|e| self.resolve_expr_str(e)) {
                    let opts = arg_object(call, 2).or_else(|| arg_object(call, 1));
                    self.record_http_call(&url, &prop, opts, profile.as_ref(), None, None);
                }
                return;
            }
            if prop == "open"
                && let (Some(m), Some(url)) = (
                    arg_expr(call, 0).and_then(|e| self.resolve_expr_str(e)),
                    arg_expr(call, 1).and_then(|e| self.resolve_expr_str(e)),
                )
                && matches!(
                    m.to_ascii_uppercase().as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                )
            {
                self.record_http_call(&url, &m, None, None, None, None);
                return;
            }
            if matches!(obj_name, "$" | "jQuery") && prop == "ajax" {
                if let Some(obj) = arg_object(call, 0)
                    && let Some(url) =
                        object_property(obj, "url").and_then(|e| self.resolve_expr_str(e))
                {
                    let method = object_property(obj, "type")
                        .or_else(|| object_property(obj, "method"))
                        .and_then(|e| self.resolve_expr_str(e))
                        .unwrap_or_else(|| "GET".to_owned());
                    self.record_http_call(&url, &method, Some(obj), None, None, None);
                }
                return;
            }
            if prop == "emit"
                && obj_name.to_ascii_lowercase().contains("socket")
                && let Some(ev) = arg_expr(call, 0).and_then(|e| self.resolve_expr_str(e))
            {
                self.record_http_call(
                    "/socket.io/",
                    "EMIT",
                    None,
                    None,
                    Some(Protocol::WebSocket),
                    Some(ev),
                );
            }
        }
    }
}

fn parse_graphql_document(raw: &str) -> Vec<(String, String, Vec<String>, BTreeSet<String>)> {
    let mut ops = Vec::new();
    for kind in ["query", "mutation", "subscription"] {
        let mut cur = 0usize;
        while let Some(rel) = raw[cur..].find(kind) {
            let start = cur + rel;
            let before_ok = start == 0 || !raw.as_bytes()[start - 1].is_ascii_alphanumeric();
            let after_idx = start + kind.len();
            let after_ok = raw
                .as_bytes()
                .get(after_idx)
                .is_some_and(u8::is_ascii_whitespace);
            if !before_ok || !after_ok {
                cur = after_idx;
                continue;
            }
            let rest = raw[after_idx..].trim_start();
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                cur = after_idx;
                continue;
            }
            let vars = extract_gql_vars(rest);
            let fields = extract_gql_selection_fields(rest);
            ops.push((kind.to_owned(), name, vars, fields));
            cur = after_idx;
        }
    }
    ops
}

fn extract_gql_vars(rest: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let Some(open) = rest.find('(') else {
        return vars;
    };
    let Some(close_rel) = rest[open..].find(')') else {
        return vars;
    };
    let slice = &rest[open + 1..open + close_rel];
    for part in slice.split(',') {
        if let Some(after_dollar) = part.trim().strip_prefix('$') {
            let vname: String = after_dollar
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !vname.is_empty() {
                vars.push(vname);
            }
        }
    }
    vars
}

fn extract_gql_selection_fields(rest: &str) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    let Some(open) = rest.find('{') else {
        return fields;
    };
    for token in rest[open + 1..].split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if token.len() >= 2
            && !matches!(
                token,
                "query" | "mutation" | "subscription" | "fragment" | "on"
            )
        {
            fields.insert(token.to_owned());
        }
    }
    fields
}

fn collect_object_keys(
    obj: &ObjectExpression<'_>,
    loc: ParamLocation,
    source_tag: &str,
    out: &mut Vec<ParamSpec>,
) {
    for prop in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(p) = prop
            && let Some(key) = property_key_name(&p.key)
        {
            out.push(ParamSpec {
                name: key,
                location: loc,
                inferred_type: "json".to_owned(),
                required: false,
                is_file_upload: false,
                sample_values: Vec::new(),
                sources: BTreeSet::from([source_tag.to_owned()]),
            });
        }
    }
}

fn collect_body_expr_keys(expr: &Expression<'_>, source_tag: &str, out: &mut Vec<ParamSpec>) {
    match expr {
        Expression::ObjectExpression(obj) => {
            collect_object_keys(obj, ParamLocation::Body, source_tag, out);
        }
        Expression::CallExpression(call) if is_member_call(&call.callee, "JSON", "stringify") => {
            if let Some(Argument::ObjectExpression(obj)) = call.arguments.first() {
                collect_object_keys(obj, ParamLocation::Body, source_tag, out);
            }
        }
        _ => {}
    }
}

fn inspect_headers_object(
    obj: &ObjectExpression<'_>,
    source_tag: &str,
    params: &mut Vec<ParamSpec>,
    auth_hint: &mut Option<String>,
    content_type: &mut Option<String>,
) {
    for prop in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(p) = prop
            && let Some(key) = property_key_name(&p.key)
        {
            let lower = key.to_ascii_lowercase();
            if lower == "content-type"
                && let Some(val) = string_value(&p.value)
            {
                *content_type = Some(val);
            }
            if lower == "authorization" || lower.contains("api-key") || lower.contains("csrf") {
                *auth_hint = Some(format!("header:{key}"));
            }
            params.push(ParamSpec {
                name: key,
                location: ParamLocation::Header,
                inferred_type: "string".to_owned(),
                required: false,
                is_file_upload: false,
                sample_values: Vec::new(),
                sources: BTreeSet::from([source_tag.to_owned()]),
            });
        }
    }
}

fn looks_like_auth_or_flag_guard(cond: &str) -> bool {
    let lower = cond.to_ascii_lowercase();
    cond.len() <= 120
        && (lower.contains("role")
            || lower.contains("admin")
            || lower.contains("permission")
            || lower.contains("scope")
            || lower.contains("flag")
            || lower.contains("isauth")
            || lower.contains("is_auth"))
}

fn join_base_url(base: Option<&str>, path: &str) -> String {
    if path.contains("://") {
        return path.to_owned();
    }
    match base {
        Some(b) => format!(
            "{}/{}",
            b.trim_end_matches('/'),
            path.trim_start_matches('/')
        ),
        None => path.to_owned(),
    }
}

fn expr_placeholder_name(expr: &Expression<'_>) -> String {
    match expr {
        Expression::Identifier(id) => id.name.to_string(),
        Expression::StaticMemberExpression(m) => m.property.name.to_string(),
        _ => "param".to_owned(),
    }
}

fn is_member_call(callee: &Expression<'_>, obj: &str, prop: &str) -> bool {
    member_ident_and_prop(callee).is_some_and(|(o, p)| o == obj && p == prop)
}

fn member_ident_and_prop<'b>(callee: &'b Expression<'_>) -> Option<(&'b str, String)> {
    let Expression::StaticMemberExpression(m) = callee else {
        return None;
    };
    let Expression::Identifier(id) = &m.object else {
        return None;
    };
    let prop = member_property_name(callee)?;
    Some((id.name.as_str(), prop))
}

fn arg_expr<'b, 'a>(call: &'b CallExpression<'a>, idx: usize) -> Option<&'b Expression<'a>> {
    call.arguments.get(idx).and_then(Argument::as_expression)
}

fn arg_object<'b, 'a>(
    call: &'b CallExpression<'a>,
    idx: usize,
) -> Option<&'b ObjectExpression<'a>> {
    match call.arguments.get(idx) {
        Some(Argument::ObjectExpression(obj)) => Some(obj.as_ref()),
        _ => None,
    }
}
