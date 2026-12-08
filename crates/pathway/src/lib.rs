//! Canonical URL, API, RPC, WebSocket, GraphQL, SOAP, PHP/CGI, and SPA route extractor.

pub mod diff;
pub mod graph_emit;
pub mod html;
pub mod js_ast;
pub mod model;
pub mod normalize;
pub mod specs;

pub use diff::{FeedsIntoEdge, PathwayDiff, diff_reports, infer_feeds_into};
pub use graph_emit::{emit_pathway_graph, save_report_to_vault};
pub use html::extract_from_html;
pub use js_ast::extract_from_js;
pub use model::{
    ClientProfile, ParamLocation, ParamSpec, Pathway, PathwayError, PathwayReport, Protocol, Result,
};
pub use normalize::{
    NormalizedUrl, is_sensitive_param, normalize_path_template, normalize_url, parse_query_params,
};
pub use specs::{
    parse_graphql_introspection, parse_har_json, parse_openapi_json, parse_robots_txt,
    parse_sitemap_xml, parse_wsdl_xml,
};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use graph::{EntityId, GraphStore};

    use super::*;

    #[test]
    fn normalizes_rest_php_cgi_matrix_and_cloud_urls() {
        let rest = normalize_url(
            "https://api.acme.test/v1/users/1042/orders/550e8400-e29b-41d4-a716-446655440000?filter[role]=admin&ids[]=1",
            None,
            "test",
        );
        let Some(rest) = rest else {
            panic!("expected normalized REST URL");
        };
        assert_eq!(rest.path_template, "/v1/users/{id}/orders/{uuid}");
        assert_eq!(rest.query_params.len(), 2);

        let php = normalize_url(
            "https://acme.test/wp-admin/admin-ajax.php?action=delete_user",
            None,
            "test",
        );
        assert_eq!(
            php.and_then(|u| u.operation_hint).as_deref(),
            Some("action=delete_user")
        );

        let cloud = normalize_url(
            "https://my-bucket.s3.amazonaws.com/backups/db.sql",
            None,
            "test",
        );
        assert_eq!(cloud.map(|u| u.protocol), Some(Protocol::ThirdPartyCloud));
    }

    #[test]
    fn extracts_js_ast_clients_guards_graphql_chunks_and_graph()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let js = r#"
            const api = axios.create({ baseURL: "https://api.acme.test/v2", withCredentials: true });
            if (user.role === "admin") {
                api.post(`/users/${userId}/promote`, { role: "superadmin" });
            }
            fetch("/api/export?redirect_uri=https://acme.test", { method: "POST", credentials: "include" });
            const ws = new WebSocket("wss://api.acme.test/live");
            const Q = gql`mutation UpdateRole($id: ID!, $role: String!) { updateRole(id: $id, role: $role) { ok role } }`;
            import("./AdminPanel-9a1b.js");
        "#;
        let report = extract_from_js(
            Path::new("app.js"),
            js,
            Some("https://acme.test"),
            "vault:app.js",
        );
        assert!(report.lazy_chunks.contains("./AdminPanel-9a1b.js"));
        assert!(
            report
                .pathways
                .iter()
                .any(|p| p.path_template == "/v2/users/{userId}/promote"
                    && !p.guard_hints.is_empty())
        );
        assert!(
            report
                .pathways
                .iter()
                .any(|p| p.protocol == Protocol::WebSocket)
        );
        assert!(
            report
                .pathways
                .iter()
                .any(|p| p.protocol == Protocol::Graphql
                    && p.operation.as_deref() == Some("mutation:UpdateRole"))
        );

        let graph = GraphStore::in_memory()?;
        let batch = emit_pathway_graph(&report, Some(&"c".repeat(64)))?;
        graph.upsert_batch(&batch)?;
        assert!(
            graph
                .get_entity(&EntityId::new(
                    "endpoint:http:POST:https://api.acme.test/v2/users/{userId}/promote"
                )?)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn extracts_html_forms_openapi_har_and_shadow_diffs()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let html = r#"
            <form action="/upload" method="POST" enctype="multipart/form-data">
                <input type="hidden" name="_token" value="abc">
                <input type="file" name="avatar">
            </form>
            <button hx-delete="/items/42">Del</button>
        "#;
        let html_rep = extract_from_html(html, "https://acme.test/profile", "html");
        assert!(
            html_rep
                .pathways
                .iter()
                .any(|p| p.path_template == "/upload" && p.accepts_upload)
        );
        assert!(
            html_rep
                .pathways
                .iter()
                .any(|p| p.method == "DELETE" && p.path_template == "/items/{id}")
        );

        let openapi = br#"{
            "servers":[{"url":"https://api.acme.test"}],
            "paths":{"/users/{id}":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"name":{"type":"string"}}}}}}}}}
        }"#;
        let spec_rep = parse_openapi_json(openapi, None)?;
        let har = br#"{
            "log":{"entries":[{
                "request":{"method":"POST","url":"https://api.acme.test/users/99","postData":{"text":"{\"name\":\"a\",\"is_admin\":true}"}},
                "response":{"content":{"text":"{\"uploadToken\":\"tok\"}"}}
            }]}
        }"#;
        let har_rep = parse_har_json(har)?;
        let diff = diff_reports(&spec_rep, &har_rep);
        assert!(
            diff.added_params
                .values()
                .any(|v| v.iter().any(|k| k == "is_admin"))
        );
        Ok(())
    }
}
