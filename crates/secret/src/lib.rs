//! AST-aware secret scanner, offline blast-radius decoders, and redacted Graph emitter.

pub mod decode;
pub mod scan;

pub use decode::{
    DecodedBlastRadius, decode_aws_account_id, decode_azure_sas, decode_jwt_offline,
    decode_pem_private_key,
};
pub use scan::{
    ConfigBundle, Result, SecretError, SecretMatch, SecretReport, VerificationMode,
    emit_secret_graph, scan_text, shannon_entropy,
};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use graph::{EntityId, GraphStore};

    use super::*;

    #[test]
    fn decodes_aws_account_id_and_jwt_and_scans_firebase_bundle()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let synthetic_aws = ["AKIA", "QYLPMN5H", "HHFPZAM2"].concat();
        let synthetic_google = ["AIza", "SyD1234567890abcdefghijklmnopqrstuv"].concat();

        let acct = decode_aws_account_id(&synthetic_aws).ok_or("aws decode")?;
        assert_eq!(acct.len(), 12);
        assert!(acct.bytes().all(|b| b.is_ascii_digit()));

        let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(r#"{"iss":"acme.test","role":"admin"}"#);
        let jwt = format!("{hdr}.{pay}.");
        let js = format!(
            r#"
            const firebaseConfig = {{
                apiKey: "{synthetic_google}",
                authDomain: "acme-prod.firebaseapp.com",
                databaseURL: "https://acme-prod.firebaseio.com",
                projectId: "acme-prod"
            }};
            const awsKey = "{synthetic_aws}";
            const token = "{jwt}";
            "#
        );
        let report = scan_text(Path::new("bundle.js"), &js)?;
        assert_eq!(report.bundles.len(), 1);
        assert_eq!(report.bundles[0].provider, "firebase");
        assert!(
            report
                .matches
                .iter()
                .any(|m| m.detector_id == "aws.access-key-id")
        );
        assert!(report.matches.iter().any(|m| {
            m.detector_id == "jwt.token"
                && m.blast_radius
                    .as_ref()
                    .is_some_and(|b| !b.warnings.is_empty())
        }));

        let graph = GraphStore::in_memory()?;
        let batch = emit_secret_graph(&report, Some(&"d".repeat(64)), "vault://acme@1/bundle.js")?;
        graph.upsert_batch(&batch)?;
        let first_id = format!("secret:sha256:{}", report.matches[0].digest_sha256);
        let entity = graph.get_entity(&EntityId::new(&first_id)?)?;
        assert!(
            !entity
                .properties
                .values()
                .any(|v| v.contains(&synthetic_aws))
        );
        Ok(())
    }
}
