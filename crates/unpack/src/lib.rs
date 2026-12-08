//! Pure-Rust container & source reconstructor into [`vault::Vault`].
//!
//! Unpacks Source Map v3 (`.js.map`), Electron `.asar`, exposed `.git` objects & index,
//! mobile APK/IPA hybrid JS bundles, macOS `.DS_Store`, and client JS SBOMs safely
//! into validated `Vault` paths without ever touching the host filesystem or invoking
//! external binaries.

pub mod asar;
pub mod ds_store;
pub mod error;
pub mod git;
pub mod inflate;
pub mod mobile;
pub mod sbom;
pub mod sourcemap;
pub mod zip;

pub use asar::{AsarEntry, parse_asar, unpack_asar_to_vault};
pub use ds_store::parse_ds_store_filenames;
pub use error::{Result, UnpackError};
pub use git::{
    GitCommit, GitIndexEntry, GitObject, GitTreeEntry, parse_git_commit, parse_git_index,
    parse_git_object, parse_git_tree,
};
pub use mobile::{MobileUnpackReport, unpack_mobile_archive_to_vault};
pub use sbom::{
    Component, emit_sbom_graph, extract_js_banner_components, parse_package_json,
    parse_package_lock,
};
pub use sourcemap::{
    SourceMapEntry, SourceMapReport, UnpackedFile, emit_sourcemap_graph, extract_inline_sourcemap,
    parse_sourcemap, unpack_sourcemap_to_vault,
};

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use graph::{EntityId, GraphStore};
    use vault::{VPath, Vault};

    use super::*;

    #[test]
    fn sourcemap_unpacks_safely_into_vault_and_blocks_traversal()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let map_json = br#"{
            "version": 3,
            "sources": ["webpack:///../../etc/passwd", "src/auth.ts"],
            "sourcesContent": ["export const leaked = 1;", "export const secret = true;"]
        }"#;
        let b64 = STANDARD.encode(map_json);
        let js =
            format!("console.log(1);\n//# sourceMappingURL=data:application/json;base64,{b64}\n");
        let extracted = extract_inline_sourcemap(&js).ok_or("missing inline map")?;
        let vault = Vault::in_memory();
        let report = unpack_sourcemap_to_vault(&extracted, &vault, "acme.test", "app.js", None)?;
        assert_eq!(report.files.len(), 2);
        assert!(!report.files[0].vault_path.contains(".."));
        let sb = vault.open("acme.test")?;
        let body = sb.read(&VPath::new(&report.files[1].vault_path)?)?;
        assert_eq!(body, b"export const secret = true;");

        let graph = GraphStore::in_memory()?;
        let batch = emit_sourcemap_graph(&report, Some(&"a".repeat(64)))?;
        graph.upsert_batch(&batch)?;
        assert!(
            graph
                .get_entity(&EntityId::new(format!(
                    "artifact:sha256:{}",
                    report.files[0].digest
                ))?)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn parses_asar_git_index_ds_store_and_sbom()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let header_json = br#"{"files":{"main.js":{"size":11,"offset":"0"}}}"#;
        let str_len = u32::try_from(header_json.len())?;
        let pad = (4 - (header_json.len() % 4)) % 4;
        let inner_payload = 4 + str_len + u32::try_from(pad)?;
        let outer_payload = 4 + inner_payload;
        let mut asar = Vec::new();
        asar.extend_from_slice(&4u32.to_le_bytes());
        asar.extend_from_slice(&outer_payload.to_le_bytes());
        asar.extend_from_slice(&inner_payload.to_le_bytes());
        asar.extend_from_slice(&str_len.to_le_bytes());
        asar.extend_from_slice(header_json);
        asar.resize(asar.len() + pad, 0);
        asar.extend_from_slice(b"console.log");

        let entries = parse_asar(&asar)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "main.js");
        assert_eq!(entries[0].data, b"console.log");

        let mut idx = Vec::new();
        idx.extend_from_slice(b"DIRC");
        idx.extend_from_slice(&2u32.to_be_bytes());
        idx.extend_from_slice(&1u32.to_be_bytes());
        idx.extend_from_slice(&[0u8; 24]);
        idx.extend_from_slice(&0o10_0644u32.to_be_bytes());
        idx.extend_from_slice(&[0u8; 8]);
        idx.extend_from_slice(&42u32.to_be_bytes());
        idx.extend_from_slice(&[0xABu8; 20]);
        idx.extend_from_slice(&6u16.to_be_bytes());
        idx.extend_from_slice(b"app.js\0");
        let parsed_idx = parse_git_index(&idx)?;
        assert_eq!(parsed_idx[0].path, "app.js");
        assert_eq!(parsed_idx[0].oid_hex, "ab".repeat(20));

        let mut ds = vec![0u8; 36];
        ds[4..8].copy_from_slice(b"Bud1");
        ds.extend_from_slice(&6u32.to_be_bytes());
        for ch in "secret".encode_utf16() {
            ds.extend_from_slice(&ch.to_be_bytes());
        }
        ds.extend_from_slice(b"Iloc");
        assert_eq!(parse_ds_store_filenames(&ds)?, vec!["secret"]);

        let pkgs =
            parse_package_json(br#"{"dependencies":{"lodash":"^4.17.15"}}"#, "package.json")?;
        assert_eq!(pkgs[0].version, "4.17.15");
        let banners =
            extract_js_banner_components("/*! jQuery v3.4.1 | (c) JS Foundation */", "a.js");
        assert_eq!(banners.len(), 1);
        assert_eq!(banners[0].name, "jquery");
        assert_eq!(banners[0].version, "3.4.1");
        Ok(())
    }
}
