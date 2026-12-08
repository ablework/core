//! Pure-Rust APK / IPA ZIP extractor for hybrid mobile JS bundles and configs.

use serde::{Deserialize, Serialize};
use vault::{CreateOptions, Kind, VPath, Vault};

use crate::error::{Result, UnpackError};
use crate::sourcemap::{UnpackedFile, sanitize_rel_path, sanitize_segment};
use crate::zip::read_archive;

/// Summary of relevant JS, HTML, manifest, and config files unpacked from an APK/IPA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileUnpackReport {
    pub sandbox: String,
    pub snapshot: Option<u64>,
    pub files: Vec<UnpackedFile>,
    pub detected_frameworks: Vec<String>,
}

/// Unpacks JS bundles, webviews, and cloud/app configs from an APK or IPA archive into `vault`.
///
/// # Errors
///
/// Returns [`UnpackError`] if the ZIP archive is invalid or Vault writes fail.
pub fn unpack_mobile_archive_to_vault(
    zip_bytes: &[u8],
    vault: &Vault,
    sandbox_name: &str,
    app_slug: &str,
) -> Result<MobileUnpackReport> {
    let raw_entries = read_archive(zip_bytes).map_err(UnpackError::Format)?;
    let mut frameworks = Vec::new();
    let mut selected = Vec::new();

    for entry in raw_entries {
        let lower = entry.path.to_ascii_lowercase();
        if lower.contains("index.android.bundle") || lower.ends_with(".jsbundle") {
            push_unique(&mut frameworks, "react-native");
        } else if lower.starts_with("assets/public/") || lower.contains("capacitor.config") {
            push_unique(&mut frameworks, "capacitor");
        } else if lower.starts_with("assets/www/") || lower.contains("cordova.js") {
            push_unique(&mut frameworks, "cordova");
        }

        if is_interesting_mobile_entry(&lower) {
            selected.push(entry);
        }
    }

    if selected.is_empty() {
        return Ok(MobileUnpackReport {
            sandbox: sandbox_name.to_owned(),
            snapshot: None,
            files: Vec::new(),
            detected_frameworks: frameworks,
        });
    }

    let mut sandbox = vault.open_or_create(sandbox_name, CreateOptions::default())?;
    let mut draft = sandbox.stage()?;
    let slug = sanitize_segment(app_slug);
    let mut files = Vec::with_capacity(selected.len());

    for (idx, entry) in selected.into_iter().enumerate() {
        let rel = sanitize_rel_path(&entry.path, idx);
        let vpath = VPath::new(format!("recovered/mobile/{slug}/{rel}"))?;
        let size = u64::try_from(entry.data.len()).unwrap_or(u64::MAX);
        let digest = draft.put(vpath.clone(), &entry.data, Kind::Recovered)?;
        files.push(UnpackedFile {
            original_path: entry.path,
            vault_path: vpath.into(),
            digest: digest.into(),
            size,
        });
    }
    let msg = format!("unpack mobile {slug} ({} files)", files.len());
    let committed = draft.commit(Some(&msg))?;
    Ok(MobileUnpackReport {
        sandbox: sandbox_name.to_owned(),
        snapshot: Some(committed.id),
        files,
        detected_frameworks: frameworks,
    })
}

fn is_interesting_mobile_entry(lower: &str) -> bool {
    let ext_match = std::path::Path::new(lower)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "js" | "mjs" | "cjs" | "jsbundle" | "bundle" | "map" | "html"
            )
        });
    ext_match
        || lower.ends_with("google-services.json")
        || lower.ends_with("googleservice-info.plist")
        || lower.ends_with("capacitor.config.json")
        || lower.ends_with("info.plist")
        || lower.ends_with("androidmanifest.xml")
        || lower.ends_with("package.json")
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_owned());
    }
}
