//! Safari Web Extension (`.app` / `.appex`) bundle discovery & extraction.
//!
//! Safari Web Extensions ship as macOS app extensions (`*.appex`) nested inside
//! a host `.app` bundle at `<Host>.app/Contents/PlugIns/<Ext>.appex/Contents/Resources/`
//! containing a standard WebExtension `manifest.json` and JavaScript files.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{ExtError, Result};

/// Discovers every Safari Web Extension `Resources/` directory (containing
/// `manifest.json`) inside a `.app` host bundle, `.appex` bundle, or unpacked
/// Safari extension directory.
pub fn locate_safari_resources(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    if root.join("manifest.json").is_file() {
        found.push(root.to_path_buf());
        return Ok(found);
    }
    let direct_resources = root.join("Contents/Resources");
    if direct_resources.join("manifest.json").is_file() {
        found.push(direct_resources);
        return Ok(found);
    }
    let plugins_dir = root.join("Contents/PlugIns");
    if plugins_dir.is_dir() {
        for entry in fs::read_dir(&plugins_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) == Some("appex") {
                let res = path.join("Contents/Resources");
                if res.join("manifest.json").is_file() {
                    found.push(res);
                }
            }
        }
    }
    found.sort();
    if found.is_empty() {
        return Err(ExtError::Unsupported(format!(
            "no Safari Web Extension manifest.json found under {}",
            root.display()
        )));
    }
    Ok(found)
}
