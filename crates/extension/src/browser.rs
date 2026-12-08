//! Local browser profile discovery for Chrome, Chromium, Brave, Edge, Firefox,
//! and Safari Web Extensions.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::safari::locate_safari_resources;
use crate::sources::{ExtSource, is_chrome_id};
use crate::{ExtError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserKind {
    Chrome,
    Chromium,
    Brave,
    Edge,
    Firefox,
    Safari,
}

impl BrowserKind {
    pub fn from_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" | "google-chrome" => Ok(Self::Chrome),
            "chromium" => Ok(Self::Chromium),
            "brave" => Ok(Self::Brave),
            "edge" | "msedge" => Ok(Self::Edge),
            "firefox" | "mozilla" => Ok(Self::Firefox),
            "safari" => Ok(Self::Safari),
            other => Err(ExtError::InvalidSpec(format!(
                "unknown browser {other:?} (expected chrome, chromium, brave, edge, firefox, or safari)"
            ))),
        }
    }

    #[must_use]
    pub const fn source(self) -> ExtSource {
        match self {
            Self::Chrome | Self::Chromium | Self::Brave => ExtSource::Chrome,
            Self::Edge => ExtSource::Edge,
            Self::Firefox => ExtSource::Firefox,
            Self::Safari => ExtSource::Safari,
        }
    }
}

/// One extension discovered inside a local browser profile or macOS `/Applications`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredExtension {
    pub browser: BrowserKind,
    pub source: ExtSource,
    pub id: String,
    pub path: PathBuf,
}

/// Discovers installed extensions for `browser` under `custom_root` (or the
/// standard OS default profile root when `custom_root` is `None`).
pub fn discover_installed(
    browser: BrowserKind,
    custom_root: Option<&Path>,
) -> Result<Vec<DiscoveredExtension>> {
    let root = match custom_root {
        Some(p) => p.to_path_buf(),
        None => default_browser_root(browser).ok_or_else(|| {
            ExtError::NotFound(format!(
                "cannot determine default profile directory for {browser:?}"
            ))
        })?,
    };
    if !root.is_dir() {
        return Err(ExtError::NotFound(format!(
            "browser profile directory does not exist: {}",
            root.display()
        )));
    }

    let mut found = Vec::new();
    match browser {
        BrowserKind::Chrome | BrowserKind::Chromium | BrowserKind::Brave | BrowserKind::Edge => {
            scan_chromium_profiles(browser, &root, &mut found);
        }
        BrowserKind::Firefox => scan_firefox_profiles(&root, &mut found),
        BrowserKind::Safari => scan_safari_apps(&root, &mut found),
    }
    found.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.path.cmp(&b.path)));
    Ok(found)
}

fn default_browser_root(browser: BrowserKind) -> Option<PathBuf> {
    if browser == BrowserKind::Safari {
        return Some(PathBuf::from("/Applications"));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    let path = match browser {
        BrowserKind::Chrome => home.join("Library/Application Support/Google/Chrome"),
        BrowserKind::Chromium => home.join("Library/Application Support/Chromium"),
        BrowserKind::Brave => home.join("Library/Application Support/BraveSoftware/Brave-Browser"),
        BrowserKind::Edge => home.join("Library/Application Support/Microsoft Edge"),
        BrowserKind::Firefox => home.join("Library/Application Support/Firefox/Profiles"),
        BrowserKind::Safari => PathBuf::from("/Applications"),
    };
    #[cfg(not(target_os = "macos"))]
    let path = match browser {
        BrowserKind::Chrome => home.join(".config/google-chrome"),
        BrowserKind::Chromium => home.join(".config/chromium"),
        BrowserKind::Brave => home.join(".config/BraveSoftware/Brave-Browser"),
        BrowserKind::Edge => home.join(".config/microsoft-edge"),
        BrowserKind::Firefox => home.join(".mozilla/firefox"),
        BrowserKind::Safari => PathBuf::from("/Applications"),
    };
    Some(path)
}

fn scan_chromium_profiles(browser: BrowserKind, root: &Path, out: &mut Vec<DiscoveredExtension>) {
    // Support passing either the top-level user-data dir (`Default/Extensions/...`)
    // OR an `Extensions/` dir directly.
    let mut ext_dirs = Vec::new();
    if root.file_name().and_then(std::ffi::OsStr::to_str) == Some("Extensions") {
        ext_dirs.push(root.to_path_buf());
    } else if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("Extensions");
            if candidate.is_dir() {
                ext_dirs.push(candidate);
            }
        }
    }

    for ext_root in ext_dirs {
        let Ok(id_dirs) = fs::read_dir(&ext_root) else {
            continue;
        };
        for id_entry in id_dirs.flatten() {
            let id_path = id_entry.path();
            let Some(id) = id_path.file_name().and_then(std::ffi::OsStr::to_str) else {
                continue;
            };
            if !id_path.is_dir() || !is_chrome_id(id) {
                continue;
            }
            let Ok(ver_dirs) = fs::read_dir(&id_path) else {
                continue;
            };
            let mut versions: Vec<PathBuf> = ver_dirs
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && p.join("manifest.json").is_file())
                .collect();
            versions.sort();
            if let Some(latest) = versions.pop() {
                out.push(DiscoveredExtension {
                    browser,
                    source: browser.source(),
                    id: id.to_owned(),
                    path: latest,
                });
            }
        }
    }
}

fn scan_firefox_profiles(root: &Path, out: &mut Vec<DiscoveredExtension>) {
    let mut ext_dirs = Vec::new();
    if root.file_name().and_then(std::ffi::OsStr::to_str) == Some("extensions") {
        ext_dirs.push(root.to_path_buf());
    } else if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("extensions");
            if candidate.is_dir() {
                ext_dirs.push(candidate);
            }
        }
    }
    for ext_root in ext_dirs {
        let Ok(items) = fs::read_dir(&ext_root) else {
            continue;
        };
        for item in items.flatten() {
            let path = item.path();
            if path.is_file() && path.extension().and_then(std::ffi::OsStr::to_str) == Some("xpi") {
                let id = path.file_stem().map_or_else(
                    || "firefox-ext".to_owned(),
                    |s| s.to_string_lossy().into_owned(),
                );
                out.push(DiscoveredExtension {
                    browser: BrowserKind::Firefox,
                    source: ExtSource::Firefox,
                    id,
                    path,
                });
            } else if path.is_dir() && path.join("manifest.json").is_file() {
                let id = path.file_name().map_or_else(
                    || "firefox-ext".to_owned(),
                    |s| s.to_string_lossy().into_owned(),
                );
                out.push(DiscoveredExtension {
                    browser: BrowserKind::Firefox,
                    source: ExtSource::Firefox,
                    id,
                    path,
                });
            }
        }
    }
}

fn scan_safari_apps(root: &Path, out: &mut Vec<DiscoveredExtension>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let app_path = entry.path();
        if app_path.extension().and_then(std::ffi::OsStr::to_str) != Some("app") {
            continue;
        }
        if let Ok(res_dirs) = locate_safari_resources(&app_path) {
            for res in res_dirs {
                let id = app_path.file_stem().map_or_else(
                    || "safari-ext".to_owned(),
                    |s| s.to_string_lossy().into_owned(),
                );
                out.push(DiscoveredExtension {
                    browser: BrowserKind::Safari,
                    source: ExtSource::Safari,
                    id,
                    path: res,
                });
            }
        }
    }
}
