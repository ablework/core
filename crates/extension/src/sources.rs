//! Multi-source extension identifier parsing and store download resolvers.
//!
//! Supported sources:
//! - **Chrome Web Store**: 32-char ID (`cjpalhdlnbpafiamejdnhcphjbkeiagm`),
//!   `chrome:<id>`, or `https://chromewebstore.google.com/detail/.../<id>`
//! - **Firefox Add-ons (AMO)**: `firefox:<slug-or-guid>` or
//!   `https://addons.mozilla.org/.../addon/<slug>/`
//! - **Microsoft Edge Add-ons**: `edge:<32-char-id>` or
//!   `https://microsoftedge.microsoft.com/addons/detail/.../<id>`
//! - **Safari Web Extensions**: `safari:<app-store-id>`,
//!   `https://apps.apple.com/.../id<digits>`, or local `.app` / `.appex` bundle
//! - **Direct / Local**: `https://.../*.crx|*.xpi|*.zip` or local file/directory

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::http::Fetcher;
use crate::{ExtError, Result};

/// Store or origin platform for an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtSource {
    Chrome,
    Firefox,
    Edge,
    Safari,
    DirectUrl,
    Local,
}

impl ExtSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Edge => "edge",
            Self::Safari => "safari",
            Self::DirectUrl => "url",
            Self::Local => "local",
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" | "cws" => Ok(Self::Chrome),
            "firefox" | "amo" | "mozilla" => Ok(Self::Firefox),
            "edge" | "msedge" => Ok(Self::Edge),
            "safari" | "apple" => Ok(Self::Safari),
            "url" | "direct" => Ok(Self::DirectUrl),
            "local" | "file" => Ok(Self::Local),
            other => Err(ExtError::InvalidSpec(format!(
                "unknown source {other:?} (expected chrome, firefox, edge, safari, url, or local)"
            ))),
        }
    }
}

/// Normalized extension reference parsed from a store URL, `source:id`, or path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtSpec {
    pub source: ExtSource,
    pub id: String,
    pub raw: String,
}

/// Metadata returned by the iTunes Lookup API for a Safari Mac App Store app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafariAppInfo {
    pub track_id: u64,
    pub track_name: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub seller_name: Option<String>,
    pub track_view_url: Option<String>,
}

/// Resolved download / extraction plan for an [`ExtSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadPlan {
    /// Download a `.crx`, `.xpi`, or `.zip` archive from `url`.
    ArchiveUrl {
        url: String,
        filename: String,
        expected_version: Option<String>,
    },
    /// Read a local `.crx`/`.xpi`/`.zip`, unpacked directory, or macOS `.app`/`.appex`.
    LocalPath(PathBuf),
    /// Safari Web Extensions on the Mac App Store are distributed inside signed
    /// macOS `.app` bundles rather than direct `.crx`/`.xpi` archives; resolves
    /// full App Store metadata and points to local `.app`/`.appex` ingestion.
    SafariAppStoreMetadata(SafariAppInfo),
}

impl ExtSpec {
    /// Parses a user-supplied extension reference:
    /// - Explicit prefix: `chrome:<id>`, `firefox:<slug>`, `edge:<id>`, `safari:<id>`
    /// - Store URLs: Chrome Web Store, Firefox AMO, Edge Add-ons, Apple App Store
    /// - Direct archive URL: `https://.../ext.crx` or `.xpi`
    /// - Bare 32-char Chrome extension ID (`a`–`p`)
    /// - Local file or directory path (`.crx`, `.xpi`, `.app`, `.appex`, folder)
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ExtError::InvalidSpec(
                "empty extension reference".to_owned(),
            ));
        }

        // 1. Explicit `source:id` prefix (excluding URLs like `https://...` and Windows drives).
        if let Some((prefix, rest)) = trimmed.split_once(':')
            && !rest.starts_with("//")
            && prefix.len() > 1
            && let Ok(source) = ExtSource::from_name(prefix)
        {
            let id = rest.trim();
            if id.is_empty() {
                return Err(ExtError::InvalidSpec(format!(
                    "missing extension id after `{prefix}:`"
                )));
            }
            if matches!(source, ExtSource::Chrome | ExtSource::Edge) && !is_chrome_id(id) {
                return Err(ExtError::InvalidSpec(format!(
                    "expected 32-character a-p extension ID for {prefix}, got {id:?}"
                )));
            }
            return Ok(Self {
                source,
                id: id.to_owned(),
                raw: trimmed.to_owned(),
            });
        }

        // 2. Store & direct URLs.
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            return parse_url_spec(trimmed);
        }

        // 3. Bare 32-character Chrome Web Store ID.
        if is_chrome_id(trimmed) {
            return Ok(Self {
                source: ExtSource::Chrome,
                id: trimmed.to_owned(),
                raw: trimmed.to_owned(),
            });
        }

        // 4. Local path (`.crx`, `.xpi`, `.zip`, `.app`, `.appex`, or unpacked folder).
        let path = PathBuf::from(trimmed);
        let source = if trimmed.ends_with(".appex") || trimmed.ends_with(".app") {
            ExtSource::Safari
        } else {
            ExtSource::Local
        };
        let id = path.file_stem().map_or_else(
            || "local-ext".to_owned(),
            |s| s.to_string_lossy().into_owned(),
        );
        Ok(Self {
            source,
            id,
            raw: trimmed.to_owned(),
        })
    }

    /// Resolves this specification into a concrete [`DownloadPlan`].
    ///
    /// - Chrome / Edge construct the official CRX update endpoint URL directly.
    /// - Firefox queries the AMO v5 API to discover the latest signed `.xpi` URL.
    /// - Safari App Store IDs query the Apple iTunes Lookup API; local `.app`/`.appex`
    ///   paths resolve directly to [`DownloadPlan::LocalPath`].
    pub fn resolve(&self, fetcher: &dyn Fetcher) -> Result<DownloadPlan> {
        match self.source {
            ExtSource::Chrome => Ok(DownloadPlan::ArchiveUrl {
                url: chrome_crx_url(&self.id),
                filename: format!("{}.crx", self.id),
                expected_version: None,
            }),
            ExtSource::Edge => Ok(DownloadPlan::ArchiveUrl {
                url: edge_crx_url(&self.id),
                filename: format!("{}.crx", self.id),
                expected_version: None,
            }),
            ExtSource::Firefox => resolve_firefox_amo(&self.id, fetcher),
            ExtSource::Safari => {
                if self.raw.ends_with(".appex")
                    || self.raw.ends_with(".app")
                    || PathBuf::from(&self.raw).exists()
                {
                    Ok(DownloadPlan::LocalPath(PathBuf::from(&self.raw)))
                } else {
                    resolve_safari_app_store(&self.id, fetcher)
                }
            }
            ExtSource::DirectUrl => {
                let filename = self
                    .raw
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.split('?').next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("extension.crx")
                    .to_owned();
                Ok(DownloadPlan::ArchiveUrl {
                    url: self.raw.clone(),
                    filename,
                    expected_version: None,
                })
            }
            ExtSource::Local => Ok(DownloadPlan::LocalPath(PathBuf::from(&self.raw))),
        }
    }
}

/// Official Chrome Web Store CRX3 update download URL.
#[must_use]
pub fn chrome_crx_url(id: &str) -> String {
    format!(
        "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=131.0.0.0&acceptformat=crx2,crx3&x=id%3D{id}%26installsource%3Dondemand%26uc"
    )
}

/// Official Microsoft Edge Add-ons CRX download URL.
#[must_use]
pub fn edge_crx_url(id: &str) -> String {
    format!(
        "https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&prod=chromiumcrx&prodchannel=&x=id%3D{id}%26installsource%3Dondemand%26uc"
    )
}

/// Firefox AMO v5 API metadata endpoint for a slug or add-on GUID.
#[must_use]
pub fn firefox_amo_api_url(slug_or_guid: &str) -> String {
    format!("https://addons.mozilla.org/api/v5/addons/addon/{slug_or_guid}/")
}

/// Apple iTunes Lookup API endpoint for a Safari Mac App Store app ID.
#[must_use]
pub fn safari_lookup_url(app_id: &str) -> String {
    let digits = app_id.strip_prefix("id").unwrap_or(app_id);
    format!("https://itunes.apple.com/lookup?id={digits}")
}

fn resolve_firefox_amo(slug: &str, fetcher: &dyn Fetcher) -> Result<DownloadPlan> {
    let api_url = firefox_amo_api_url(slug);
    let resp = fetcher.get(&api_url)?;
    if resp.status != 200 {
        return Err(ExtError::Fetch(format!(
            "Firefox AMO API returned HTTP {} for {slug:?}",
            resp.status
        )));
    }
    let val: serde_json::Value = serde_json::from_slice(&resp.body)?;
    let current = val
        .get("current_version")
        .ok_or_else(|| ExtError::Fetch("AMO response missing `current_version`".to_owned()))?;
    let version = current
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let xpi_url = current
        .get("file")
        .and_then(|f| f.get("url"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            current
                .get("files")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|f| f.get("url"))
                .and_then(serde_json::Value::as_str)
        })
        .ok_or_else(|| {
            ExtError::Fetch("AMO response missing downloadable `.xpi` URL".to_owned())
        })?;
    Ok(DownloadPlan::ArchiveUrl {
        url: xpi_url.to_owned(),
        filename: format!("{slug}.xpi"),
        expected_version: version,
    })
}

fn resolve_safari_app_store(app_id: &str, fetcher: &dyn Fetcher) -> Result<DownloadPlan> {
    let url = safari_lookup_url(app_id);
    let resp = fetcher.get(&url)?;
    if resp.status != 200 {
        return Err(ExtError::Fetch(format!(
            "Apple Lookup API returned HTTP {} for {app_id:?}",
            resp.status
        )));
    }
    let val: serde_json::Value = serde_json::from_slice(&resp.body)?;
    let entry = val
        .get("results")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            ExtError::NotFound(format!("no Safari App Store app found for id {app_id:?}"))
        })?;
    let info = SafariAppInfo {
        track_id: entry
            .get("trackId")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        track_name: entry
            .get("trackName")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        bundle_id: entry
            .get("bundleId")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        version: entry
            .get("version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        seller_name: entry
            .get("sellerName")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        track_view_url: entry
            .get("trackViewUrl")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    };
    Ok(DownloadPlan::SafariAppStoreMetadata(info))
}

fn parse_url_spec(url: &str) -> Result<ExtSpec> {
    let without_query = url.split('?').next().unwrap_or(url).trim_end_matches('/');
    // Chrome Web Store: `https://chromewebstore.google.com/detail/<name>/<32-char-id>`
    // or legacy `https://chrome.google.com/webstore/detail/<name>/<32-char-id>`
    if url.contains("chromewebstore.google.com/") || url.contains("chrome.google.com/webstore/") {
        if let Some(id) = without_query.rsplit('/').find(|seg| is_chrome_id(seg)) {
            return Ok(ExtSpec {
                source: ExtSource::Chrome,
                id: id.to_owned(),
                raw: url.to_owned(),
            });
        }
        return Err(ExtError::InvalidSpec(format!(
            "could not extract Chrome extension ID from {url}"
        )));
    }
    // Microsoft Edge Add-ons: `https://microsoftedge.microsoft.com/addons/detail/<name>/<32-char-id>`
    if url.contains("microsoftedge.microsoft.com/addons/") {
        if let Some(id) = without_query.rsplit('/').find(|seg| is_chrome_id(seg)) {
            return Ok(ExtSpec {
                source: ExtSource::Edge,
                id: id.to_owned(),
                raw: url.to_owned(),
            });
        }
        return Err(ExtError::InvalidSpec(format!(
            "could not extract Edge extension ID from {url}"
        )));
    }
    // Firefox AMO: `https://addons.mozilla.org/<locale>/firefox/addon/<slug>/`
    if url.contains("addons.mozilla.org/") && url.contains("/addon/") {
        if let Some((_, after)) = without_query.split_once("/addon/") {
            let slug = after.split('/').next().unwrap_or("").trim();
            if !slug.is_empty() {
                return Ok(ExtSpec {
                    source: ExtSource::Firefox,
                    id: slug.to_owned(),
                    raw: url.to_owned(),
                });
            }
        }
        return Err(ExtError::InvalidSpec(format!(
            "could not extract Firefox AMO slug from {url}"
        )));
    }
    // Apple App Store (Safari): `https://apps.apple.com/.../id1234567890`
    if url.contains("apps.apple.com/") {
        if let Some(id_seg) = without_query.rsplit('/').find(|seg| {
            seg.starts_with("id") && seg[2..].bytes().all(|b| b.is_ascii_digit()) && seg.len() > 2
        }) {
            return Ok(ExtSpec {
                source: ExtSource::Safari,
                id: id_seg[2..].to_owned(),
                raw: url.to_owned(),
            });
        }
        return Err(ExtError::InvalidSpec(format!(
            "could not extract Safari App Store ID from {url}"
        )));
    }
    // Direct archive URL
    let id = without_query
        .rsplit('/')
        .next()
        .unwrap_or("direct-ext")
        .trim_end_matches(".crx")
        .trim_end_matches(".xpi")
        .trim_end_matches(".zip")
        .to_owned();
    Ok(ExtSpec {
        source: ExtSource::DirectUrl,
        id,
        raw: url.to_owned(),
    })
}

/// Chrome/Edge extension IDs are 32 lowercase characters in `a`..=`p` (base16 shifted).
#[must_use]
pub fn is_chrome_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b))
}
