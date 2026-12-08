//! Local versioned extension vault (`ExtStore`) with SHA-256 content pinning,
//! multi-source installation, deobfuscation, auditing, and version diffing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use unveil::{ExtensionReport, Options};

use crate::audit::{AuditReport, VersionDiff, audit_extension_full, diff_versions_with_keys};
use crate::browser::{BrowserKind, discover_installed};
use crate::crx::inspect_crx_header;
use crate::http::Fetcher;
use crate::lockfile::{ExtLockfile, LockCheckReport};
use crate::parity::{ParityReport, compare_cross_store};
use crate::safari::locate_safari_resources;
use crate::sources::{DownloadPlan, ExtSource, ExtSpec, SafariAppInfo};
use crate::{ExtError, Result};

const STORE_SCHEMA: u32 = 1;

/// One installed extension version tracked in `store.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtRecord {
    pub key: String,
    pub source: ExtSource,
    pub id: String,
    pub version: String,
    pub name: Option<String>,
    pub manifest_version: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_sha256: Option<String>,
    pub archive_path: Option<String>,
    pub recovered_dir: String,
    pub risk_score: u32,
}

/// One update event detected by [`ExtStore::update_all`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEvent {
    pub source: ExtSource,
    pub id: String,
    pub old_key: String,
    pub new_key: String,
    pub risk_delta: i32,
    pub diff: VersionDiff,
}

/// Persistent store index written to `<store_root>/store.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreIndex {
    pub schema: u32,
    pub items: Vec<ExtRecord>,
}

impl Default for StoreIndex {
    fn default() -> Self {
        Self {
            schema: STORE_SCHEMA,
            items: Vec::new(),
        }
    }
}

/// Outcome of installing/fetching an extension into [`ExtStore`].
#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "InstallOutcome::Installed is the primary variant returned on every install"
)]
pub enum InstallOutcome {
    /// Archive or local bundle was downloaded/read, deobfuscated, audited, and indexed.
    Installed {
        record: ExtRecord,
        audit: AuditReport,
    },
    /// Safari App Store IDs require macOS App Store download; returns resolved metadata.
    SafariMetadataOnly(SafariAppInfo),
}

/// Local extension manager backed by `<root>/store.json`.
#[derive(Debug, Clone)]
pub struct ExtStore {
    root: PathBuf,
}

impl ExtStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load_index(&self) -> Result<StoreIndex> {
        let idx_path = self.root.join("store.json");
        if !idx_path.is_file() {
            return Ok(StoreIndex::default());
        }
        let text = fs::read_to_string(idx_path)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn save_index(&self, index: &StoreIndex) -> Result<()> {
        fs::create_dir_all(&self.root)?;
        let json = serde_json::to_string_pretty(index)?;
        fs::write(self.root.join("store.json"), format!("{json}\n"))?;
        Ok(())
    }

    /// Fetches (or reads locally), SHA-256 hashes, deobfuscates, audits, and
    /// stores an extension from Chrome, Firefox, Edge, Safari, direct URL, or local path.
    pub fn install(
        &self,
        spec: &ExtSpec,
        fetcher: &dyn Fetcher,
        options: &Options,
    ) -> Result<InstallOutcome> {
        let plan = spec.resolve(fetcher)?;
        match plan {
            DownloadPlan::SafariAppStoreMetadata(info) => {
                Ok(InstallOutcome::SafariMetadataOnly(info))
            }
            DownloadPlan::ArchiveUrl {
                url,
                filename,
                expected_version,
            } => {
                let resp = fetcher.get(&url)?;
                if resp.status != 200 {
                    return Err(ExtError::Fetch(format!(
                        "download failed with HTTP {} from {url}",
                        resp.status
                    )));
                }
                self.ingest_archive(
                    spec.source,
                    &spec.id,
                    &filename,
                    &resp.body,
                    expected_version.as_deref(),
                    options,
                )
            }
            DownloadPlan::LocalPath(path) => {
                if path.is_file() {
                    let bytes = fs::read(&path)?;
                    let filename = path.file_name().map_or_else(
                        || "extension.crx".to_owned(),
                        |n| n.to_string_lossy().into_owned(),
                    );
                    self.ingest_archive(spec.source, &spec.id, &filename, &bytes, None, options)
                } else if path.is_dir() {
                    let target_dir = if spec.source == ExtSource::Safari {
                        let resources = locate_safari_resources(&path)?;
                        resources.into_iter().next().ok_or_else(|| {
                            ExtError::Unsupported("empty Safari resources list".to_owned())
                        })?
                    } else {
                        path
                    };
                    self.ingest_dir(spec.source, &spec.id, &target_dir, options)
                } else {
                    Err(ExtError::NotFound(format!(
                        "path does not exist: {}",
                        path.display()
                    )))
                }
            }
        }
    }

    fn ingest_archive(
        &self,
        source: ExtSource,
        id: &str,
        filename: &str,
        bytes: &[u8],
        fallback_version: Option<&str>,
        options: &Options,
    ) -> Result<InstallOutcome> {
        let sha256 = sha256_hex(bytes);
        let crx_identity = inspect_crx_header(bytes);
        let pubkey_sha256 = crx_identity.as_ref().map(|c| c.pubkey_sha256.clone());
        let report = ExtensionReport::run_from_archive(Path::new(filename), bytes, options)
            .map_err(ExtError::Archive)?;
        let version = report
            .summary
            .manifest
            .version
            .clone()
            .or_else(|| fallback_version.map(str::to_owned))
            .unwrap_or_else(|| "0.0.0".to_owned());
        let audit = audit_extension_full(&report.summary, &report.files, crx_identity);

        let slot_rel = format!(
            "{}/{}/{}",
            source.as_str(),
            sanitize_slug(id),
            sanitize_slug(&version)
        );
        let slot_dir = self.root.join(&slot_rel);
        let recovered_rel = format!("{slot_rel}/recovered");
        let archive_rel = format!("{slot_rel}/{filename}");
        fs::create_dir_all(&slot_dir)?;
        fs::write(self.root.join(&archive_rel), bytes)?;
        report.write(&self.root.join(&recovered_rel))?;
        let audit_json = serde_json::to_string_pretty(&audit)?;
        fs::write(slot_dir.join("audit.json"), format!("{audit_json}\n"))?;

        let key = format!("{}:{}@{}", source.as_str(), id, version);
        let record = ExtRecord {
            key,
            source,
            id: id.to_owned(),
            version,
            name: report.summary.manifest.name.clone(),
            manifest_version: report.summary.manifest.manifest_version,
            sha256,
            pubkey_sha256,
            archive_path: Some(archive_rel),
            recovered_dir: recovered_rel,
            risk_score: audit.risk_score,
        };
        self.upsert_record(record.clone())?;
        Ok(InstallOutcome::Installed { record, audit })
    }

    fn ingest_dir(
        &self,
        source: ExtSource,
        id: &str,
        dir: &Path,
        options: &Options,
    ) -> Result<InstallOutcome> {
        let report = ExtensionReport::run_from_dir(dir, options).map_err(ExtError::Archive)?;
        let manifest_bytes = fs::read(dir.join("manifest.json")).unwrap_or_default();
        let sha256 = sha256_hex(&manifest_bytes);
        let version = report
            .summary
            .manifest
            .version
            .clone()
            .unwrap_or_else(|| "0.0.0".to_owned());
        let audit = audit_extension_full(&report.summary, &report.files, None);

        let slot_rel = format!(
            "{}/{}/{}",
            source.as_str(),
            sanitize_slug(id),
            sanitize_slug(&version)
        );
        let slot_dir = self.root.join(&slot_rel);
        let recovered_rel = format!("{slot_rel}/recovered");
        fs::create_dir_all(&slot_dir)?;
        report.write(&self.root.join(&recovered_rel))?;
        let audit_json = serde_json::to_string_pretty(&audit)?;
        fs::write(slot_dir.join("audit.json"), format!("{audit_json}\n"))?;

        let key = format!("{}:{}@{}", source.as_str(), id, version);
        let record = ExtRecord {
            key,
            source,
            id: id.to_owned(),
            version,
            name: report.summary.manifest.name.clone(),
            manifest_version: report.summary.manifest.manifest_version,
            sha256,
            pubkey_sha256: None,
            archive_path: None,
            recovered_dir: recovered_rel,
            risk_score: audit.risk_score,
        };
        self.upsert_record(record.clone())?;
        Ok(InstallOutcome::Installed { record, audit })
    }

    fn upsert_record(&self, record: ExtRecord) -> Result<()> {
        let mut index = self.load_index()?;
        if let Some(slot) = index.items.iter_mut().find(|r| r.key == record.key) {
            *slot = record;
        } else {
            index.items.push(record);
            index.items.sort_by(|a, b| a.key.cmp(&b.key));
        }
        self.save_index(&index)
    }

    /// Lists all installed extension records sorted by key.
    pub fn list(&self) -> Result<Vec<ExtRecord>> {
        Ok(self.load_index()?.items)
    }

    /// Verifies the stored archive's SHA-256 digest matches `store.json`.
    pub fn verify(&self, key: &str) -> Result<bool> {
        let index = self.load_index()?;
        let rec = index
            .items
            .iter()
            .find(|r| r.key == key)
            .ok_or_else(|| ExtError::NotFound(key.to_owned()))?;
        let Some(arch) = &rec.archive_path else {
            return Ok(self.root.join(&rec.recovered_dir).is_dir());
        };
        let bytes = fs::read(self.root.join(arch))?;
        let actual = sha256_hex(&bytes);
        if actual != rec.sha256 {
            return Err(ExtError::Integrity(format!(
                "SHA-256 mismatch for {key}: expected {}, got {actual}",
                rec.sha256
            )));
        }
        Ok(true)
    }

    /// Compares two installed versions (`old_key` -> `new_key`) for supply-chain
    /// permission creep, pubkey rotation, new scripts, and new privileged APIs.
    pub fn diff(&self, old_key: &str, new_key: &str) -> Result<VersionDiff> {
        let index = self.load_index()?;
        let old_rec = index
            .items
            .iter()
            .find(|r| r.key == old_key)
            .ok_or_else(|| ExtError::NotFound(old_key.to_owned()))?;
        let new_rec = index
            .items
            .iter()
            .find(|r| r.key == new_key)
            .ok_or_else(|| ExtError::NotFound(new_key.to_owned()))?;
        let old_sum = self.read_summary(old_key)?;
        let new_sum = self.read_summary(new_key)?;
        Ok(diff_versions_with_keys(
            &old_sum,
            &new_sum,
            old_rec.pubkey_sha256.as_deref(),
            new_rec.pubkey_sha256.as_deref(),
        ))
    }

    /// Reads the stored `audit.json` report for an installed extension key.
    pub fn read_audit(&self, key: &str) -> Result<AuditReport> {
        let index = self.load_index()?;
        let rec = index
            .items
            .iter()
            .find(|r| r.key == key)
            .ok_or_else(|| ExtError::NotFound(key.to_owned()))?;
        let slot_dir = Path::new(&rec.recovered_dir)
            .parent()
            .unwrap_or_else(|| Path::new(&rec.recovered_dir));
        let text = fs::read_to_string(self.root.join(slot_dir).join("audit.json"))?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Compares two store builds (for example Chrome vs. Firefox) of the same
    /// extension for cross-store parity divergence.
    pub fn parity(&self, left_key: &str, right_key: &str) -> Result<ParityReport> {
        let left = self.read_summary(left_key)?;
        let right = self.read_summary(right_key)?;
        Ok(compare_cross_store(left_key, &left, right_key, &right))
    }

    /// Discovers locally installed browser extensions and batch-imports them
    /// into this store (deobfuscating and auditing each one).
    pub fn import_browser(
        &self,
        browser: BrowserKind,
        custom_root: Option<&Path>,
        options: &Options,
    ) -> Result<Vec<ExtRecord>> {
        let discovered = discover_installed(browser, custom_root)?;
        let mut records = Vec::with_capacity(discovered.len());
        for ext in discovered {
            let outcome = if ext.path.is_file() {
                let bytes = fs::read(&ext.path)?;
                let fname = ext.path.file_name().map_or_else(
                    || "extension.xpi".to_owned(),
                    |n| n.to_string_lossy().into_owned(),
                );
                self.ingest_archive(ext.source, &ext.id, &fname, &bytes, None, options)?
            } else {
                self.ingest_dir(ext.source, &ext.id, &ext.path, options)?
            };
            if let InstallOutcome::Installed { record, .. } = outcome {
                records.push(record);
            }
        }
        Ok(records)
    }

    /// Re-polls every remote `(source, id)` tracked in `store.json` (Chrome,
    /// Firefox, Edge), installs any new version or changed SHA-256, and returns
    /// supply-chain [`UpdateEvent`] diffs.
    pub fn update_all(&self, fetcher: &dyn Fetcher, options: &Options) -> Result<Vec<UpdateEvent>> {
        let index = self.load_index()?;
        let mut latest_by_id: BTreeMap<(ExtSource, String), ExtRecord> = BTreeMap::new();
        for rec in index.items {
            if !matches!(
                rec.source,
                ExtSource::Chrome | ExtSource::Firefox | ExtSource::Edge
            ) {
                continue;
            }
            latest_by_id.insert((rec.source, rec.id.clone()), rec);
        }

        let mut events = Vec::new();
        for ((source, id), prev) in latest_by_id {
            let spec = ExtSpec {
                source,
                id: id.clone(),
                raw: format!("{}:{id}", source.as_str()),
            };
            let InstallOutcome::Installed { record: next, .. } =
                self.install(&spec, fetcher, options)?
            else {
                continue;
            };
            if next.key != prev.key || next.sha256 != prev.sha256 {
                let diff = self.diff(&prev.key, &next.key)?;
                let risk_delta = (next.risk_score as i32) - (prev.risk_score as i32);
                events.push(UpdateEvent {
                    source,
                    id,
                    old_key: prev.key,
                    new_key: next.key,
                    risk_delta,
                    diff,
                });
            }
        }
        Ok(events)
    }

    /// Exports an [`ExtLockfile`] pinning all currently installed extensions.
    pub fn export_lockfile(
        &self,
        max_risk_score: Option<u32>,
        denied_permissions: Vec<String>,
    ) -> Result<ExtLockfile> {
        let records = self.list()?;
        Ok(ExtLockfile::from_records(
            &records,
            max_risk_score,
            denied_permissions,
        ))
    }

    /// Checks the current store state against a pinned [`ExtLockfile`] policy.
    pub fn check_lockfile(&self, lock: &ExtLockfile) -> Result<LockCheckReport> {
        let records = self.list()?;
        let mut perms_by_key = BTreeMap::new();
        for rec in &records {
            if let Ok(sum) = self.read_summary(&rec.key) {
                let mut perms = sum.manifest.permissions;
                perms.extend(sum.manifest.host_permissions);
                perms_by_key.insert(rec.key.clone(), perms);
            }
        }
        Ok(lock.check(&records, &perms_by_key))
    }

    /// Removes an installed extension version from disk and `store.json`.
    pub fn remove(&self, key: &str) -> Result<ExtRecord> {
        let mut index = self.load_index()?;
        let pos = index
            .items
            .iter()
            .position(|r| r.key == key)
            .ok_or_else(|| ExtError::NotFound(key.to_owned()))?;
        let removed = index.items.remove(pos);
        if let Some(parent) = Path::new(&removed.recovered_dir).parent() {
            let full = self.root.join(parent);
            if full.is_dir() {
                let _ = fs::remove_dir_all(full);
            }
        }
        self.save_index(&index)?;
        Ok(removed)
    }

    fn read_summary(&self, key: &str) -> Result<unveil::ExtensionSummary> {
        let index = self.load_index()?;
        let rec = index
            .items
            .iter()
            .find(|r| r.key == key)
            .ok_or_else(|| ExtError::NotFound(key.to_owned()))?;
        let path = self
            .root
            .join(&rec.recovered_dir)
            .join("extension_report.json");
        let text = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sanitize_slug(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "ext".to_owned() } else { s }
}
