//! Fleet / CI extension lockfile (`ext.lock`) for SHA-256, publisher public-key,
//! risk-score, and permission-denylist policy enforcement.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::sources::ExtSource;
use crate::store::ExtRecord;

const LOCK_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEntry {
    pub key: String,
    pub source: ExtSource,
    pub id: String,
    pub version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pubkey_sha256: Option<String>,
    pub risk_score: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtLockfile {
    pub schema: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_risk_score: Option<u32>,
    #[serde(default)]
    pub denied_permissions: Vec<String>,
    pub entries: Vec<LockEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockCheckReport {
    pub ok: bool,
    pub violations: Vec<String>,
}

impl ExtLockfile {
    #[must_use]
    pub fn from_records(
        records: &[ExtRecord],
        max_risk_score: Option<u32>,
        denied_permissions: Vec<String>,
    ) -> Self {
        let mut entries: Vec<LockEntry> = records
            .iter()
            .map(|r| LockEntry {
                key: r.key.clone(),
                source: r.source,
                id: r.id.clone(),
                version: r.version.clone(),
                sha256: r.sha256.clone(),
                pubkey_sha256: r.pubkey_sha256.clone(),
                risk_score: r.risk_score,
            })
            .collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        Self {
            schema: LOCK_SCHEMA,
            max_risk_score,
            denied_permissions,
            entries,
        }
    }

    /// Evaluates currently installed store records (and optional permissions per
    /// key) against this lockfile policy.
    #[must_use]
    pub fn check(
        &self,
        installed: &[ExtRecord],
        perms_by_key: &BTreeMap<String, Vec<String>>,
    ) -> LockCheckReport {
        let mut violations = Vec::new();
        let pinned: BTreeMap<&str, &LockEntry> =
            self.entries.iter().map(|e| (e.key.as_str(), e)).collect();

        for rec in installed {
            match pinned.get(rec.key.as_str()) {
                None => violations.push(format!("unapproved extension in store: {}", rec.key)),
                Some(pin) => {
                    if pin.sha256 != rec.sha256 {
                        violations.push(format!(
                            "SHA-256 drift for {}: pinned {}, got {}",
                            rec.key, pin.sha256, rec.sha256
                        ));
                    }
                    if pin.pubkey_sha256 != rec.pubkey_sha256 {
                        violations.push(format!(
                            "publisher public key changed for {}: pinned {:?}, got {:?}",
                            rec.key, pin.pubkey_sha256, rec.pubkey_sha256
                        ));
                    }
                }
            }
            if let Some(cap) = self.max_risk_score
                && rec.risk_score > cap
            {
                violations.push(format!(
                    "{} risk score {} exceeds max_risk_score {}",
                    rec.key, rec.risk_score, cap
                ));
            }
            if !self.denied_permissions.is_empty()
                && let Some(perms) = perms_by_key.get(&rec.key)
            {
                for p in perms {
                    if self.denied_permissions.contains(p) {
                        violations.push(format!("{} requests denied permission `{p}`", rec.key));
                    }
                }
            }
        }

        let installed_keys: BTreeMap<&str, &ExtRecord> =
            installed.iter().map(|r| (r.key.as_str(), r)).collect();
        for pin in &self.entries {
            if !installed_keys.contains_key(pin.key.as_str()) {
                violations.push(format!("pinned extension missing from store: {}", pin.key));
            }
        }

        LockCheckReport {
            ok: violations.is_empty(),
            violations,
        }
    }
}
