//! Target noise governor (per-host pacing, concurrency caps, backoff) and
//! WAF/bot-mitigation checkpoint detection (adapted from ARTEX `egress/`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::{DomainError, Result};

/// Controls pacing, per-host concurrency, and global concurrency on target HTTP probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoiseProfile {
    /// No pacing or artificial throttling (default).
    #[default]
    Off,
    /// Low-noise reconnaissance: 1 in-flight request per host, 750ms minimum gap.
    Stealth,
    /// Balanced probing: 4 in-flight requests per host, 150ms minimum gap.
    Normal,
    /// Fast probing: 12 in-flight requests per host, 25ms minimum gap.
    Aggressive,
}

impl NoiseProfile {
    const fn global_limit(self) -> usize {
        match self {
            Self::Off => 64,
            Self::Stealth => 4,
            Self::Normal => 16,
            Self::Aggressive => 32,
        }
    }

    const fn per_host_limit(self) -> usize {
        match self {
            Self::Off => 32,
            Self::Stealth => 1,
            Self::Normal => 4,
            Self::Aggressive => 12,
        }
    }

    const fn min_interval(self) -> Duration {
        match self {
            Self::Off => Duration::ZERO,
            Self::Stealth => Duration::from_millis(750),
            Self::Normal => Duration::from_millis(150),
            Self::Aggressive => Duration::from_millis(25),
        }
    }
}

/// Detected WAF or JS bot-mitigation challenge page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotCheckpoint {
    pub vendor: String,
    pub reason: String,
}

/// Held concurrency permit returned by [`EgressGovernor::acquire_host`].
pub struct EgressPermit {
    _global: OwnedSemaphorePermit,
    _host: OwnedSemaphorePermit,
}

#[derive(Clone)]
struct HostGate {
    sem: Arc<Semaphore>,
    last_request: Arc<tokio::sync::Mutex<Option<Instant>>>,
}

/// Coordinates target-facing HTTP concurrency, per-host pacing, and user-agent tagging.
#[derive(Clone)]
pub struct EgressGovernor {
    profile: NoiseProfile,
    global: Arc<Semaphore>,
    hosts: Arc<Mutex<HashMap<String, HostGate>>>,
    assessment_tag: Option<String>,
}

impl EgressGovernor {
    /// Builds a governor for `profile` and optional assessment identifier.
    #[must_use]
    pub fn new(profile: NoiseProfile, assessment_tag: Option<String>) -> Self {
        Self {
            profile,
            global: Arc::new(Semaphore::new(profile.global_limit())),
            hosts: Arc::new(Mutex::new(HashMap::new())),
            assessment_tag: assessment_tag.filter(|t| !t.trim().is_empty()),
        }
    }

    /// Returns the User-Agent string used for outbound target HTTP probes.
    #[must_use]
    pub fn user_agent(&self) -> String {
        match &self.assessment_tag {
            Some(tag) => format!("ablework-domain-recon/0.1 ({tag})"),
            None => "ablework-domain-recon/0.1".to_owned(),
        }
    }

    /// Acquires global + per-host concurrency permits and waits for pacing interval.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Http`] if internal governor state is poisoned or closed.
    pub async fn acquire_host(&self, host: &str) -> Result<EgressPermit> {
        let gate = {
            let mut map = self
                .hosts
                .lock()
                .map_err(|_| DomainError::Http("egress governor lock poisoned".into()))?;
            map.entry(host.to_ascii_lowercase())
                .or_insert_with(|| HostGate {
                    sem: Arc::new(Semaphore::new(self.profile.per_host_limit())),
                    last_request: Arc::new(tokio::sync::Mutex::new(None)),
                })
                .clone()
        };

        let global_permit = self
            .global
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| DomainError::Http("global egress semaphore closed".into()))?;
        let host_permit = gate
            .sem
            .acquire_owned()
            .await
            .map_err(|_| DomainError::Http("host egress semaphore closed".into()))?;

        let min_gap = self.profile.min_interval();
        if !min_gap.is_zero() {
            let mut last = gate.last_request.lock().await;
            if let Some(prev) = *last {
                let elapsed = prev.elapsed();
                if let Some(wait) = min_gap.checked_sub(elapsed) {
                    tokio::time::sleep(wait).await;
                }
            }
            *last = Some(Instant::now());
        }

        Ok(EgressPermit {
            _global: global_permit,
            _host: host_permit,
        })
    }

    /// Computes retry backoff for HTTP 429/503 responses, respecting `Retry-After`
    /// seconds (capped at 10s).
    #[must_use]
    pub fn backoff_duration(attempt: u32, retry_after: Option<&str>) -> Duration {
        if let Some(raw) = retry_after
            && let Ok(secs) = raw.trim().parse::<u64>()
        {
            return Duration::from_secs(secs.min(10));
        }
        let exp = 1u64.checked_shl(attempt.min(4)).unwrap_or(16);
        Duration::from_millis(250 * exp)
    }
}

/// Inspects status, lowercased headers, and response body for WAF / JS bot
/// mitigation challenge pages.
#[must_use]
pub fn detect_bot_checkpoint(
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Option<BotCheckpoint> {
    if headers
        .get("cf-mitigated")
        .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
    {
        return Some(BotCheckpoint {
            vendor: "cloudflare".into(),
            reason: "cf-mitigated: challenge header".into(),
        });
    }
    if headers.contains_key("x-datadome") {
        return Some(BotCheckpoint {
            vendor: "datadome".into(),
            reason: "x-datadome header".into(),
        });
    }
    if headers
        .get("x-amzn-waf-action")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "captcha" | "challenge"))
    {
        return Some(BotCheckpoint {
            vendor: "aws-waf".into(),
            reason: "x-amzn-waf-action challenge/captcha".into(),
        });
    }

    if !matches!(status, 202 | 403 | 429 | 503) {
        return None;
    }

    let sample = &body[..body.len().min(32 * 1024)];
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();

    if lower.contains("/cdn-cgi/challenge-platform/")
        || (lower.contains("just a moment") && lower.contains("cloudflare"))
    {
        return Some(BotCheckpoint {
            vendor: "cloudflare".into(),
            reason: "Cloudflare challenge interstitial".into(),
        });
    }
    if lower.contains("geo.captcha-delivery.com") || lower.contains("datadome") {
        return Some(BotCheckpoint {
            vendor: "datadome".into(),
            reason: "DataDome interstitial".into(),
        });
    }
    if lower.contains("awswaf") || lower.contains("captcha.awswaf.com") {
        return Some(BotCheckpoint {
            vendor: "aws-waf".into(),
            reason: "AWS WAF challenge".into(),
        });
    }
    if lower.contains("_pxcaptcha") || lower.contains("perimeterx") {
        return Some(BotCheckpoint {
            vendor: "perimeterx".into(),
            reason: "PerimeterX challenge".into(),
        });
    }
    if lower.contains("_incapsula_resource") || lower.contains("incapsula incident") {
        return Some(BotCheckpoint {
            vendor: "imperva".into(),
            reason: "Imperva/Incapsula challenge".into(),
        });
    }
    if lower.contains("akam-challenge") || lower.contains("_bm/get_params") {
        return Some(BotCheckpoint {
            vendor: "akamai".into(),
            reason: "Akamai Bot Manager challenge".into(),
        });
    }
    None
}
