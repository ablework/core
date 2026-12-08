//! Fail-closed target scope, SSRF IP guards, and network configuration.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use schema::normalize_domain;
use serde::{Deserialize, Serialize};

use crate::error::{DomainError, Result};

/// Controls which network-touching stages are permitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconMode {
    /// Only passive third-party sources (CT logs, RDAP). Zero packets to target.
    PassiveOnly,
    /// Passive sources plus DNS resolution.
    DnsOnly,
    /// Passive sources, DNS resolution, and direct TLS certificate inspection.
    #[default]
    Full,
}

/// Fail-closed target scope and SSRF guardrails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub allow_exact: BTreeSet<String>,
    pub allow_suffixes: Vec<String>,
    pub deny_hosts: BTreeSet<String>,
    pub allow_private_ips: bool,
}

impl Scope {
    /// Builds a scope allowing `apex` and all subdomains under `*.<apex>`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] if `apex` is not a valid domain.
    pub fn for_apex(apex: &str) -> Result<Self> {
        let normalized = normalize_domain(apex)
            .ok_or_else(|| DomainError::InvalidInput(format!("invalid domain {apex:?}")))?;
        Ok(Self {
            allow_exact: BTreeSet::from([normalized.clone()]),
            allow_suffixes: vec![normalized],
            deny_hosts: BTreeSet::new(),
            allow_private_ips: false,
        })
    }

    /// Normalizes all allow/deny entries into a canonical [`Scope`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] if any entry is not a valid domain.
    pub fn new(
        allow_exact: impl IntoIterator<Item = String>,
        allow_suffixes: impl IntoIterator<Item = String>,
        deny_hosts: impl IntoIterator<Item = String>,
        allow_private_ips: bool,
    ) -> Result<Self> {
        let exact = normalize_set(allow_exact)?;
        let suffixes: Vec<String> = normalize_set(allow_suffixes)?.into_iter().collect();
        let deny = normalize_set(deny_hosts)?;
        Ok(Self {
            allow_exact: exact,
            allow_suffixes: suffixes,
            deny_hosts: deny,
            allow_private_ips,
        })
    }

    /// Returns `true` when `raw` is a valid domain permitted by this scope.
    #[must_use]
    pub fn allows_domain(&self, raw: &str) -> bool {
        let Some(host) = normalize_domain(raw) else {
            return false;
        };
        if self.deny_hosts.contains(&host) {
            return false;
        }
        if self.allow_exact.is_empty() && self.allow_suffixes.is_empty() {
            return false;
        }
        if self.allow_exact.contains(&host) {
            return true;
        }
        self.allow_suffixes
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    }

    /// Normalizes `raw` and ensures it is within scope.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] for malformed domain strings or
    /// [`DomainError::OutOfScope`] when rejected by the allow/deny rules.
    pub fn check_domain(&self, raw: &str) -> Result<String> {
        let host = normalize_domain(raw)
            .ok_or_else(|| DomainError::InvalidInput(format!("invalid domain {raw:?}")))?;
        if self.allows_domain(&host) {
            Ok(host)
        } else {
            Err(DomainError::OutOfScope(host))
        }
    }

    /// Returns `true` when `ip` is safe to probe (or `allow_private_ips` is set).
    #[must_use]
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.allow_private_ips || is_public_ip(ip)
    }

    /// Ensures `ip` passes the SSRF guard.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::BlockedIp`] when `ip` is non-public and
    /// `allow_private_ips` is `false`.
    pub fn check_ip(&self, ip: IpAddr) -> Result<IpAddr> {
        if self.allows_ip(ip) {
            Ok(ip)
        } else {
            Err(DomainError::BlockedIp(ip.to_string()))
        }
    }
}

/// Network, proxy, timeout, and concurrency configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub dns_resolvers: Vec<SocketAddr>,
    pub proxy_url: Option<String>,
    pub timeout_secs: u64,
    pub max_concurrency: usize,
    pub max_subdomains: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            dns_resolvers: Vec::new(),
            proxy_url: None,
            timeout_secs: 15,
            max_concurrency: 16,
            max_subdomains: 500,
        }
    }
}

/// Installs the workspace `ring` crypto provider for `rustls` once.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Returns `true` for globally routable unicast IP addresses.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network"), 100.64.0.0/10 (CGNAT), 192.0.0.0/24 (IETF), 198.18.0.0/15 (benchmark)
    !(a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // ULA fc00::/7, link-local fe80::/10, documentation 2001:db8::/32
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_doc = seg0 == 0x2001 && ip.segments()[1] == 0x0db8;
    !(is_ula || is_link_local || is_doc)
}

fn normalize_set(items: impl IntoIterator<Item = String>) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for item in items {
        let trimmed = schema::strip_wildcard_prefix(&item);
        let host = normalize_domain(trimmed)
            .ok_or_else(|| DomainError::InvalidInput(format!("invalid domain {item:?}")))?;
        out.insert(host);
    }
    Ok(out)
}
