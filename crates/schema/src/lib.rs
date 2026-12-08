//! Shared canonical vocabulary and identifier normalizers.
//!
//! `schema` is a zero-dependency leaf crate used by graph producers
//! (`worker`, `domain`, and future analyzers) so entities created independently
//! converge on identical keys and relationship names. `crates/graph` itself does
//! not depend on `schema` and remains completely domain-agnostic.

use std::net::IpAddr;

pub mod finding;

/// Canonical entity kind slugs.
pub mod kinds {
    pub const WEBSITE: &str = "website";
    pub const DOMAIN: &str = "domain";
    pub const IP: &str = "ip";
    pub const CIDR: &str = "cidr";
    pub const ASN: &str = "asn";
    pub const ORG: &str = "org";
    pub const TLS_CERT: &str = "tls_cert";
    pub const TECH: &str = "tech";
    pub const ARTIFACT: &str = "artifact";
    pub const FINDING: &str = "finding";
    pub const ENDPOINT: &str = "endpoint";
    pub const SECRET: &str = "secret";
    pub const ADVISORY: &str = "advisory";
    pub const CLOUD_RESOURCE: &str = "cloud_resource";
    pub const MISSION: &str = "mission";
    pub const HYPOTHESIS: &str = "hypothesis";
}

/// Canonical relationship slugs.
pub mod relations {
    pub const HOSTED_ON: &str = "hosted_on";
    pub const REDIRECTS_TO: &str = "redirects_to";
    pub const SUBDOMAIN_OF: &str = "subdomain_of";
    pub const RESOLVES_TO: &str = "resolves_to";
    pub const CNAME_TO: &str = "cname_to";
    pub const NAMESERVER_FOR: &str = "nameserver_for";
    pub const MAIL_SERVER_FOR: &str = "mail_server_for";
    pub const PRESENTS_CERT: &str = "presents_cert";
    pub const ISSUED_FOR: &str = "issued_for";
    pub const ISSUED_BY: &str = "issued_by";
    pub const IN_RANGE: &str = "in_range";
    pub const ANNOUNCED_BY: &str = "announced_by";
    pub const OWNED_BY: &str = "owned_by";
    pub const REGISTERED_WITH: &str = "registered_with";
    pub const SERVES: &str = "serves";
    pub const EXPOSES: &str = "exposes";
    pub const USES: &str = "uses";
    pub const DERIVED_FROM: &str = "derived_from";
    pub const FOUND_IN: &str = "found_in";
    pub const REFERENCES: &str = "references";
    pub const AFFECTED_BY: &str = "affected_by";
    pub const GRANTS_ACCESS_TO: &str = "grants_access_to";
    pub const FEEDS_INTO: &str = "feeds_into";
    pub const PROVED_BY: &str = "proved_by";
}

/// Strips a leading wildcard prefix (`*.`) when present.
#[must_use]
pub fn strip_wildcard_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_prefix("*.").unwrap_or(trimmed)
}

/// Normalizes and validates a DNS domain name (no wildcards, no ports, max 253 bytes).
#[must_use]
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    let mut label_count = 0usize;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes.first().is_some_and(|&b| b == b'-') || bytes.last().is_some_and(|&b| b == b'-') {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        label_count += 1;
    }
    (label_count >= 1).then_some(trimmed)
}

/// Canonical domain entity id (`domain:<normalized>`).
#[must_use]
pub fn domain_id(host: &str) -> Option<String> {
    normalize_domain(host).map(|d| format!("{}:{d}", kinds::DOMAIN))
}

/// Canonical website entity id (`website:<scheme>://<host[:port]>`).
#[must_use]
pub fn website_id(origin: &str) -> Option<String> {
    let trimmed = origin.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.is_empty()
        || host_port
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!(
        "{}:{}://{}",
        kinds::WEBSITE,
        scheme.to_ascii_lowercase(),
        host_port.to_ascii_lowercase()
    ))
}

/// Canonical IP entity id (`ip:<canonical-addr>`).
#[must_use]
pub fn ip_id(addr: IpAddr) -> String {
    format!("{}:{addr}", kinds::IP)
}

/// Parses and canonicalizes an IP string into `ip:<canonical-addr>`.
#[must_use]
pub fn parse_ip_id(raw: &str) -> Option<String> {
    raw.trim().parse::<IpAddr>().ok().map(ip_id)
}

/// Canonical CIDR entity id (`cidr:<ip>/<prefix>`).
#[must_use]
pub fn cidr_id(raw: &str) -> Option<String> {
    let (addr_raw, prefix_raw) = raw.trim().split_once('/')?;
    let addr: IpAddr = addr_raw.trim().parse().ok()?;
    let prefix: u8 = prefix_raw.trim().parse().ok()?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return None;
    }
    Some(format!("{}:{addr}/{prefix}", kinds::CIDR))
}

/// Canonical ASN entity id (`asn:<number>`).
#[must_use]
pub fn asn_id(asn: u32) -> String {
    format!("{}:{asn}", kinds::ASN)
}

/// Canonical organization entity id (`org:<slug>`).
#[must_use]
pub fn org_id(name: &str) -> Option<String> {
    let mut slug = String::new();
    let mut prev_dash = true;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        None
    } else {
        Some(format!("{}:{slug}", kinds::ORG))
    }
}

/// Canonical TLS certificate entity id (`tls_cert:sha256:<64-hex>`).
#[must_use]
pub fn cert_id(sha256_hex: &str) -> Option<String> {
    hex64(sha256_hex).map(|hex| format!("{}:sha256:{hex}", kinds::TLS_CERT))
}

/// Canonical technology entity id (`tech:<lowercased-id>`).
#[must_use]
pub fn tech_id(id: &str) -> Option<String> {
    let normalized = id.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!("{}:{normalized}", kinds::TECH))
}

/// Canonical Vault artifact entity id (`artifact:sha256:<64-hex>`).
#[must_use]
pub fn artifact_id(sha256_hex: &str) -> Option<String> {
    hex64(sha256_hex).map(|hex| format!("{}:sha256:{hex}", kinds::ARTIFACT))
}

/// Canonical redacted secret entity id (`secret:sha256:<64-hex>`).
#[must_use]
pub fn secret_id(sha256_hex: &str) -> Option<String> {
    hex64(sha256_hex).map(|hex| format!("{}:sha256:{hex}", kinds::SECRET))
}

/// Canonical finding entity id (`finding:<slug-or-fingerprint>`).
#[must_use]
pub fn finding_id(key: &str) -> Option<String> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(format!("{}:{trimmed}", kinds::FINDING))
}

/// Canonical endpoint entity id (`endpoint:<protocol>:<method>:<origin><path>[#<op>]`).
#[must_use]
pub fn endpoint_id(protocol: &str, method: &str, target: &str, op: Option<&str>) -> Option<String> {
    let proto = protocol.trim().to_ascii_lowercase();
    let meth = method.trim().to_ascii_uppercase();
    let tgt = target.trim();
    if proto.is_empty()
        || tgt.is_empty()
        || proto.chars().any(|c| c.is_whitespace() || c.is_control())
        || meth.chars().any(|c| c.is_whitespace() || c.is_control())
        || tgt.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let suffix = match op.map(str::trim).filter(|s| !s.is_empty()) {
        Some(operation)
            if !operation
                .chars()
                .any(|c| c.is_whitespace() || c.is_control()) =>
        {
            format!("#{operation}")
        }
        Some(_) => return None,
        None => String::new(),
    };
    if meth.is_empty() {
        Some(format!("{}:{proto}:{tgt}{suffix}", kinds::ENDPOINT))
    } else {
        Some(format!("{}:{proto}:{meth}:{tgt}{suffix}", kinds::ENDPOINT))
    }
}

/// Canonical advisory entity id (`advisory:<UPPER-ID>`).
#[must_use]
pub fn advisory_id(id: &str) -> Option<String> {
    let normalized = id.trim().to_ascii_uppercase();
    if normalized.is_empty()
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!("{}:{normalized}", kinds::ADVISORY))
}

/// Canonical cloud resource entity id (`cloud_resource:<provider>:<resource>`).
#[must_use]
pub fn cloud_resource_id(provider: &str, resource: &str) -> Option<String> {
    let prov = provider.trim().to_ascii_lowercase();
    let res = resource.trim().to_ascii_lowercase();
    if prov.is_empty()
        || res.is_empty()
        || prov.chars().any(|c| c.is_whitespace() || c.is_control())
        || res.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!("{}:{prov}:{res}", kinds::CLOUD_RESOURCE))
}

/// Canonical Vault provenance URI (`vault://<sandbox>@<snapshot>/<path>`).
#[must_use]
pub fn vault_source(sandbox: &str, snapshot: u64, path: &str) -> String {
    format!("vault://{sandbox}@{snapshot}/{path}")
}

fn hex64(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() == 64 && normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(normalized)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use super::*;

    #[test]
    fn normalizes_domains_and_strips_wildcards() {
        assert_eq!(
            normalize_domain("API.Example.COM.").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_domain("_dmarc.example.com").as_deref(),
            Some("_dmarc.example.com")
        );
        assert_eq!(normalize_domain("*.example.com"), None);
        assert_eq!(normalize_domain("1.2.3.4"), None);
        assert_eq!(normalize_domain("-bad.example.com"), None);
        assert_eq!(
            strip_wildcard_prefix("*.sub.example.com"),
            "sub.example.com"
        );
        assert_eq!(
            domain_id("Sub.Example.COM.").as_deref(),
            Some("domain:sub.example.com")
        );
    }

    #[test]
    fn canonicalizes_network_and_org_ids() {
        let ipv6 = IpAddr::V6("2001:0db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(ip_id(ipv6), "ip:2001:db8::1");
        assert_eq!(parse_ip_id(" 192.0.2.1 ").as_deref(), Some("ip:192.0.2.1"));
        assert_eq!(
            cidr_id("2001:0db8::/32").as_deref(),
            Some("cidr:2001:db8::/32")
        );
        assert_eq!(cidr_id("10.0.0.0/33"), None);
        assert_eq!(asn_id(13335), "asn:13335");
        assert_eq!(
            org_id("  Cloudflare, Inc. ").as_deref(),
            Some("org:cloudflare-inc")
        );
        assert_eq!(org_id("---"), None);
    }

    #[test]
    fn canonicalizes_web_cert_tech_and_artifact_ids() {
        assert_eq!(
            website_id("HTTPS://User:Pw@Example.COM:8443/app.js?v=1").as_deref(),
            Some("website:https://example.com:8443")
        );
        let hex = "A".repeat(64);
        assert_eq!(
            cert_id(&hex).as_deref(),
            Some(format!("tls_cert:sha256:{}", "a".repeat(64)).as_str())
        );
        assert_eq!(
            artifact_id(&hex).as_deref(),
            Some(format!("artifact:sha256:{}", "a".repeat(64)).as_str())
        );
        assert_eq!(cert_id("short"), None);
        assert_eq!(
            tech_id("Bundler.Webpack").as_deref(),
            Some("tech:bundler.webpack")
        );
        assert_eq!(
            vault_source("site", 2, "sources/https/site.test/app.js"),
            "vault://site@2/sources/https/site.test/app.js"
        );
    }
}
