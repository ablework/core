//! DNS resolution, wildcard detection, dangling CNAME detection, and TXT signal extraction.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use schema::normalize_domain;
use serde::{Deserialize, Serialize};

use crate::error::{DomainError, Result};

/// Parsed MX record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MxRecord {
    pub preference: u16,
    pub exchange: String,
}

/// Passive technology or verification token extracted from TXT records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxtSignal {
    pub provider: String,
    pub kind: String,
    pub raw: String,
}

/// Structured DNS lookup report for one domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsReport {
    pub domain: String,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub cname: Vec<String>,
    pub ns: Vec<String>,
    pub mx: Vec<MxRecord>,
    pub txt: Vec<String>,
    pub caa: Vec<String>,
    pub srv: Vec<String>,
    pub dangling_cname: bool,
    pub txt_signals: Vec<TxtSignal>,
}

/// Injectable async DNS resolver interface.
pub trait DnsResolver: Send + Sync {
    /// Resolves DNS records for `domain`.
    fn resolve<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DnsReport>> + Send + 'a>>;
}

/// Pure-Rust async DNS resolver backed by `hickory-resolver`.
pub struct HickoryDnsResolver {
    resolver: Resolver<TokioRuntimeProvider>,
    timeout: Duration,
}

impl HickoryDnsResolver {
    /// Builds a resolver using either explicit `resolvers` (`ip:port`) or the
    /// host system `/etc/resolv.conf`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Dns`] when resolver configuration fails.
    pub fn new(resolvers: &[SocketAddr], timeout: Duration) -> Result<Self> {
        let mut builder = if resolvers.is_empty() {
            Resolver::builder_tokio()
                .map_err(|err| DomainError::Dns(format!("system DNS config failed: {err}")))?
        } else {
            let servers = resolvers
                .iter()
                .map(|addr| {
                    let mut udp = ConnectionConfig::udp();
                    udp.port = addr.port();
                    let mut tcp = ConnectionConfig::tcp();
                    tcp.port = addr.port();
                    NameServerConfig::new(addr.ip(), true, vec![udp, tcp])
                })
                .collect();
            Resolver::builder_with_config(
                ResolverConfig::from_name_servers(servers),
                TokioRuntimeProvider::default(),
            )
        };
        builder.options_mut().timeout = timeout;
        let resolver = builder
            .build()
            .map_err(|err| DomainError::Dns(format!("resolver build failed: {err}")))?;
        Ok(Self { resolver, timeout })
    }

    async fn query_records(&self, domain: &str, rtype: RecordType) -> Result<Vec<RData>> {
        let fqdn = format!("{}.", domain.trim_end_matches('.'));
        let fut = self.resolver.lookup(fqdn, rtype);
        match tokio::time::timeout(self.timeout, fut).await {
            Ok(Ok(lookup)) => Ok(lookup.answers().iter().map(|r| r.data.clone()).collect()),
            Ok(Err(err)) if err.is_no_records_found() => Ok(Vec::new()),
            Ok(Err(err)) => Err(DomainError::Dns(format!("{domain} ({rtype}): {err}"))),
            Err(_) => Err(DomainError::Timeout(format!("DNS {rtype} for {domain}"))),
        }
    }
}

impl DnsResolver for HickoryDnsResolver {
    fn resolve<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DnsReport>> + Send + 'a>> {
        Box::pin(async move {
            let mut report = DnsReport {
                domain: domain.to_owned(),
                ..DnsReport::default()
            };
            let (a, aaaa, cname, ns, mx, txt, caa, srv) = tokio::join!(
                self.query_records(domain, RecordType::A),
                self.query_records(domain, RecordType::AAAA),
                self.query_records(domain, RecordType::CNAME),
                self.query_records(domain, RecordType::NS),
                self.query_records(domain, RecordType::MX),
                self.query_records(domain, RecordType::TXT),
                self.query_records(domain, RecordType::CAA),
                self.query_records(domain, RecordType::SRV),
            );

            collect_a(&a?, &mut report.a);
            collect_aaaa(&aaaa?, &mut report.aaaa);
            collect_names(&cname?, &mut report.cname);
            collect_names(&ns?, &mut report.ns);
            collect_mx(&mx?, &mut report.mx);
            collect_txt(&txt?, &mut report.txt);
            collect_caa(&caa?, &mut report.caa);
            collect_srv(&srv?, &mut report.srv);

            sort_dedup(&mut report.a);
            sort_dedup(&mut report.aaaa);
            sort_dedup(&mut report.cname);
            sort_dedup(&mut report.ns);
            sort_dedup(&mut report.txt);
            sort_dedup(&mut report.caa);
            sort_dedup(&mut report.srv);
            report.mx.sort_by(|x, y| {
                x.preference
                    .cmp(&y.preference)
                    .then_with(|| x.exchange.cmp(&y.exchange))
            });
            report.mx.dedup();

            report.dangling_cname =
                !report.cname.is_empty() && report.a.is_empty() && report.aaaa.is_empty();
            let (signals, _) = parse_txt_records(&report.txt);
            report.txt_signals = signals;
            Ok(report)
        })
    }
}

fn collect_a(records: &[RData], out: &mut Vec<String>) {
    for rdata in records {
        if let RData::A(ip) = rdata {
            out.push(IpAddr::V4(ip.0).to_string());
        }
    }
}

fn collect_aaaa(records: &[RData], out: &mut Vec<String>) {
    for rdata in records {
        if let RData::AAAA(ip) = rdata {
            out.push(IpAddr::V6(ip.0).to_string());
        }
    }
}

fn collect_names(records: &[RData], out: &mut Vec<String>) {
    for rdata in records {
        let name = match rdata {
            RData::CNAME(n) => Some(n.0.to_string()),
            RData::NS(n) => Some(n.0.to_string()),
            _ => None,
        };
        if let Some(raw) = name
            && let Some(norm) = normalize_domain(&raw)
        {
            out.push(norm);
        }
    }
}

fn collect_mx(records: &[RData], out: &mut Vec<MxRecord>) {
    for rdata in records {
        if let RData::MX(mx) = rdata
            && let Some(exchange) = normalize_domain(&mx.exchange.to_string())
        {
            out.push(MxRecord {
                preference: mx.preference,
                exchange,
            });
        }
    }
}

fn collect_txt(records: &[RData], out: &mut Vec<String>) {
    for rdata in records {
        if let RData::TXT(txt) = rdata {
            let joined: String = txt
                .txt_data
                .iter()
                .map(|bytes| String::from_utf8_lossy(bytes))
                .collect();
            if !joined.is_empty() {
                out.push(joined);
            }
        }
    }
}

fn collect_caa(records: &[RData], out: &mut Vec<String>) {
    for rdata in records {
        if let RData::CAA(caa) = rdata {
            out.push(caa.to_string());
        }
    }
}

fn collect_srv(records: &[RData], out: &mut Vec<String>) {
    for rdata in records {
        if let RData::SRV(srv) = rdata
            && let Some(target) = normalize_domain(&srv.target.to_string())
        {
            out.push(target);
        }
    }
}

fn sort_dedup(items: &mut Vec<String>) {
    items.sort();
    items.dedup();
}

/// Extracts `SaaS` verification tokens and SPF `include:`/`redirect=` domains
/// from raw TXT record values.
#[must_use]
pub fn parse_txt_records(txt: &[String]) -> (Vec<TxtSignal>, Vec<String>) {
    const PREFIX_SIGNALS: &[(&str, &str, &str)] = &[
        (
            "google-site-verification=",
            "google-workspace",
            "dns-verification",
        ),
        ("ms=", "microsoft-365", "dns-verification"),
        (
            "atlassian-domain-verification=",
            "atlassian",
            "dns-verification",
        ),
        ("slack-domain-verification=", "slack", "dns-verification"),
        ("stripe-verification=", "stripe", "dns-verification"),
        ("github-domain-verification=", "github", "dns-verification"),
        ("facebook-domain-verification=", "meta", "dns-verification"),
        ("apple-domain-verification=", "apple", "dns-verification"),
        (
            "hubspot-developer-verification=",
            "hubspot",
            "dns-verification",
        ),
        ("cloudflare-verify.", "cloudflare", "dns-verification"),
        ("v=spf1", "spf", "email-auth"),
        ("v=dmarc1", "dmarc", "email-auth"),
        ("v=dkim1", "dkim", "email-auth"),
    ];

    let mut signals = Vec::new();
    let mut spf_domains = BTreeSet::new();

    for entry in txt {
        let lower = entry.trim().to_ascii_lowercase();
        for &(prefix, provider, kind) in PREFIX_SIGNALS {
            if lower.starts_with(prefix) {
                signals.push(TxtSignal {
                    provider: (*provider).to_owned(),
                    kind: (*kind).to_owned(),
                    raw: entry.clone(),
                });
                break;
            }
        }
        if lower.starts_with("v=spf1") {
            for token in lower.split_whitespace() {
                if let Some(domain) = token
                    .strip_prefix("include:")
                    .or_else(|| token.strip_prefix("redirect="))
                    .and_then(normalize_domain)
                {
                    spf_domains.insert(domain);
                }
            }
        }
    }

    (signals, spf_domains.into_iter().collect())
}

/// Extracts candidate hostnames from CNAME, NS, MX, SRV, and SPF directives.
#[must_use]
pub fn extract_dns_pivot_hosts(report: &DnsReport) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for host in report
        .cname
        .iter()
        .chain(&report.ns)
        .chain(&report.srv)
        .chain(report.mx.iter().map(|m| &m.exchange))
    {
        if let Some(norm) = normalize_domain(host) {
            hosts.insert(norm);
        }
    }
    let (_, spf_hosts) = parse_txt_records(&report.txt);
    for host in spf_hosts {
        hosts.insert(host);
    }
    hosts.into_iter().collect()
}

/// Fingerprint of wildcard DNS answers for one apex domain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WildcardProfile {
    pub apex: String,
    pub ips: BTreeSet<String>,
    pub cnames: BTreeSet<String>,
}

impl WildcardProfile {
    /// Returns `true` when `report` resolves solely to the wildcard IP/CNAME set.
    #[must_use]
    pub fn is_wildcard_match(&self, report: &DnsReport) -> bool {
        if self.ips.is_empty() && self.cnames.is_empty() {
            return false;
        }
        let has_ips = !report.a.is_empty() || !report.aaaa.is_empty();
        let ips_match = has_ips
            && report
                .a
                .iter()
                .chain(&report.aaaa)
                .all(|ip| self.ips.contains(ip));
        let cname_match =
            !report.cname.is_empty() && report.cname.iter().all(|c| self.cnames.contains(c));
        ips_match || (!has_ips && cname_match)
    }
}

/// Probes synthetic unlikely labels under `apex` to detect wildcard DNS catch-alls.
pub async fn detect_wildcard(resolver: &dyn DnsResolver, apex: &str) -> WildcardProfile {
    let mut profile = WildcardProfile {
        apex: apex.to_owned(),
        ..WildcardProfile::default()
    };
    for probe in [
        format!("_aw-wc-probe-0.{apex}"),
        format!("_aw-wc-probe-1.{apex}"),
    ] {
        if let Ok(report) = resolver.resolve(&probe).await {
            for ip in report.a.into_iter().chain(report.aaaa) {
                profile.ips.insert(ip);
            }
            for cname in report.cname {
                profile.cnames.insert(cname);
            }
        }
    }
    profile
}
