//! Subdomain discovery sources: CT logs (crt.sh, Certspotter), wordlists,
//! permutations, and injectable HTTP fetcher.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, Proxy};
use schema::{normalize_domain, strip_wildcard_prefix};
use serde::{Deserialize, Serialize};

use crate::error::{DomainError, Result};
use crate::scope::install_crypto_provider;

/// Compact built-in wordlist used only when `use_default_wordlist` is enabled.
pub const DEFAULT_SUBDOMAIN_WORDS: &[&str] = &[
    "admin", "api", "app", "assets", "auth", "beta", "blog", "cdn", "console", "dev", "docs",
    "gateway", "git", "graphql", "internal", "login", "mail", "mobile", "portal", "sso", "staging",
    "static", "status", "vpn", "www",
];

/// Subdomain candidate paired with the sources that discovered it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubdomainCandidate {
    pub domain: String,
    pub sources: Vec<String>,
}

/// Controls which subdomain discovery mechanisms run.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubdomainOptions {
    pub enable_ct: bool,
    pub enable_dns_pivots: bool,
    pub enable_tls_san_pivots: bool,
    pub enable_permutations: bool,
    pub wordlist: Vec<String>,
    pub use_default_wordlist: bool,
    pub filter_wildcards: bool,
}

impl Default for SubdomainOptions {
    fn default() -> Self {
        Self {
            enable_ct: true,
            enable_dns_pivots: true,
            enable_tls_san_pivots: true,
            enable_permutations: false,
            wordlist: Vec::new(),
            use_default_wordlist: false,
            filter_wildcards: true,
        }
    }
}

/// Injectable async HTTP GET text fetcher (for CT logs and RDAP).
pub trait HttpTextFetcher: Send + Sync {
    /// Fetches `url` and returns the response body as UTF-8 text.
    fn get_text<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;
}

/// Pure-Rust `reqwest` HTTP fetcher using `rustls` (`ring` provider) + optional proxy.
pub struct ReqwestFetcher {
    client: Client,
}

impl ReqwestFetcher {
    /// Builds an HTTP client with optional `proxy_url` and request `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Http`] if `proxy_url` or TLS setup fails.
    pub fn new(proxy_url: Option<&str>, timeout: Duration) -> Result<Self> {
        install_crypto_provider();
        let mut builder = Client::builder()
            .user_agent("ablework-domain-recon/0.1")
            .timeout(timeout);
        if let Some(proxy_url) = proxy_url {
            let proxy = Proxy::all(proxy_url)
                .map_err(|err| DomainError::Http(format!("invalid proxy {proxy_url:?}: {err}")))?;
            builder = builder.proxy(proxy);
        }
        let client = builder
            .build()
            .map_err(|err| DomainError::Http(format!("HTTP client build failed: {err}")))?;
        Ok(Self { client })
    }
}

impl HttpTextFetcher for ReqwestFetcher {
    fn get_text<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
        Box::pin(async move {
            let resp = self
                .client
                .get(url)
                .send()
                .await
                .map_err(|err| DomainError::Http(format!("GET {url}: {err}")))?;
            let status = resp.status();
            if !status.is_success() {
                return Err(DomainError::Http(format!("GET {url}: HTTP {status}")));
            }
            resp.text()
                .await
                .map_err(|err| DomainError::Http(format!("read body {url}: {err}")))
        })
    }
}

/// Passive or wordlist-based subdomain discovery source.
pub trait SubdomainSource: Send + Sync {
    /// Stable source name recorded in [`SubdomainCandidate::sources`] and provenance.
    fn name(&self) -> &'static str;

    /// Returns candidate hostnames for `apex`.
    fn discover<'a>(
        &'a self,
        apex: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + 'a>>;
}

/// Queries `crt.sh` Certificate Transparency JSON logs.
pub struct CrtShSource {
    fetcher: Arc<dyn HttpTextFetcher>,
}

impl CrtShSource {
    #[must_use]
    pub fn new(fetcher: Arc<dyn HttpTextFetcher>) -> Self {
        Self { fetcher }
    }
}

impl SubdomainSource for CrtShSource {
    fn name(&self) -> &'static str {
        "ct:crt.sh"
    }

    fn discover<'a>(
        &'a self,
        apex: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("https://crt.sh/?q=%25.{apex}&output=json");
            let body = self.fetcher.get_text(&url).await?;
            parse_crtsh_json(&body)
        })
    }
}

/// Parses `crt.sh` JSON rows into normalized hostnames.
///
/// # Errors
///
/// Returns [`DomainError::Http`] if the response body is not valid JSON.
pub fn parse_crtsh_json(body: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Row {
        #[serde(default)]
        name_value: String,
        #[serde(default)]
        common_name: String,
    }

    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<Row> = serde_json::from_str(trimmed)
        .map_err(|err| DomainError::Http(format!("invalid crt.sh JSON: {err}")))?;
    let mut hosts = BTreeSet::new();
    for row in rows {
        for raw in row
            .name_value
            .lines()
            .chain(std::iter::once(row.common_name.as_str()))
        {
            let cleaned = strip_wildcard_prefix(raw);
            if let Some(norm) = normalize_domain(cleaned) {
                hosts.insert(norm);
            }
        }
    }
    Ok(hosts.into_iter().collect())
}

/// Queries Certspotter public CT issuance API.
pub struct CertspotterSource {
    fetcher: Arc<dyn HttpTextFetcher>,
}

impl CertspotterSource {
    #[must_use]
    pub fn new(fetcher: Arc<dyn HttpTextFetcher>) -> Self {
        Self { fetcher }
    }
}

impl SubdomainSource for CertspotterSource {
    fn name(&self) -> &'static str {
        "ct:certspotter"
    }

    fn discover<'a>(
        &'a self,
        apex: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!(
                "https://api.certspotter.com/v1/issuances?domain={apex}&include_subdomains=true&expand=dns_names"
            );
            let body = self.fetcher.get_text(&url).await?;
            parse_certspotter_json(&body)
        })
    }
}

/// Parses Certspotter JSON issuances into normalized hostnames.
///
/// # Errors
///
/// Returns [`DomainError::Http`] if the response body is not valid JSON.
pub fn parse_certspotter_json(body: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Issuance {
        #[serde(default)]
        dns_names: Vec<String>,
    }

    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<Issuance> = serde_json::from_str(trimmed)
        .map_err(|err| DomainError::Http(format!("invalid certspotter JSON: {err}")))?;
    let mut hosts = BTreeSet::new();
    for row in rows {
        for raw in row.dns_names {
            let cleaned = strip_wildcard_prefix(&raw);
            if let Some(norm) = normalize_domain(cleaned) {
                hosts.insert(norm);
            }
        }
    }
    Ok(hosts.into_iter().collect())
}

/// Expands explicit wordlist labels (and optional default labels) under `apex`.
#[must_use]
pub fn expand_wordlist(apex: &str, options: &SubdomainOptions) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    let defaults = options
        .use_default_wordlist
        .then_some(DEFAULT_SUBDOMAIN_WORDS)
        .into_iter()
        .flatten()
        .copied();
    for raw in options.wordlist.iter().map(String::as_str).chain(defaults) {
        let label = raw.trim().trim_end_matches('.');
        if label.is_empty() {
            continue;
        }
        let candidate = if label.contains('.') {
            label.to_owned()
        } else {
            format!("{label}.{apex}")
        };
        if let Some(norm) = normalize_domain(&candidate) {
            hosts.insert(norm);
        }
    }
    hosts.into_iter().collect()
}

/// Generates deterministic environment/dash permutations from already-known hosts.
#[must_use]
pub fn generate_permutations(apex: &str, known: &[String], max_count: usize) -> Vec<String> {
    const TAGS: &[&str] = &["dev", "staging", "stage", "test", "api", "internal", "v2"];
    let suffix = format!(".{apex}");
    let mut out = BTreeSet::new();

    for host in known {
        let Some(sub) = host.strip_suffix(&suffix) else {
            continue;
        };
        if sub.is_empty() || sub.contains('.') {
            continue;
        }
        for tag in TAGS {
            for candidate in [format!("{sub}-{tag}.{apex}"), format!("{tag}-{sub}.{apex}")] {
                if let Some(norm) = normalize_domain(&candidate) {
                    out.insert(norm);
                    if out.len() >= max_count {
                        return out.into_iter().collect();
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}
