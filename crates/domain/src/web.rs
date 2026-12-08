//! Scoped HTTP web probing, HTML/script extraction, and Vault JS harvesting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use reqwest::{Client, Proxy, redirect};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use vault::{CreateOptions, Kind, VPath, Vault, source_path};

use crate::dns::DnsResolver;
use crate::egress::{BotCheckpoint, EgressGovernor, NoiseProfile, detect_bot_checkpoint};
use crate::error::{DomainError, Result};
use crate::scope::{Scope, install_crypto_provider};

const MAX_REDIRECTS: usize = 8;
const MAX_HTML_BYTES: usize = 4 * 1024 * 1024;
const MAX_RETRIES_ON_RATE_LIMIT: u32 = 2;

/// Single-hop HTTP response returned by a [`WebFetcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseData {
    pub url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// One script stored inside a Vault sandbox during web probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestedAsset {
    pub url: String,
    pub vault_path: String,
    pub digest: String,
    pub inline: bool,
    pub size: u64,
    pub source_map_url: Option<String>,
}

/// Configuration for [`probe_and_harvest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebProbeOptions {
    pub schemes: Vec<String>,
    pub harvest_js: bool,
    pub max_scripts_per_site: usize,
    pub max_script_bytes: usize,
    pub noise_profile: NoiseProfile,
    pub assessment_tag: Option<String>,
    pub vault_sandbox: Option<String>,
}

impl Default for WebProbeOptions {
    fn default() -> Self {
        Self {
            schemes: vec!["https".into(), "http".into()],
            harvest_js: true,
            max_scripts_per_site: 32,
            max_script_bytes: 8 * 1024 * 1024,
            noise_profile: NoiseProfile::Off,
            assessment_tag: None,
            vault_sandbox: None,
        }
    }
}

/// Outcome of probing one target URL (plus optional Vault JS harvest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebProbeReport {
    pub url: String,
    pub final_url: String,
    pub host: String,
    pub ip: String,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    pub content_type: Option<String>,
    pub redirect_chain: Vec<String>,
    pub security_headers: BTreeMap<String, String>,
    pub bot_checkpoint: Option<BotCheckpoint>,
    pub scripts_found: Vec<String>,
    pub harvested: Vec<HarvestedAsset>,
    pub vault_sandbox: Option<String>,
    pub vault_snapshot: Option<u64>,
}

/// Injectable single-hop HTTP fetcher (no auto-redirects so every hop passes scope/SSRF).
pub trait WebFetcher: Send + Sync {
    /// Fetches `url` pinned to `resolved_ip` (when direct), capped at `max_bytes`.
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        resolved_ip: IpAddr,
        max_bytes: usize,
        user_agent: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponseData>> + Send + 'a>>;
}

/// Live `reqwest` fetcher using `rustls` (`ring`), no auto-redirects, and IP pinning.
pub struct ReqwestWebFetcher {
    proxy_url: Option<String>,
    timeout: Duration,
}

impl ReqwestWebFetcher {
    #[must_use]
    pub fn new(proxy_url: Option<String>, timeout: Duration) -> Self {
        install_crypto_provider();
        Self { proxy_url, timeout }
    }

    fn build_client(&self, host: &str, port: u16, ip: IpAddr, ua: &str) -> Result<Client> {
        let mut builder = Client::builder()
            .user_agent(ua)
            .timeout(self.timeout)
            .redirect(redirect::Policy::none());
        if let Some(proxy_url) = &self.proxy_url {
            let proxy = Proxy::all(proxy_url)
                .map_err(|err| DomainError::Http(format!("invalid proxy {proxy_url:?}: {err}")))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.resolve(host, SocketAddr::new(ip, port));
        }
        builder
            .build()
            .map_err(|err| DomainError::Http(format!("HTTP client build failed: {err}")))
    }
}

impl WebFetcher for ReqwestWebFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        resolved_ip: IpAddr,
        max_bytes: usize,
        user_agent: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponseData>> + Send + 'a>> {
        Box::pin(async move {
            let (scheme, host, port) = parse_url_target(url)?;
            let _ = scheme;
            let client = self.build_client(&host, port, resolved_ip, user_agent)?;
            let mut resp = client
                .get(url)
                .send()
                .await
                .map_err(|err| DomainError::Http(format!("GET {url}: {err}")))?;
            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (name, val) in resp.headers() {
                if let Ok(text) = val.to_str() {
                    headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|err| DomainError::Http(format!("read body {url}: {err}")))?
            {
                let remaining = max_bytes.saturating_sub(body.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                body.extend_from_slice(&chunk[..take]);
                if body.len() >= max_bytes {
                    break;
                }
            }

            Ok(HttpResponseData {
                url: url.to_owned(),
                status,
                headers,
                body,
            })
        })
    }
}

/// Probes `url`, follows scoped/SSRF-checked redirects, detects bot checkpoints,
/// and optionally harvests JS scripts into `vault`.
///
/// # Errors
///
/// Returns [`DomainError::OutOfScope`], [`DomainError::BlockedIp`],
/// [`DomainError::InvalidInput`], or [`DomainError::Http`] on failure.
pub async fn probe_and_harvest(
    url: &str,
    scope: &Scope,
    dns: &dyn DnsResolver,
    fetcher: &dyn WebFetcher,
    governor: &EgressGovernor,
    options: &WebProbeOptions,
    vault: Option<&Vault>,
) -> Result<WebProbeReport> {
    let landed = fetch_with_redirects(url, scope, dns, fetcher, governor, MAX_HTML_BYTES).await?;
    let security_headers = extract_security_headers(&landed.response.headers);
    let server = landed.response.headers.get("server").cloned();
    let content_type = landed.response.headers.get("content-type").cloned();
    let bot_checkpoint = detect_bot_checkpoint(
        landed.response.status,
        &landed.response.headers,
        &landed.response.body,
    );

    let mut report = WebProbeReport {
        url: url.to_owned(),
        final_url: landed.response.url.clone(),
        host: landed.host,
        ip: landed.ip.to_string(),
        status: landed.response.status,
        title: None,
        server,
        content_type: content_type.clone(),
        redirect_chain: landed.redirect_chain,
        security_headers,
        bot_checkpoint: bot_checkpoint.clone(),
        scripts_found: Vec::new(),
        harvested: Vec::new(),
        vault_sandbox: None,
        vault_snapshot: None,
    };

    if bot_checkpoint.is_some() {
        return Ok(report);
    }

    let body_text = String::from_utf8_lossy(&landed.response.body);
    if is_js_content_type(content_type.as_deref()) {
        report.scripts_found.push(landed.response.url.clone());
        if options.harvest_js {
            let source_map_url = extract_source_map_url(&body_text, &landed.response.url);
            let scripts = vec![CollectedScript {
                url: landed.response.url.clone(),
                inline: false,
                bytes: landed.response.body,
                source_map_url,
            }];
            commit_scripts(&mut report, scripts, options, vault)?;
        }
        return Ok(report);
    }

    report.title = extract_html_title(&body_text);
    let (external_urls, inline_bodies) = extract_script_refs(&landed.response.url, &body_text);
    report.scripts_found = external_urls.clone();

    if options.harvest_js {
        let mut scripts =
            harvest_external_scripts(&external_urls, scope, dns, fetcher, governor, options).await;
        append_inline_scripts(&landed.response.url, &inline_bodies, options, &mut scripts);
        commit_scripts(&mut report, scripts, options, vault)?;
    }
    Ok(report)
}

struct LandedResponse {
    response: HttpResponseData,
    host: String,
    ip: IpAddr,
    redirect_chain: Vec<String>,
}

struct CollectedScript {
    url: String,
    inline: bool,
    bytes: Vec<u8>,
    source_map_url: Option<String>,
}

async fn fetch_with_redirects(
    start_url: &str,
    scope: &Scope,
    dns: &dyn DnsResolver,
    fetcher: &dyn WebFetcher,
    governor: &EgressGovernor,
    max_bytes: usize,
) -> Result<LandedResponse> {
    let mut current = start_url.trim().to_owned();
    let mut chain = Vec::new();

    for _ in 0..=MAX_REDIRECTS {
        let (_, host, _) = parse_url_target(&current)?;
        if let Ok(ip_lit) = host.parse::<IpAddr>() {
            let _ = scope.check_ip(ip_lit)?;
            return Err(DomainError::OutOfScope(host));
        }
        let host = scope.check_domain(&host)?;
        let ip = resolve_allowed_ip(&host, scope, dns).await?;
        let resp = fetch_with_backoff(&current, &host, ip, max_bytes, fetcher, governor).await?;

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp.headers.get("location")
            && let Some(next_url) = resolve_url(&current, loc)
        {
            chain.push(current);
            current = next_url;
            continue;
        }

        return Ok(LandedResponse {
            response: resp,
            host,
            ip,
            redirect_chain: chain,
        });
    }

    Err(DomainError::Http(format!(
        "exceeded {MAX_REDIRECTS} redirects starting from {start_url}"
    )))
}

async fn fetch_with_backoff(
    url: &str,
    host: &str,
    ip: IpAddr,
    max_bytes: usize,
    fetcher: &dyn WebFetcher,
    governor: &EgressGovernor,
) -> Result<HttpResponseData> {
    let ua = governor.user_agent();
    let mut attempt = 0u32;
    loop {
        let _permit = governor.acquire_host(host).await?;
        let resp = fetcher.fetch(url, ip, max_bytes, &ua).await?;
        if matches!(resp.status, 429 | 503) && attempt < MAX_RETRIES_ON_RATE_LIMIT {
            let wait = EgressGovernor::backoff_duration(
                attempt,
                resp.headers.get("retry-after").map(String::as_str),
            );
            tracing::debug!(%url, status = resp.status, wait_ms = wait.as_millis(), "backing off");
            tokio::time::sleep(wait).await;
            attempt += 1;
            continue;
        }
        return Ok(resp);
    }
}

async fn harvest_external_scripts(
    urls: &[String],
    scope: &Scope,
    dns: &dyn DnsResolver,
    fetcher: &dyn WebFetcher,
    governor: &EgressGovernor,
    options: &WebProbeOptions,
) -> Vec<CollectedScript> {
    let mut collected = Vec::new();
    let max_scripts = options.max_scripts_per_site;
    let max_bytes = options.max_script_bytes.max(1024);

    for url in urls.iter().take(max_scripts) {
        let Ok(landed) = fetch_with_redirects(url, scope, dns, fetcher, governor, max_bytes).await
        else {
            continue;
        };
        if !(200..300).contains(&landed.response.status) {
            continue;
        }
        if detect_bot_checkpoint(
            landed.response.status,
            &landed.response.headers,
            &landed.response.body,
        )
        .is_some()
        {
            continue;
        }
        let text = String::from_utf8_lossy(&landed.response.body);
        let source_map_url = extract_source_map_url(&text, &landed.response.url);
        collected.push(CollectedScript {
            url: landed.response.url,
            inline: false,
            bytes: landed.response.body,
            source_map_url,
        });
    }
    collected
}

fn append_inline_scripts(
    page_url: &str,
    inline_bodies: &[String],
    options: &WebProbeOptions,
    collected: &mut Vec<CollectedScript>,
) {
    let max_scripts = options.max_scripts_per_site;
    for (idx, body) in inline_bodies.iter().enumerate() {
        if collected.len() >= max_scripts {
            break;
        }
        if body.len() > options.max_script_bytes {
            continue;
        }
        let bytes = body.as_bytes().to_vec();
        let source_map_url = extract_source_map_url(body, page_url);
        collected.push(CollectedScript {
            url: format!("{page_url}#inline-{idx}"),
            inline: true,
            bytes,
            source_map_url,
        });
    }
}

fn commit_scripts(
    report: &mut WebProbeReport,
    scripts: Vec<CollectedScript>,
    options: &WebProbeOptions,
    vault: Option<&Vault>,
) -> Result<()> {
    if scripts.is_empty() {
        return Ok(());
    }
    let Some(vault) = vault else {
        return Ok(());
    };
    let fallback_sandbox;
    let sandbox_name = if let Some(name) = options
        .vault_sandbox
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        name
    } else {
        fallback_sandbox = default_sandbox_name(&report.host);
        fallback_sandbox.as_str()
    };
    let mut sandbox = vault
        .open_or_create(
            sandbox_name,
            CreateOptions {
                target: Some(report.final_url.clone()),
                ..CreateOptions::default()
            },
        )
        .map_err(|err| DomainError::Http(format!("vault sandbox {sandbox_name:?}: {err}")))?;

    let mut draft = sandbox
        .stage()
        .map_err(|err| DomainError::Http(format!("vault stage: {err}")))?;

    for (idx, script) in scripts.into_iter().enumerate() {
        let size = u64::try_from(script.bytes.len()).unwrap_or(u64::MAX);
        let vpath = if script.inline {
            let base = source_path(&report.final_url)
                .map_err(|err| DomainError::Http(format!("vault inline path: {err}")))?;
            let short = sha256_short(&script.bytes);
            VPath::new(format!("{}.inline-{idx}-{short}.js", base.as_str()))
                .map_err(|err| DomainError::Http(format!("vault inline path: {err}")))?
        } else {
            source_path(&script.url)
                .map_err(|err| DomainError::Http(format!("vault source path: {err}")))?
        };
        let digest = draft
            .put(vpath.clone(), &script.bytes, Kind::Source)
            .map_err(|err| DomainError::Http(format!("vault put {vpath}: {err}")))?;
        report.harvested.push(HarvestedAsset {
            url: script.url,
            vault_path: vpath.into(),
            digest: digest.into(),
            inline: script.inline,
            size,
            source_map_url: script.source_map_url,
        });
    }

    let msg = format!("web harvest {}", report.final_url);
    let committed = draft
        .commit(Some(&msg))
        .map_err(|err| DomainError::Http(format!("vault commit: {err}")))?;
    report.vault_sandbox = Some(sandbox_name.to_owned());
    report.vault_snapshot = Some(committed.id);
    Ok(())
}

fn default_sandbox_name(host: &str) -> String {
    let mut cleaned: String = host
        .trim()
        .trim_start_matches('.')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(128)
        .collect();
    if cleaned.is_empty() {
        cleaned.push_str("recon-web");
    }
    cleaned
}

async fn resolve_allowed_ip(host: &str, scope: &Scope, dns: &dyn DnsResolver) -> Result<IpAddr> {
    let report = dns.resolve(host).await?;
    let mut blocked = None;
    for raw in report.a.iter().chain(&report.aaaa) {
        if let Ok(ip) = raw.parse::<IpAddr>() {
            if scope.allows_ip(ip) {
                return Ok(ip);
            }
            blocked = Some(ip);
        }
    }
    if let Some(ip) = blocked {
        Err(DomainError::BlockedIp(ip.to_string()))
    } else {
        Err(DomainError::Dns(format!("no A/AAAA records for {host}")))
    }
}

/// Extracts `<title>...</title>` text from HTML.
#[must_use]
pub fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let after_open = open + lower[open..].find('>')? + 1;
    let close = lower[after_open..].find("</title>")?;
    let raw = html[after_open..after_open + close].trim();
    let normalized: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!normalized.is_empty()).then_some(normalized)
}

/// Extracts external JS `<script src>` / `<link rel="modulepreload" href>` URLs
/// and non-empty inline JavaScript `<script>` blocks from HTML.
#[must_use]
pub fn extract_script_refs(base_url: &str, html: &str) -> (Vec<String>, Vec<String>) {
    let lower = html.to_ascii_lowercase();
    let mut external = BTreeSet::new();
    let mut inline = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_pos) = lower[cursor..].find("<script") {
        let start = cursor + rel_pos;
        let Some(gt_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..=(start + gt_rel)];
        let after_tag = start + gt_rel + 1;
        let close = lower[after_tag..]
            .find("</script>")
            .map_or(html.len(), |c| after_tag + c);

        let is_js = attr_value(tag, "type").is_none_or(|t| is_js_script_type(&t));
        if is_js {
            if let Some(src) = attr_value(tag, "src") {
                if let Some(resolved) = resolve_url(base_url, &src) {
                    external.insert(resolved);
                }
            } else {
                let body = html[after_tag..close].trim();
                if !body.is_empty() {
                    inline.push(body.to_owned());
                }
            }
        }
        cursor = (close + 9).min(html.len());
    }

    collect_modulepreload_links(base_url, html, &lower, &mut external);
    (external.into_iter().collect(), inline)
}

fn collect_modulepreload_links(
    base_url: &str,
    html: &str,
    lower: &str,
    external: &mut BTreeSet<String>,
) {
    let mut cursor = 0usize;
    while let Some(rel_pos) = lower[cursor..].find("<link") {
        let start = cursor + rel_pos;
        let Some(gt_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..=(start + gt_rel)];
        if attr_value(tag, "rel").is_some_and(|r| r.eq_ignore_ascii_case("modulepreload"))
            && let Some(href) = attr_value(tag, "href")
            && let Some(resolved) = resolve_url(base_url, &href)
        {
            external.insert(resolved);
        }
        cursor = start + gt_rel + 1;
    }
}

/// Extracts `//# sourceMappingURL=...` or `//@ sourceMappingURL=...` from JS source.
#[must_use]
pub fn extract_source_map_url(js: &str, script_url: &str) -> Option<String> {
    for line in js.lines().rev().take(12) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("//# sourceMappingURL=")
            .or_else(|| trimmed.strip_prefix("//@ sourceMappingURL="))
        {
            let target = rest.trim();
            if target.starts_with("data:") {
                return Some("data:".into());
            }
            return resolve_url(script_url, target);
        }
    }
    None
}

/// Filters HTTP response headers down to security-relevant posture headers.
#[must_use]
pub fn extract_security_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    const KEYS: &[&str] = &[
        "strict-transport-security",
        "content-security-policy",
        "content-security-policy-report-only",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "access-control-allow-origin",
        "cross-origin-opener-policy",
        "cross-origin-embedder-policy",
    ];
    let mut out = BTreeMap::new();
    for key in KEYS {
        if let Some(val) = headers.get(*key) {
            out.insert((*key).to_owned(), val.clone());
        }
    }
    out
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{name}=");
    let pos = lower.find(&needle)?;
    if pos > 0 && !lower.as_bytes()[pos - 1].is_ascii_whitespace() {
        return None;
    }
    let rest = tag[pos + needle.len()..].trim_start();
    if let Some(after_q) = rest.strip_prefix('"') {
        let end = after_q.find('"')?;
        return Some(after_q[..end].trim().to_owned());
    }
    if let Some(after_q) = rest.strip_prefix('\'') {
        let end = after_q.find('\'')?;
        return Some(after_q[..end].trim().to_owned());
    }
    let end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '>')
        .unwrap_or(rest.len());
    let val = rest[..end].trim();
    (!val.is_empty()).then(|| val.to_owned())
}

fn is_js_script_type(raw: &str) -> bool {
    let lower = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    lower.is_empty()
        || matches!(
            lower.as_str(),
            "module"
                | "text/javascript"
                | "application/javascript"
                | "application/x-javascript"
                | "text/ecmascript"
                | "application/ecmascript"
        )
}

fn is_js_content_type(raw: Option<&str>) -> bool {
    let Some(ct) = raw else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or(ct)
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "application/javascript"
            | "text/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "text/ecmascript"
    )
}

fn parse_url_target(raw: &str) -> Result<(String, String, u16)> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| DomainError::InvalidInput(format!("URL missing scheme: {raw:?}")))?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(DomainError::InvalidInput(format!(
            "unsupported URL scheme {scheme:?}"
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (inner, tail) = after_open
            .split_once(']')
            .ok_or_else(|| DomainError::InvalidInput(format!("bad IPv6 host in {raw:?}")))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| DomainError::InvalidInput(format!("bad port in {raw:?}")))?,
            None => default_port,
        };
        (inner.to_owned(), port)
    } else if let Some((h, p)) = host_port.split_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidInput(format!("bad port in {raw:?}")))?;
        (h.to_owned(), port)
    } else {
        (host_port.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(DomainError::InvalidInput(format!(
            "URL missing host: {raw:?}"
        )));
    }
    Ok((scheme, host.to_ascii_lowercase(), port))
}

fn resolve_url(base: &str, reference: &str) -> Option<String> {
    let r = reference.trim();
    if r.is_empty()
        || r.starts_with("data:")
        || r.starts_with("javascript:")
        || r.starts_with("mailto:")
        || r.starts_with('#')
    {
        return None;
    }
    if r.starts_with("http://") || r.starts_with("https://") {
        return Some(r.to_owned());
    }
    let (scheme, rest) = base.split_once("://")?;
    if r.starts_with("//") {
        return Some(format!("{scheme}:{r}"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if r.starts_with('/') {
        return Some(format!("{scheme}://{authority}{r}"));
    }
    let path = rest.strip_prefix(authority).unwrap_or("");
    let path = path.split(['?', '#']).next().unwrap_or("");
    let dir = match path.rfind('/') {
        Some(idx) => &path[..=idx],
        None => "/",
    };
    Some(format!("{scheme}://{authority}{dir}{r}"))
}

fn sha256_short(bytes: &[u8]) -> String {
    let sum = digest(&SHA256, bytes);
    let mut out = String::with_capacity(12);
    for byte in sum.as_ref().iter().take(6) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
