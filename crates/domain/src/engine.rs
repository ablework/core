//! Staged, scope-enforced domain reconnaissance orchestrator (`ReconEngine`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use graph::{FactBatch, GraphStore};
use schema::{normalize_domain, strip_wildcard_prefix};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use vault::Vault;

use crate::dns::{
    DnsReport, DnsResolver, HickoryDnsResolver, WildcardProfile, detect_wildcard,
    extract_dns_pivot_hosts, parse_txt_records,
};
use crate::egress::EgressGovernor;
use crate::error::{DomainError, Result};
use crate::graph_emit::{emit_dns, emit_rdap, emit_subdomains, emit_tls, emit_web_probe};
use crate::rdap::{HttpRdapClient, RdapClient, RdapReport};
use crate::scope::{NetworkConfig, ReconMode, Scope};
use crate::subdomains::{
    CertspotterSource, CrtShSource, HttpTextFetcher, ReqwestFetcher, SubdomainCandidate,
    SubdomainOptions, SubdomainSource, expand_wordlist, generate_permutations,
};
use crate::tls::{RustlsTlsInspector, TlsInspector, TlsReport};
use crate::web::{
    ReqwestWebFetcher, WebFetcher, WebProbeOptions, WebProbeReport, probe_and_harvest,
};

/// Input configuration for one full [`ReconEngine::run_recon`] execution.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconRequest {
    pub seeds: Vec<String>,
    pub scope: Scope,
    pub mode: ReconMode,
    pub subdomains: SubdomainOptions,
    pub run_dns: bool,
    pub run_tls: bool,
    pub tls_ports: Vec<u16>,
    pub run_rdap: bool,
    pub run_web: bool,
    pub web: WebProbeOptions,
    pub index_to_graph: bool,
}

/// Summary counters returned when a recon job finishes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconSummary {
    pub subdomains_found: usize,
    pub dns_resolved: usize,
    pub tls_inspected: usize,
    pub rdap_fetched: usize,
    pub web_probed: usize,
    pub scripts_harvested: usize,
    pub facts_upserted: usize,
    pub warnings: usize,
}

/// Progress event emitted during [`ReconEngine::run_recon`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconEvent {
    StageStarted {
        stage: String,
        detail: String,
    },
    SubdomainFound(SubdomainCandidate),
    DnsResolved(DnsReport),
    TlsInspected(TlsReport),
    RdapFetched(RdapReport),
    WebProbed(WebProbeReport),
    GraphUpdated {
        revision: u64,
        edges_upserted: usize,
    },
    Warning {
        stage: String,
        message: String,
    },
    Completed(ReconSummary),
}

/// Coordinates passive CT discovery, DNS resolution, TLS inspection, RDAP
/// enrichment, and optional `GraphStore` indexing under strict scope rules.
#[derive(Clone)]
pub struct ReconEngine {
    dns: Arc<dyn DnsResolver>,
    tls: Arc<dyn TlsInspector>,
    sources: Vec<Arc<dyn SubdomainSource>>,
    rdap: Arc<dyn RdapClient>,
    web: Arc<dyn WebFetcher>,
    network: NetworkConfig,
}

impl ReconEngine {
    /// Builds a live pure-Rust engine using `network` settings.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Dns`] or [`DomainError::Http`] if client
    /// construction fails.
    pub fn live(network: NetworkConfig) -> Result<Self> {
        let timeout = Duration::from_secs(network.timeout_secs.max(1));
        let dns: Arc<dyn DnsResolver> =
            Arc::new(HickoryDnsResolver::new(&network.dns_resolvers, timeout)?);
        let tls: Arc<dyn TlsInspector> = Arc::new(RustlsTlsInspector::new(timeout));
        let fetcher: Arc<dyn HttpTextFetcher> =
            Arc::new(ReqwestFetcher::new(network.proxy_url.as_deref(), timeout)?);
        let sources: Vec<Arc<dyn SubdomainSource>> = vec![
            Arc::new(CrtShSource::new(Arc::clone(&fetcher))),
            Arc::new(CertspotterSource::new(Arc::clone(&fetcher))),
        ];
        let rdap: Arc<dyn RdapClient> = Arc::new(HttpRdapClient::new(fetcher));
        let web: Arc<dyn WebFetcher> =
            Arc::new(ReqwestWebFetcher::new(network.proxy_url.clone(), timeout));
        Ok(Self {
            dns,
            tls,
            sources,
            rdap,
            web,
            network,
        })
    }

    /// Builds an engine from injected implementations (for offline tests or
    /// custom proxies/sources).
    #[must_use]
    pub fn custom(
        dns: Arc<dyn DnsResolver>,
        tls: Arc<dyn TlsInspector>,
        sources: Vec<Arc<dyn SubdomainSource>>,
        rdap: Arc<dyn RdapClient>,
        network: NetworkConfig,
    ) -> Self {
        let timeout = Duration::from_secs(network.timeout_secs.max(1));
        let web: Arc<dyn WebFetcher> =
            Arc::new(ReqwestWebFetcher::new(network.proxy_url.clone(), timeout));
        Self {
            dns,
            tls,
            sources,
            rdap,
            web,
            network,
        }
    }

    /// Replaces the HTTP web fetcher (used by tests or custom proxy layers).
    #[must_use]
    pub fn with_web_fetcher(mut self, web: Arc<dyn WebFetcher>) -> Self {
        self.web = web;
        self
    }

    /// Returns the engine's network configuration.
    #[must_use]
    pub fn network(&self) -> &NetworkConfig {
        &self.network
    }

    /// Discovers in-scope subdomains for `apex`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::OutOfScope`] if `apex` is not in scope, or
    /// [`DomainError::InvalidInput`] if `apex` is malformed.
    pub async fn discover_subdomains(
        &self,
        apex: &str,
        scope: &Scope,
        mode: ReconMode,
        options: &SubdomainOptions,
    ) -> Result<(Vec<SubdomainCandidate>, Vec<String>)> {
        let apex = scope.check_domain(apex)?;
        let mut by_host: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        by_host
            .entry(apex.clone())
            .or_default()
            .insert("seed".into());
        let mut warnings = Vec::new();

        if options.enable_ct {
            for source in &self.sources {
                match source.discover(&apex).await {
                    Ok(hosts) => record_candidates(&mut by_host, hosts, source.name(), scope),
                    Err(err) => warnings.push(format!("{}: {err}", source.name())),
                }
            }
        }

        if mode != ReconMode::PassiveOnly {
            let word_hosts = expand_wordlist(&apex, options);
            record_candidates(&mut by_host, word_hosts, "wordlist", scope);
        }

        let max = self.network.max_subdomains.max(1);
        let candidates = by_host
            .into_iter()
            .take(max)
            .map(|(domain, sources)| SubdomainCandidate {
                domain,
                sources: sources.into_iter().collect(),
            })
            .collect();
        Ok((candidates, warnings))
    }

    /// Resolves DNS records for one in-scope `domain`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ModeDisallowed`] in [`ReconMode::PassiveOnly`],
    /// [`DomainError::OutOfScope`], or [`DomainError::Dns`].
    pub async fn resolve_domain(
        &self,
        domain: &str,
        scope: &Scope,
        mode: ReconMode,
    ) -> Result<DnsReport> {
        if mode == ReconMode::PassiveOnly {
            return Err(DomainError::ModeDisallowed(
                "DNS requires DnsOnly or Full mode",
            ));
        }
        let domain = scope.check_domain(domain)?;
        let report = self.dns.resolve(&domain).await?;
        Ok(enrich_dns_report(report))
    }

    /// Inspects the TLS certificate presented by `host:port` (resolving DNS
    /// first and verifying the target IP passes the SSRF guard).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ModeDisallowed`], [`DomainError::OutOfScope`],
    /// [`DomainError::BlockedIp`], or [`DomainError::Tls`].
    pub async fn inspect_tls(
        &self,
        host: &str,
        port: u16,
        scope: &Scope,
        mode: ReconMode,
    ) -> Result<TlsReport> {
        if mode != ReconMode::Full {
            return Err(DomainError::ModeDisallowed(
                "TLS inspection requires Full mode",
            ));
        }
        let host = scope.check_domain(host)?;
        let dns = self.dns.resolve(&host).await?;
        let ip = pick_allowed_ip(&dns, scope)?;
        self.tls.inspect(&host, port, ip).await
    }

    /// Fetches RDAP registration metadata for an in-scope domain or allowed IP.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`], [`DomainError::OutOfScope`],
    /// [`DomainError::BlockedIp`], or [`DomainError::Rdap`].
    pub async fn lookup_rdap(&self, query: &str, scope: &Scope) -> Result<RdapReport> {
        let trimmed = query.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            let ip = scope.check_ip(ip)?;
            return self.rdap.lookup_ip(ip).await;
        }
        let host = scope.check_domain(trimmed)?;
        self.rdap.lookup_domain(&host).await
    }

    /// Probes one HTTP(S) `url`, enforces scope/SSRF on every redirect, detects
    /// bot checkpoints, optionally harvests JS into `vault`, and indexes into `graph`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ModeDisallowed`], [`DomainError::OutOfScope`],
    /// [`DomainError::BlockedIp`], [`DomainError::Http`], or [`DomainError::Graph`].
    pub async fn probe_web(
        &self,
        url: &str,
        scope: &Scope,
        mode: ReconMode,
        options: &WebProbeOptions,
        vault: Option<&Vault>,
        graph: Option<&GraphStore>,
    ) -> Result<WebProbeReport> {
        if mode != ReconMode::Full {
            return Err(DomainError::ModeDisallowed(
                "web probing requires Full mode",
            ));
        }
        let governor = EgressGovernor::new(options.noise_profile, options.assessment_tag.clone());
        let report = probe_and_harvest(
            url,
            scope,
            self.dns.as_ref(),
            self.web.as_ref(),
            &governor,
            options,
            vault,
        )
        .await?;
        if let Some(graph) = graph {
            let batch = emit_web_probe(&report)?;
            if !batch.entities.is_empty() || !batch.edges.is_empty() {
                graph.upsert_batch(&batch)?;
            }
        }
        Ok(report)
    }

    /// Executes the full scoped recon pipeline, optionally streaming events,
    /// harvesting scripts into `vault`, and indexing facts into `graph`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] when `seeds` is empty,
    /// [`DomainError::OutOfScope`] if a seed is out of scope, or
    /// [`DomainError::Graph`] if graph indexing fails.
    #[tracing::instrument(skip_all, fields(seeds = req.seeds.len(), mode = ?req.mode))]
    pub async fn run_recon(
        &self,
        req: &ReconRequest,
        vault: Option<&Vault>,
        graph: Option<&GraphStore>,
        events: Option<&mpsc::Sender<ReconEvent>>,
    ) -> Result<ReconSummary> {
        if req.seeds.is_empty() {
            return Err(DomainError::InvalidInput(
                "at least one seed domain is required".into(),
            ));
        }
        let mut seeds = Vec::with_capacity(req.seeds.len());
        for seed in &req.seeds {
            seeds.push(req.scope.check_domain(seed)?);
        }

        let mut ctx = RunContext {
            engine: self,
            req,
            vault,
            graph,
            events,
            summary: ReconSummary::default(),
            dns_reports: BTreeMap::new(),
            wildcards: Vec::new(),
        };

        let candidates = ctx.stage_subdomains(&seeds).await?;
        let host_list: Vec<String> = candidates.into_iter().map(|c| c.domain).collect();

        if req.run_dns && req.mode != ReconMode::PassiveOnly {
            ctx.stage_dns(&seeds, &host_list).await?;
        }
        if req.run_tls && req.mode == ReconMode::Full {
            ctx.stage_tls().await?;
        }
        if req.run_rdap {
            ctx.stage_rdap(&seeds).await?;
        }
        if req.run_web && req.mode == ReconMode::Full {
            ctx.stage_web().await?;
        }

        let final_summary = ctx.summary.clone();
        emit_event(events, ReconEvent::Completed(final_summary.clone())).await;
        Ok(final_summary)
    }
}

struct RunContext<'a> {
    engine: &'a ReconEngine,
    req: &'a ReconRequest,
    vault: Option<&'a Vault>,
    graph: Option<&'a GraphStore>,
    events: Option<&'a mpsc::Sender<ReconEvent>>,
    summary: ReconSummary,
    dns_reports: BTreeMap<String, DnsReport>,
    wildcards: Vec<WildcardProfile>,
}

impl RunContext<'_> {
    async fn stage_subdomains(&mut self, seeds: &[String]) -> Result<Vec<SubdomainCandidate>> {
        emit_event(
            self.events,
            ReconEvent::StageStarted {
                stage: "subdomains".into(),
                detail: format!("{} seed(s)", seeds.len()),
            },
        )
        .await;

        let mut merged: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for apex in seeds {
            let (found, warnings) = self
                .engine
                .discover_subdomains(apex, &self.req.scope, self.req.mode, &self.req.subdomains)
                .await?;
            for warning in warnings {
                self.warn("subdomains", warning).await;
            }
            for cand in &found {
                let slot = merged.entry(cand.domain.clone()).or_default();
                slot.extend(cand.sources.iter().cloned());
            }
            let batch = emit_subdomains(apex, &found)?;
            self.persist_batch(&batch).await?;
        }

        let out: Vec<SubdomainCandidate> = merged
            .into_iter()
            .take(self.engine.network.max_subdomains.max(1))
            .map(|(domain, sources)| SubdomainCandidate {
                domain,
                sources: sources.into_iter().collect(),
            })
            .collect();
        self.summary.subdomains_found = out.len();
        for cand in &out {
            emit_event(self.events, ReconEvent::SubdomainFound(cand.clone())).await;
        }
        Ok(out)
    }

    async fn stage_dns(&mut self, seeds: &[String], initial_hosts: &[String]) -> Result<()> {
        emit_event(
            self.events,
            ReconEvent::StageStarted {
                stage: "dns".into(),
                detail: format!("{} host(s)", initial_hosts.len()),
            },
        )
        .await;

        if self.req.subdomains.filter_wildcards {
            for apex in seeds {
                self.wildcards
                    .push(detect_wildcard(self.engine.dns.as_ref(), apex).await);
            }
        }

        self.resolve_batch(initial_hosts).await?;

        if self.req.subdomains.enable_dns_pivots {
            let pivots = self.collect_dns_pivots();
            self.resolve_batch(&pivots).await?;
        }
        if self.req.subdomains.enable_permutations {
            let known: Vec<String> = self.dns_reports.keys().cloned().collect();
            let mut perms = Vec::new();
            for apex in seeds {
                perms.extend(generate_permutations(
                    apex,
                    &known,
                    self.engine.network.max_subdomains,
                ));
            }
            self.resolve_batch(&perms).await?;
        }
        Ok(())
    }

    async fn resolve_batch(&mut self, hosts: &[String]) -> Result<()> {
        let mut pending = Vec::new();
        for host in hosts {
            if !self.dns_reports.contains_key(host) && self.req.scope.allows_domain(host) {
                pending.push(host.clone());
            }
        }
        if pending.is_empty() {
            return Ok(());
        }

        let sem = Arc::new(Semaphore::new(self.engine.network.max_concurrency.max(1)));
        let mut set = JoinSet::new();
        for host in pending {
            let dns = Arc::clone(&self.engine.dns);
            let permit_sem = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                let res = dns.resolve(&host).await;
                (host, res)
            });
        }

        while let Some(joined) = set.join_next().await {
            let Ok((host, res)) = joined else {
                continue;
            };
            match res {
                Ok(report) => {
                    let report = enrich_dns_report(report);
                    if self
                        .wildcards
                        .iter()
                        .any(|wc| wc.is_wildcard_match(&report))
                    {
                        continue;
                    }
                    let batch = emit_dns(&report)?;
                    self.persist_batch(&batch).await?;
                    self.summary.dns_resolved += 1;
                    emit_event(self.events, ReconEvent::DnsResolved(report.clone())).await;
                    self.dns_reports.insert(host, report);
                }
                Err(err) => self.warn("dns", format!("{host}: {err}")).await,
            }
        }
        Ok(())
    }

    fn collect_dns_pivots(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        for report in self.dns_reports.values() {
            for host in extract_dns_pivot_hosts(report) {
                if self.req.scope.allows_domain(&host) && !self.dns_reports.contains_key(&host) {
                    out.insert(host);
                }
            }
        }
        out.into_iter().collect()
    }

    async fn stage_tls(&mut self) -> Result<()> {
        let ports = if self.req.tls_ports.is_empty() {
            vec![443]
        } else {
            self.req.tls_ports.clone()
        };
        let targets: Vec<(String, IpAddr)> = self
            .dns_reports
            .iter()
            .filter_map(|(host, report)| {
                pick_allowed_ip(report, &self.req.scope)
                    .ok()
                    .map(|ip| (host.clone(), ip))
            })
            .collect();

        emit_event(
            self.events,
            ReconEvent::StageStarted {
                stage: "tls".into(),
                detail: format!("{} host(s)", targets.len()),
            },
        )
        .await;

        let sem = Arc::new(Semaphore::new(self.engine.network.max_concurrency.max(1)));
        let mut set = JoinSet::new();
        for (host, ip) in targets {
            for &port in &ports {
                let tls = Arc::clone(&self.engine.tls);
                let permit_sem = Arc::clone(&sem);
                let host = host.clone();
                set.spawn(async move {
                    let _permit = permit_sem.acquire_owned().await;
                    let res = tls.inspect(&host, port, ip).await;
                    (host, port, res)
                });
            }
        }

        let mut san_pivots = BTreeSet::new();
        while let Some(joined) = set.join_next().await {
            let Ok((host, port, res)) = joined else {
                continue;
            };
            match res {
                Ok(report) => {
                    if self.req.subdomains.enable_tls_san_pivots {
                        for cert in &report.chain {
                            for san in &cert.sans {
                                if let Some(norm) = normalize_domain(strip_wildcard_prefix(san))
                                    && self.req.scope.allows_domain(&norm)
                                    && !self.dns_reports.contains_key(&norm)
                                {
                                    san_pivots.insert(norm);
                                }
                            }
                        }
                    }
                    let batch = emit_tls(&report)?;
                    self.persist_batch(&batch).await?;
                    self.summary.tls_inspected += 1;
                    emit_event(self.events, ReconEvent::TlsInspected(report)).await;
                }
                Err(err) => self.warn("tls", format!("{host}:{port}: {err}")).await,
            }
        }

        if !san_pivots.is_empty() && self.req.run_dns {
            let pivots: Vec<String> = san_pivots.into_iter().collect();
            self.resolve_batch(&pivots).await?;
        }
        Ok(())
    }

    async fn stage_rdap(&mut self, seeds: &[String]) -> Result<()> {
        let mut ips = BTreeSet::new();
        for report in self.dns_reports.values() {
            for raw in report.a.iter().chain(&report.aaaa) {
                if let Ok(ip) = raw.parse::<IpAddr>()
                    && self.req.scope.allows_ip(ip)
                {
                    ips.insert(ip);
                }
            }
        }

        emit_event(
            self.events,
            ReconEvent::StageStarted {
                stage: "rdap".into(),
                detail: format!("{} domain(s), {} ip(s)", seeds.len(), ips.len()),
            },
        )
        .await;

        for domain in seeds {
            match self.engine.rdap.lookup_domain(domain).await {
                Ok(report) => self.record_rdap(report).await?,
                Err(err) => self.warn("rdap", format!("{domain}: {err}")).await,
            }
        }
        for ip in ips {
            match self.engine.rdap.lookup_ip(ip).await {
                Ok(report) => self.record_rdap(report).await?,
                Err(err) => self.warn("rdap", format!("{ip}: {err}")).await,
            }
        }
        Ok(())
    }

    async fn record_rdap(&mut self, report: RdapReport) -> Result<()> {
        let batch = emit_rdap(&report)?;
        self.persist_batch(&batch).await?;
        self.summary.rdap_fetched += 1;
        emit_event(self.events, ReconEvent::RdapFetched(report)).await;
        Ok(())
    }

    async fn stage_web(&mut self) -> Result<()> {
        let hosts: Vec<String> = self
            .dns_reports
            .iter()
            .filter_map(|(host, report)| {
                pick_allowed_ip(report, &self.req.scope)
                    .ok()
                    .map(|_| host.clone())
            })
            .collect();
        if hosts.is_empty() {
            return Ok(());
        }

        emit_event(
            self.events,
            ReconEvent::StageStarted {
                stage: "web".into(),
                detail: format!("{} host(s)", hosts.len()),
            },
        )
        .await;

        let schemes = if self.req.web.schemes.is_empty() {
            vec!["https".into(), "http".into()]
        } else {
            self.req.web.schemes.clone()
        };
        let governor = EgressGovernor::new(
            self.req.web.noise_profile,
            self.req.web.assessment_tag.clone(),
        );

        for host in hosts {
            let mut last_err = None;
            let mut probed = None;
            for scheme in &schemes {
                let url = format!("{scheme}://{host}/");
                match probe_and_harvest(
                    &url,
                    &self.req.scope,
                    self.engine.dns.as_ref(),
                    self.engine.web.as_ref(),
                    &governor,
                    &self.req.web,
                    self.vault,
                )
                .await
                {
                    Ok(report) => {
                        probed = Some(report);
                        break;
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            match probed {
                Some(report) => {
                    let batch = emit_web_probe(&report)?;
                    self.persist_batch(&batch).await?;
                    self.summary.web_probed += 1;
                    self.summary.scripts_harvested += report.harvested.len();
                    emit_event(self.events, ReconEvent::WebProbed(report)).await;
                }
                None => {
                    if let Some(err) = last_err {
                        self.warn("web", format!("{host}: {err}")).await;
                    }
                }
            }
        }
        Ok(())
    }

    async fn persist_batch(&mut self, batch: &FactBatch) -> Result<()> {
        if !self.req.index_to_graph {
            return Ok(());
        }
        let Some(graph) = self.graph else {
            return Ok(());
        };
        if batch.entities.is_empty() && batch.edges.is_empty() {
            return Ok(());
        }
        let res = graph.upsert_batch(batch)?;
        self.summary.facts_upserted += res.edges_upserted;
        emit_event(
            self.events,
            ReconEvent::GraphUpdated {
                revision: res.revision,
                edges_upserted: res.edges_upserted,
            },
        )
        .await;
        Ok(())
    }

    async fn warn(&mut self, stage: &str, message: String) {
        self.summary.warnings += 1;
        tracing::warn!(%stage, %message, "recon stage warning");
        emit_event(
            self.events,
            ReconEvent::Warning {
                stage: stage.to_owned(),
                message,
            },
        )
        .await;
    }
}

fn record_candidates(
    by_host: &mut BTreeMap<String, BTreeSet<String>>,
    hosts: Vec<String>,
    source: &str,
    scope: &Scope,
) {
    for host in hosts {
        if let Some(norm) = normalize_domain(&host)
            && scope.allows_domain(&norm)
        {
            by_host.entry(norm).or_default().insert(source.to_owned());
        }
    }
}

fn pick_allowed_ip(report: &DnsReport, scope: &Scope) -> Result<IpAddr> {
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
        Err(DomainError::Dns(format!(
            "no A/AAAA records for {}",
            report.domain
        )))
    }
}

fn enrich_dns_report(mut report: DnsReport) -> DnsReport {
    if report.txt_signals.is_empty() && !report.txt.is_empty() {
        let (signals, _) = parse_txt_records(&report.txt);
        report.txt_signals = signals;
    }
    report
}

async fn emit_event(tx: Option<&mpsc::Sender<ReconEvent>>, event: ReconEvent) {
    if let Some(tx) = tx {
        let _ = tx.send(event).await;
    }
}
