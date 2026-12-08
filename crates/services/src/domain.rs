//! gRPC implementation of `ablework.domain.v1.DomainService`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use domain::{
    CertInfo, DnsReport, DomainError, HarvestedAsset, NetworkConfig, NoiseProfile, RdapReport,
    ReconEngine, ReconEvent, ReconMode, ReconRequest, ReconSummary, Scope, SubdomainCandidate,
    SubdomainOptions, TlsReport, WebProbeOptions, WebProbeReport,
};
use graph::GraphStore;
use proto::domain::v1 as pb;
use proto::domain::v1::domain_service_server::{DomainService, DomainServiceServer};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use vault::Vault;

use crate::vault::MAX_MESSAGE_BYTES;

/// Tonic gRPC service backed by [`ReconEngine`], [`Vault`], and [`GraphStore`].
#[derive(Clone)]
pub struct DomainGrpcService {
    default_engine: Arc<ReconEngine>,
    default_network: NetworkConfig,
    vault: Vault,
    graph: GraphStore,
}

impl DomainGrpcService {
    /// Builds a live service using `default_network`, `vault`, and `graph`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if default DNS or HTTP clients fail to initialize.
    pub fn live(
        default_network: NetworkConfig,
        vault: Vault,
        graph: GraphStore,
    ) -> domain::Result<Self> {
        let engine = Arc::new(ReconEngine::live(default_network.clone())?);
        Ok(Self {
            default_engine: engine,
            default_network,
            vault,
            graph,
        })
    }

    /// Wraps a prebuilt [`ReconEngine`] (for custom pipelines or offline tests).
    #[must_use]
    pub fn with_engine(engine: Arc<ReconEngine>, vault: Vault, graph: GraphStore) -> Self {
        let default_network = engine.network().clone();
        Self {
            default_engine: engine,
            default_network,
            vault,
            graph,
        }
    }

    /// Converts this service into a [`DomainServiceServer`] with `64 MiB` message limits.
    #[must_use]
    pub fn into_server(self) -> DomainServiceServer<Self> {
        DomainServiceServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    fn resolve_engine(&self, net: Option<pb::NetworkOptions>) -> Result<Arc<ReconEngine>, Status> {
        let Some(net) = net else {
            return Ok(Arc::clone(&self.default_engine));
        };
        let has_override = !net.dns_resolvers.is_empty()
            || net.proxy_url.is_some()
            || net.timeout_secs.is_some()
            || net.max_concurrency.is_some()
            || net.max_subdomains.is_some();
        if !has_override {
            return Ok(Arc::clone(&self.default_engine));
        }

        let mut cfg = self.default_network.clone();
        if !net.dns_resolvers.is_empty() {
            cfg.dns_resolvers = net
                .dns_resolvers
                .into_iter()
                .map(|raw| parse_resolver_addr(&raw))
                .collect::<Result<Vec<_>, _>>()?;
        }
        if let Some(proxy) = net.proxy_url {
            cfg.proxy_url = (!proxy.trim().is_empty()).then_some(proxy);
        }
        if let Some(timeout) = net.timeout_secs {
            cfg.timeout_secs = timeout.max(1);
        }
        if let Some(conc) = net.max_concurrency {
            cfg.max_concurrency = (conc as usize).max(1);
        }
        if let Some(max_sub) = net.max_subdomains {
            cfg.max_subdomains = (max_sub as usize).max(1);
        }
        ReconEngine::live(cfg)
            .map(Arc::new)
            .map_err(status_from_error)
    }
}

#[tonic::async_trait]
impl DomainService for DomainGrpcService {
    type RunReconStream = ReceiverStream<Result<pb::ReconEvent, Status>>;

    async fn discover_subdomains(
        &self,
        request: Request<pb::DiscoverSubdomainsRequest>,
    ) -> Result<Response<pb::DiscoverSubdomainsResponse>, Status> {
        let req = request.into_inner();
        let engine = self.resolve_engine(req.network)?;
        let scope = scope_or_apex(req.scope, &req.apex)?;
        let mode = mode_from_proto(req.mode)?;
        let options = subdomains_from_proto(req.options);

        let (candidates, warnings) = engine
            .discover_subdomains(&req.apex, &scope, mode, &options)
            .await
            .map_err(status_from_error)?;
        Ok(Response::new(pb::DiscoverSubdomainsResponse {
            candidates: candidates.into_iter().map(candidate_to_proto).collect(),
            warnings,
        }))
    }

    async fn resolve_domain(
        &self,
        request: Request<pb::ResolveDomainRequest>,
    ) -> Result<Response<pb::DnsReport>, Status> {
        let req = request.into_inner();
        let engine = self.resolve_engine(req.network)?;
        let scope = scope_or_apex(req.scope, &req.domain)?;
        let mode = mode_from_proto(req.mode)?;

        let report = engine
            .resolve_domain(&req.domain, &scope, mode)
            .await
            .map_err(status_from_error)?;
        Ok(Response::new(dns_to_proto(report)))
    }

    async fn inspect_tls(
        &self,
        request: Request<pb::InspectTlsRequest>,
    ) -> Result<Response<pb::TlsReport>, Status> {
        let req = request.into_inner();
        let engine = self.resolve_engine(req.network)?;
        let scope = scope_or_apex(req.scope, &req.host)?;
        let mode = mode_from_proto(req.mode)?;
        let port = match req.port {
            Some(p) => u16::try_from(p)
                .map_err(|_| Status::invalid_argument(format!("invalid port {p}")))?,
            None => 443,
        };

        let report = engine
            .inspect_tls(&req.host, port, &scope, mode)
            .await
            .map_err(status_from_error)?;
        Ok(Response::new(tls_to_proto(report)))
    }

    async fn lookup_rdap(
        &self,
        request: Request<pb::LookupRdapRequest>,
    ) -> Result<Response<pb::RdapReport>, Status> {
        let req = request.into_inner();
        let engine = self.resolve_engine(req.network)?;
        let scope = match req.scope {
            Some(s) => scope_from_proto(s)?,
            None if req.query.trim().parse::<std::net::IpAddr>().is_ok() => Scope::default(),
            None => Scope::for_apex(&req.query).map_err(status_from_error)?,
        };

        let report = engine
            .lookup_rdap(&req.query, &scope)
            .await
            .map_err(status_from_error)?;
        Ok(Response::new(rdap_to_proto(report)))
    }

    async fn probe_web(
        &self,
        request: Request<pb::ProbeWebRequest>,
    ) -> Result<Response<pb::WebProbeReport>, Status> {
        let req = request.into_inner();
        let engine = self.resolve_engine(req.network)?;
        let default_host = host_from_url(&req.url);
        let scope = scope_or_apex(req.scope, default_host)?;
        let mode = mode_from_proto(req.mode)?;
        let options = web_options_from_proto(req.options)?;
        let graph = req.index_to_graph.then_some(&self.graph);

        let report = engine
            .probe_web(&req.url, &scope, mode, &options, Some(&self.vault), graph)
            .await
            .map_err(status_from_error)?;
        Ok(Response::new(web_probe_to_proto(report)))
    }

    async fn run_recon(
        &self,
        request: Request<pb::RunReconRequest>,
    ) -> Result<Response<Self::RunReconStream>, Status> {
        let req = request.into_inner();
        let engine = self.resolve_engine(req.network.clone())?;
        let domain_req = build_recon_request(req)?;
        let vault = self.vault.clone();
        let graph = self.graph.clone();

        let (raw_tx, mut raw_rx) = mpsc::channel::<ReconEvent>(128);
        let (grpc_tx, grpc_rx) = mpsc::channel::<Result<pb::ReconEvent, Status>>(128);

        let forward = tokio::spawn(async move {
            while let Some(ev) = raw_rx.recv().await {
                if grpc_tx.send(Ok(event_to_proto(ev))).await.is_err() {
                    break;
                }
            }
            grpc_tx
        });

        tokio::spawn(async move {
            let outcome = engine
                .run_recon(&domain_req, Some(&vault), Some(&graph), Some(&raw_tx))
                .await;
            drop(raw_tx);
            if let Ok(grpc_tx) = forward.await
                && let Err(err) = outcome
            {
                let _ = grpc_tx.send(Err(status_from_error(err))).await;
            }
        });

        Ok(Response::new(ReceiverStream::new(grpc_rx)))
    }
}

fn build_recon_request(req: pb::RunReconRequest) -> Result<ReconRequest, Status> {
    let first_seed = req
        .seeds
        .first()
        .ok_or_else(|| Status::invalid_argument("at least one seed domain is required"))?;
    let scope = scope_or_apex(req.scope, first_seed)?;
    let mode = mode_from_proto(req.mode)?;
    let subdomains = subdomains_from_proto(req.subdomains);
    let web = web_options_from_proto(req.web)?;
    let mut tls_ports = Vec::with_capacity(req.tls_ports.len());
    for port in req.tls_ports {
        let parsed = u16::try_from(port)
            .map_err(|_| Status::invalid_argument(format!("invalid TLS port {port}")))?;
        tls_ports.push(parsed);
    }
    Ok(ReconRequest {
        seeds: req.seeds,
        scope,
        mode,
        subdomains,
        run_dns: req.run_dns,
        run_tls: req.run_tls,
        tls_ports,
        run_rdap: req.run_rdap,
        run_web: req.run_web,
        web,
        index_to_graph: req.index_to_graph,
    })
}

fn host_from_url(raw: &str) -> &str {
    let trimmed = raw.trim();
    let no_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = no_scheme.split(['/', '?', '#']).next().unwrap_or(no_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(bracketed) = host_port.strip_prefix('[')
        && let Some((v6, _)) = bracketed.split_once(']')
    {
        return v6;
    }
    host_port.rsplit_once(':').map_or(host_port, |(h, _)| h)
}

fn noise_profile_from_proto(raw: i32) -> Result<NoiseProfile, Status> {
    match pb::NoiseProfile::try_from(raw) {
        Ok(pb::NoiseProfile::Off | pb::NoiseProfile::Unspecified) => Ok(NoiseProfile::Off),
        Ok(pb::NoiseProfile::Stealth) => Ok(NoiseProfile::Stealth),
        Ok(pb::NoiseProfile::Normal) => Ok(NoiseProfile::Normal),
        Ok(pb::NoiseProfile::Aggressive) => Ok(NoiseProfile::Aggressive),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid NoiseProfile: {raw}"
        ))),
    }
}

fn web_options_from_proto(opts: Option<pb::WebProbeOptions>) -> Result<WebProbeOptions, Status> {
    let Some(opts) = opts else {
        return Ok(WebProbeOptions::default());
    };
    let defaults = WebProbeOptions::default();
    let schemes = if opts.schemes.is_empty() {
        defaults.schemes
    } else {
        opts.schemes
    };
    let max_scripts_per_site = if opts.max_scripts_per_site == 0 {
        defaults.max_scripts_per_site
    } else {
        usize::try_from(opts.max_scripts_per_site).unwrap_or(usize::MAX)
    };
    let max_script_bytes = if opts.max_script_bytes == 0 {
        defaults.max_script_bytes
    } else {
        usize::try_from(opts.max_script_bytes).unwrap_or(usize::MAX)
    };
    Ok(WebProbeOptions {
        schemes,
        harvest_js: opts.harvest_js,
        max_scripts_per_site,
        max_script_bytes,
        noise_profile: noise_profile_from_proto(opts.noise_profile)?,
        assessment_tag: opts.assessment_tag,
        vault_sandbox: opts.vault_sandbox,
    })
}

fn scope_or_apex(scope: Option<pb::Scope>, apex: &str) -> Result<Scope, Status> {
    match scope {
        Some(s) => scope_from_proto(s),
        None => Scope::for_apex(apex).map_err(status_from_error),
    }
}

fn scope_from_proto(scope: pb::Scope) -> Result<Scope, Status> {
    Scope::new(
        scope.allow_exact,
        scope.allow_suffixes,
        scope.deny_hosts,
        scope.allow_private_ips,
    )
    .map_err(status_from_error)
}

fn mode_from_proto(raw: i32) -> Result<ReconMode, Status> {
    match pb::ReconMode::try_from(raw) {
        Ok(pb::ReconMode::PassiveOnly) => Ok(ReconMode::PassiveOnly),
        Ok(pb::ReconMode::DnsOnly) => Ok(ReconMode::DnsOnly),
        Ok(pb::ReconMode::Full | pb::ReconMode::Unspecified) => Ok(ReconMode::Full),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid ReconMode: {raw}"
        ))),
    }
}

fn subdomains_from_proto(opts: Option<pb::SubdomainOptions>) -> SubdomainOptions {
    let Some(opts) = opts else {
        return SubdomainOptions::default();
    };
    SubdomainOptions {
        enable_ct: opts.enable_ct,
        enable_dns_pivots: opts.enable_dns_pivots,
        enable_tls_san_pivots: opts.enable_tls_san_pivots,
        enable_permutations: opts.enable_permutations,
        wordlist: opts.wordlist,
        use_default_wordlist: opts.use_default_wordlist,
        filter_wildcards: opts.filter_wildcards,
    }
}

fn parse_resolver_addr(raw: &str) -> Result<SocketAddr, Status> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(Status::invalid_argument(format!(
        "invalid DNS resolver address {raw:?}"
    )))
}

fn candidate_to_proto(cand: SubdomainCandidate) -> pb::SubdomainCandidate {
    pb::SubdomainCandidate {
        domain: cand.domain,
        sources: cand.sources,
    }
}

fn dns_to_proto(report: DnsReport) -> pb::DnsReport {
    pb::DnsReport {
        domain: report.domain,
        a: report.a,
        aaaa: report.aaaa,
        cname: report.cname,
        ns: report.ns,
        mx: report
            .mx
            .into_iter()
            .map(|m| pb::MxRecord {
                preference: u32::from(m.preference),
                exchange: m.exchange,
            })
            .collect(),
        txt: report.txt,
        caa: report.caa,
        srv: report.srv,
        dangling_cname: report.dangling_cname,
        txt_signals: report
            .txt_signals
            .into_iter()
            .map(|s| pb::TxtSignal {
                provider: s.provider,
                kind: s.kind,
                raw: s.raw,
            })
            .collect(),
    }
}

fn tls_to_proto(report: TlsReport) -> pb::TlsReport {
    pb::TlsReport {
        host: report.host,
        port: u32::from(report.port),
        ip: report.ip,
        verified: report.verified,
        chain: report.chain.into_iter().map(cert_to_proto).collect(),
    }
}

fn cert_to_proto(cert: CertInfo) -> pb::CertInfo {
    pb::CertInfo {
        sha256: cert.sha256,
        subject_cn: cert.subject_cn,
        subject_org: cert.subject_org,
        issuer_cn: cert.issuer_cn,
        issuer_org: cert.issuer_org,
        not_before: cert.not_before,
        not_after: cert.not_after,
        sans: cert.sans,
        is_ca: cert.is_ca,
    }
}

fn rdap_to_proto(report: RdapReport) -> pb::RdapReport {
    pb::RdapReport {
        query: report.query,
        object_class: report.object_class,
        handle: report.handle,
        name: report.name,
        registrar: report.registrar,
        organization: report.organization,
        country: report.country,
        cidr: report.cidr,
        asn: report.asn,
        status: report.status,
        nameservers: report.nameservers,
        registered_at: report.registered_at,
        expires_at: report.expires_at,
    }
}

fn web_probe_to_proto(report: WebProbeReport) -> pb::WebProbeReport {
    pb::WebProbeReport {
        url: report.url,
        final_url: report.final_url,
        host: report.host,
        ip: report.ip,
        status: u32::from(report.status),
        title: report.title,
        server: report.server,
        content_type: report.content_type,
        redirect_chain: report.redirect_chain,
        security_headers: report
            .security_headers
            .into_iter()
            .collect::<HashMap<_, _>>(),
        bot_checkpoint: report.bot_checkpoint.map(|cp| pb::BotCheckpoint {
            vendor: cp.vendor,
            reason: cp.reason,
        }),
        scripts_found: report.scripts_found,
        harvested: report.harvested.into_iter().map(asset_to_proto).collect(),
        vault_sandbox: report.vault_sandbox,
        vault_snapshot: report.vault_snapshot,
    }
}

fn asset_to_proto(asset: HarvestedAsset) -> pb::HarvestedAsset {
    pb::HarvestedAsset {
        url: asset.url,
        vault_path: asset.vault_path,
        digest: asset.digest,
        inline: asset.inline,
        size: asset.size,
        source_map_url: asset.source_map_url,
    }
}

fn summary_to_proto(summary: &ReconSummary) -> pb::ReconSummary {
    pb::ReconSummary {
        subdomains_found: summary.subdomains_found as u64,
        dns_resolved: summary.dns_resolved as u64,
        tls_inspected: summary.tls_inspected as u64,
        rdap_fetched: summary.rdap_fetched as u64,
        web_probed: summary.web_probed as u64,
        scripts_harvested: summary.scripts_harvested as u64,
        facts_upserted: summary.facts_upserted as u64,
        warnings: summary.warnings as u64,
    }
}

fn event_to_proto(ev: ReconEvent) -> pb::ReconEvent {
    let payload = match ev {
        ReconEvent::StageStarted { stage, detail } => {
            pb::recon_event::Event::StageStarted(pb::StageStarted { stage, detail })
        }
        ReconEvent::SubdomainFound(cand) => {
            pb::recon_event::Event::SubdomainFound(candidate_to_proto(cand))
        }
        ReconEvent::DnsResolved(dns) => pb::recon_event::Event::DnsResolved(dns_to_proto(dns)),
        ReconEvent::TlsInspected(tls) => pb::recon_event::Event::TlsInspected(tls_to_proto(tls)),
        ReconEvent::RdapFetched(rdap) => pb::recon_event::Event::RdapFetched(rdap_to_proto(rdap)),
        ReconEvent::WebProbed(web) => pb::recon_event::Event::WebProbed(web_probe_to_proto(web)),
        ReconEvent::GraphUpdated {
            revision,
            edges_upserted,
        } => pb::recon_event::Event::GraphUpdated(pb::GraphUpdated {
            revision,
            edges_upserted: edges_upserted as u64,
        }),
        ReconEvent::Warning { stage, message } => {
            pb::recon_event::Event::Warning(pb::ReconWarning { stage, message })
        }
        ReconEvent::Completed(summary) => {
            pb::recon_event::Event::Completed(summary_to_proto(&summary))
        }
    };
    pb::ReconEvent {
        event: Some(payload),
    }
}

// Passed directly as a function item to `Result::map_err`.
#[allow(clippy::needless_pass_by_value)]
fn status_from_error(error: DomainError) -> Status {
    match &error {
        DomainError::OutOfScope(_) | DomainError::BlockedIp(_) | DomainError::ModeDisallowed(_) => {
            Status::permission_denied(error.to_string())
        }
        DomainError::InvalidInput(_) => Status::invalid_argument(error.to_string()),
        DomainError::Timeout(_) => Status::deadline_exceeded(error.to_string()),
        DomainError::Dns(_) | DomainError::Tls(_) | DomainError::Http(_) | DomainError::Rdap(_) => {
            Status::unavailable(error.to_string())
        }
        DomainError::Graph(_) => Status::internal(error.to_string()),
    }
}
