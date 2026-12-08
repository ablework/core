use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use domain::{
    CertInfo, DnsReport, DnsResolver, DomainError, HttpRdapClient, HttpResponseData,
    HttpTextFetcher, NetworkConfig, RdapClient, ReconEngine, SubdomainSource, TlsInspector,
    TlsReport, WebFetcher, parse_certspotter_json, parse_crtsh_json,
};
use graph::GraphStore;
use proto::domain::v1 as pb;
use proto::domain::v1::domain_service_client::DomainServiceClient;
use proto::graph::v1 as pb_graph;
use proto::graph::v1::graph_service_client::GraphServiceClient;
use services::{MAX_MESSAGE_BYTES, serve_with_engine_on_listener};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::Code;
use tonic::transport::Channel;
use vault::Vault;

type TestResult = Result<(), Box<dyn Error>>;

struct MockDns {
    records: BTreeMap<String, DnsReport>,
}

impl DnsResolver for MockDns {
    fn resolve<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = domain::Result<DnsReport>> + Send + 'a>> {
        Box::pin(async move {
            self.records
                .get(domain)
                .cloned()
                .ok_or_else(|| DomainError::Dns(format!("NXDOMAIN {domain}")))
        })
    }
}

struct MockTls {
    reports: BTreeMap<String, TlsReport>,
}

impl TlsInspector for MockTls {
    fn inspect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = domain::Result<TlsReport>> + Send + 'a>> {
        Box::pin(async move {
            let mut report = self
                .reports
                .get(host)
                .cloned()
                .ok_or_else(|| DomainError::Tls(format!("no cert for {host}")))?;
            report.port = port;
            report.ip = ip.to_string();
            Ok(report)
        })
    }
}

struct MockFetcher {
    responses: BTreeMap<String, String>,
}

impl HttpTextFetcher for MockFetcher {
    fn get_text<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = domain::Result<String>> + Send + 'a>> {
        Box::pin(async move {
            self.responses
                .get(url)
                .or_else(|| self.responses.get(url.trim_end_matches('/')))
                .cloned()
                .ok_or_else(|| DomainError::Http(format!("404 {url}")))
        })
    }
}

struct MockCt(Arc<dyn HttpTextFetcher>);

impl SubdomainSource for MockCt {
    fn name(&self) -> &'static str {
        "ct:crt.sh"
    }

    fn discover<'a>(
        &'a self,
        apex: &'a str,
    ) -> Pin<Box<dyn Future<Output = domain::Result<Vec<String>>> + Send + 'a>> {
        Box::pin(async move {
            let body = self
                .0
                .get_text(&format!("https://crt.sh/?q=%25.{apex}&output=json"))
                .await?;
            parse_crtsh_json(&body)
        })
    }
}

struct MockCertspotter(Arc<dyn HttpTextFetcher>);

impl SubdomainSource for MockCertspotter {
    fn name(&self) -> &'static str {
        "ct:certspotter"
    }

    fn discover<'a>(
        &'a self,
        apex: &'a str,
    ) -> Pin<Box<dyn Future<Output = domain::Result<Vec<String>>> + Send + 'a>> {
        Box::pin(async move {
            let body = self
                .0
                .get_text(&format!(
                    "https://api.certspotter.com/v1/issuances?domain={apex}&include_subdomains=true&expand=dns_names"
                ))
                .await?;
            parse_certspotter_json(&body)
        })
    }
}

struct MockWeb {
    responses: BTreeMap<String, HttpResponseData>,
}

impl WebFetcher for MockWeb {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        _resolved_ip: IpAddr,
        _max_bytes: usize,
        _user_agent: &'a str,
    ) -> Pin<Box<dyn Future<Output = domain::Result<HttpResponseData>> + Send + 'a>> {
        Box::pin(async move {
            self.responses
                .get(url)
                .or_else(|| self.responses.get(url.trim_end_matches('/')))
                .cloned()
                .ok_or_else(|| DomainError::Http(format!("404 {url}")))
        })
    }
}

fn mock_web_fetcher() -> Arc<dyn WebFetcher> {
    Arc::new(MockWeb {
        responses: BTreeMap::from([
            (
                "https://acme.test".into(),
                HttpResponseData {
                    url: "https://acme.test".into(),
                    status: 200,
                    headers: BTreeMap::from([
                        ("content-type".into(), "text/html".into()),
                        ("server".into(), "caddy".into()),
                    ]),
                    body: br#"<html><head><title>Acme Web</title><script src="/app.js"></script><script>window.x=1;</script></head></html>"#
                        .to_vec(),
                },
            ),
            (
                "https://acme.test/app.js".into(),
                HttpResponseData {
                    url: "https://acme.test/app.js".into(),
                    status: 200,
                    headers: BTreeMap::from([(
                        "content-type".into(),
                        "application/javascript".into(),
                    )]),
                    body: b"console.log('acme');\n".to_vec(),
                },
            ),
            (
                "https://api.acme.test".into(),
                HttpResponseData {
                    url: "https://api.acme.test".into(),
                    status: 200,
                    headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
                    body: br#"{"ok":true}"#.to_vec(),
                },
            ),
        ]),
    })
}

fn mock_engine() -> Arc<ReconEngine> {
    let records = BTreeMap::from([
        (
            "acme.test".into(),
            DnsReport {
                domain: "acme.test".into(),
                a: vec!["93.184.216.34".into()],
                txt: vec!["google-site-verification=tok".into()],
                ..DnsReport::default()
            },
        ),
        (
            "api.acme.test".into(),
            DnsReport {
                domain: "api.acme.test".into(),
                a: vec!["93.184.216.35".into()],
                ..DnsReport::default()
            },
        ),
        (
            "internal.acme.test".into(),
            DnsReport {
                domain: "internal.acme.test".into(),
                a: vec!["127.0.0.1".into()],
                ..DnsReport::default()
            },
        ),
    ]);

    let tls_reports = BTreeMap::from([(
        "acme.test".into(),
        TlsReport {
            host: "acme.test".into(),
            port: 443,
            ip: "93.184.216.34".into(),
            verified: true,
            chain: vec![CertInfo {
                sha256: "b".repeat(64),
                subject_cn: Some("acme.test".into()),
                subject_org: None,
                issuer_cn: Some("R3".into()),
                issuer_org: Some("Let's Encrypt".into()),
                not_before: "2026-01-01".into(),
                not_after: "2026-04-01".into(),
                sans: vec!["acme.test".into(), "api.acme.test".into()],
                is_ca: false,
            }],
        },
    )]);

    let fetcher: Arc<dyn HttpTextFetcher> = Arc::new(MockFetcher {
        responses: BTreeMap::from([
            (
                "https://crt.sh/?q=%25.acme.test&output=json".into(),
                r#"[{"name_value":"api.acme.test\nevil.other.test"}]"#.into(),
            ),
            (
                "https://api.certspotter.com/v1/issuances?domain=acme.test&include_subdomains=true&expand=dns_names".into(),
                "[]".into(),
            ),
            (
                "https://rdap.org/domain/acme.test".into(),
                r#"{"objectClassName":"domain","ldhName":"acme.test","entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Acme Registrar"]]]}]}"#.into(),
            ),
            (
                "https://rdap.org/ip/93.184.216.34".into(),
                r#"{"objectClassName":"ip network","cidr0_cidrs":[{"v4prefix":"93.184.216.0","length":24}],"arin_originas0_originautnums":[15133]}"#.into(),
            ),
            (
                "https://rdap.org/ip/93.184.216.35".into(),
                r#"{"objectClassName":"ip network","cidr0_cidrs":[{"v4prefix":"93.184.216.0","length":24}],"arin_originas0_originautnums":[15133]}"#.into(),
            ),
        ]),
    });
    let sources: Vec<Arc<dyn SubdomainSource>> = vec![
        Arc::new(MockCt(Arc::clone(&fetcher))),
        Arc::new(MockCertspotter(Arc::clone(&fetcher))),
    ];
    let rdap: Arc<dyn RdapClient> = Arc::new(HttpRdapClient::new(fetcher));

    Arc::new(
        ReconEngine::custom(
            Arc::new(MockDns { records }),
            Arc::new(MockTls {
                reports: tls_reports,
            }),
            sources,
            rdap,
            NetworkConfig::default(),
        )
        .with_web_fetcher(mock_web_fetcher()),
    )
}

async fn spawn_recon_server() -> Result<
    (
        DomainServiceClient<Channel>,
        GraphServiceClient<Channel>,
        oneshot::Sender<()>,
    ),
    Box<dyn Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    let graph = GraphStore::in_memory()?;
    let engine = mock_engine();
    tokio::spawn(async move {
        let _ = serve_with_engine_on_listener(
            listener,
            Vault::in_memory(),
            graph,
            engine,
            async move {
                let _ = rx.await;
            },
        )
        .await;
    });
    let endpoint = format!("http://{addr}");
    let domain_client = DomainServiceClient::connect(endpoint.clone())
        .await?
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    let graph_client = GraphServiceClient::connect(endpoint)
        .await?
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    Ok((domain_client, graph_client, tx))
}

#[tokio::test]
async fn domain_unary_rpcs_and_scope_guards() -> TestResult {
    let (mut domain, _, shutdown) = spawn_recon_server().await?;

    let subs = domain
        .discover_subdomains(pb::DiscoverSubdomainsRequest {
            apex: "acme.test".into(),
            scope: None,
            mode: pb::ReconMode::Full as i32,
            options: None,
            network: None,
        })
        .await?
        .into_inner();
    assert!(subs.candidates.iter().any(|c| c.domain == "api.acme.test"));
    assert!(
        !subs
            .candidates
            .iter()
            .any(|c| c.domain == "evil.other.test")
    );

    let dns = domain
        .resolve_domain(pb::ResolveDomainRequest {
            domain: "acme.test".into(),
            scope: None,
            mode: pb::ReconMode::DnsOnly as i32,
            network: None,
        })
        .await?
        .into_inner();
    assert_eq!(dns.a, ["93.184.216.34"]);

    let tls = domain
        .inspect_tls(pb::InspectTlsRequest {
            host: "acme.test".into(),
            port: Some(443),
            scope: None,
            mode: pb::ReconMode::Full as i32,
            network: None,
        })
        .await?
        .into_inner();
    assert!(tls.verified);
    assert_eq!(tls.chain.len(), 1);

    let rdap = domain
        .lookup_rdap(pb::LookupRdapRequest {
            query: "93.184.216.34".into(),
            scope: None,
            network: None,
        })
        .await?
        .into_inner();
    assert_eq!(rdap.asn, Some(15133));

    let web = domain
        .probe_web(pb::ProbeWebRequest {
            url: "https://acme.test".into(),
            scope: None,
            mode: pb::ReconMode::Full as i32,
            options: None,
            network: None,
            index_to_graph: true,
        })
        .await?
        .into_inner();
    assert_eq!(web.status, 200);
    assert_eq!(web.harvested.len(), 2);
    assert!(web.vault_sandbox.is_some());

    // SSRF guard rejects private IP TLS inspection with PERMISSION_DENIED.
    let err = domain
        .inspect_tls(pb::InspectTlsRequest {
            host: "internal.acme.test".into(),
            port: Some(443),
            scope: None,
            mode: pb::ReconMode::Full as i32,
            network: None,
        })
        .await
        .err()
        .ok_or("expected blocked IP error")?;
    assert_eq!(err.code(), Code::PermissionDenied);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn run_recon_streams_events_and_indexes_graph() -> TestResult {
    let (mut domain, mut graph, shutdown) = spawn_recon_server().await?;

    let mut stream = domain
        .run_recon(pb::RunReconRequest {
            seeds: vec!["acme.test".into()],
            scope: None,
            mode: pb::ReconMode::Full as i32,
            subdomains: None,
            network: None,
            run_dns: true,
            run_tls: true,
            tls_ports: vec![443],
            run_rdap: true,
            run_web: true,
            web: None,
            index_to_graph: true,
        })
        .await?
        .into_inner();

    let mut completed = None;
    let mut saw_web_event = false;
    while let Some(ev) = stream.message().await? {
        match ev.event {
            Some(pb::recon_event::Event::WebProbed(_)) => saw_web_event = true,
            Some(pb::recon_event::Event::Completed(summary)) => completed = Some(summary),
            _ => {}
        }
    }
    let summary = completed.ok_or("missing Completed event in RunRecon stream")?;
    assert!(saw_web_event);
    assert!(summary.facts_upserted > 0);
    assert!(summary.dns_resolved >= 2);
    assert!(summary.web_probed >= 1);
    assert!(summary.scripts_harvested >= 2);

    // Verify facts landed in GraphService.
    let asn = graph
        .get_entity(pb_graph::GetEntityRequest {
            id: "asn:15133".into(),
        })
        .await?
        .into_inner();
    assert_eq!(asn.kind, "asn");

    let cert = graph
        .get_entity(pb_graph::GetEntityRequest {
            id: format!("tls_cert:sha256:{}", "b".repeat(64)),
        })
        .await?
        .into_inner();
    assert_eq!(cert.kind, "tls_cert");

    let _ = shutdown.send(());
    Ok(())
}
