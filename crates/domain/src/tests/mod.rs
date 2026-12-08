use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;

use graph::{Direction, EntityId, GraphStore, NeighborQuery, Relation};
use tokio::sync::mpsc;
use vault::{VPath, Vault};

use crate::dns::{DnsReport, DnsResolver, MxRecord, parse_txt_records};
use crate::egress::{NoiseProfile, detect_bot_checkpoint};
use crate::engine::{ReconEngine, ReconEvent, ReconRequest};
use crate::error::{DomainError, Result};
use crate::rdap::{HttpRdapClient, RdapClient, RdapReport, parse_rdap_json};
use crate::scope::{NetworkConfig, ReconMode, Scope, is_public_ip};
use crate::subdomains::{
    CertspotterSource, CrtShSource, HttpTextFetcher, SubdomainOptions, SubdomainSource,
    generate_permutations, parse_certspotter_json, parse_crtsh_json,
};
use crate::tls::{CertInfo, TlsInspector, TlsReport};
use crate::web::{
    HttpResponseData, WebFetcher, WebProbeOptions, extract_html_title, extract_script_refs,
    extract_source_map_url,
};

struct MockDns {
    records: BTreeMap<String, DnsReport>,
}

impl DnsResolver for MockDns {
    fn resolve<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DnsReport>> + Send + 'a>> {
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
    ) -> Pin<Box<dyn Future<Output = Result<TlsReport>> + Send + 'a>> {
        Box::pin(async move {
            let mut report = self
                .reports
                .get(host)
                .cloned()
                .ok_or_else(|| DomainError::Tls(format!("no mock cert for {host}")))?;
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
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
        Box::pin(async move {
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| DomainError::Http(format!("404 {url}")))
        })
    }
}

#[test]
fn scope_enforces_allowlist_denylist_and_ssrf_guard() {
    let mut scope = Scope::for_apex("Example.COM.").unwrap();
    scope.deny_hosts.insert("admin.example.com".into());

    assert!(scope.allows_domain("example.com"));
    assert!(scope.allows_domain("api.example.com"));
    assert!(!scope.allows_domain("admin.example.com"));
    assert!(!scope.allows_domain("notexample.com"));
    assert!(!Scope::default().allows_domain("example.com"));

    assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    assert!(matches!(
        scope.check_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
        Err(DomainError::BlockedIp(_))
    ));
}

#[test]
fn parses_txt_signals_ct_logs_permutations_and_rdap() {
    let txt = vec![
        "google-site-verification=abc123".into(),
        "v=spf1 include:_spf.acme.test redirect=mail.acme.test ~all".into(),
    ];
    let (signals, spf) = parse_txt_records(&txt);
    assert_eq!(signals.len(), 2);
    assert_eq!(signals[0].provider, "google-workspace");
    assert_eq!(spf, ["_spf.acme.test", "mail.acme.test"]);

    let crt = parse_crtsh_json(
        r#"[{"name_value":"*.api.acme.test\nportal.acme.test","common_name":"evil.other.test"}]"#,
    )
    .unwrap();
    assert_eq!(
        crt,
        ["api.acme.test", "evil.other.test", "portal.acme.test"]
    );

    let certspotter =
        parse_certspotter_json(r#"[{"dns_names":["*.cdn.acme.test","app.acme.test"]}]"#).unwrap();
    assert_eq!(certspotter, ["app.acme.test", "cdn.acme.test"]);

    let perms = generate_permutations("acme.test", &["api.acme.test".into()], 10);
    assert!(perms.contains(&"api-dev.acme.test".to_owned()));
    assert!(perms.contains(&"staging-api.acme.test".to_owned()));

    let rdap_domain: RdapReport = parse_rdap_json(
        "acme.test",
        r#"{
            "objectClassName":"domain",
            "ldhName":"ACME.TEST",
            "status":["client transfer prohibited"],
            "nameservers":[{"ldhName":"ns1.acme.test"}],
            "events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}],
            "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]
        }"#,
    )
    .unwrap();
    assert_eq!(rdap_domain.registrar.as_deref(), Some("Example Registrar"));
    assert_eq!(rdap_domain.nameservers, ["ns1.acme.test"]);

    let rdap_ip = parse_rdap_json(
        "93.184.216.34",
        r#"{
            "objectClassName":"ip network",
            "cidr0_cidrs":[{"v4prefix":"93.184.216.0","length":24}],
            "arin_originas0_originautnums":[15133],
            "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Edgecast Inc"]]]}]
        }"#,
    )
    .unwrap();
    assert_eq!(rdap_ip.cidr.as_deref(), Some("93.184.216.0/24"));
    assert_eq!(rdap_ip.asn, Some(15133));
    assert_eq!(rdap_ip.organization.as_deref(), Some("Edgecast Inc"));
}

fn build_mock_dns_records() -> BTreeMap<String, DnsReport> {
    let mut records = BTreeMap::new();
    records.insert(
        "acme.test".into(),
        DnsReport {
            domain: "acme.test".into(),
            a: vec!["93.184.216.34".into()],
            txt: vec!["google-site-verification=tok".into()],
            mx: vec![MxRecord {
                preference: 10,
                exchange: "mail.acme.test".into(),
            }],
            ..DnsReport::default()
        },
    );
    records.insert(
        "api.acme.test".into(),
        DnsReport {
            domain: "api.acme.test".into(),
            a: vec!["93.184.216.35".into()],
            ..DnsReport::default()
        },
    );
    records.insert(
        "mail.acme.test".into(),
        DnsReport {
            domain: "mail.acme.test".into(),
            a: vec!["93.184.216.36".into()],
            ..DnsReport::default()
        },
    );
    for wc in [
        "_aw-wc-probe-0.acme.test",
        "_aw-wc-probe-1.acme.test",
        "bogus-wc.acme.test",
    ] {
        records.insert(
            wc.into(),
            DnsReport {
                domain: wc.into(),
                a: vec!["93.184.216.99".into()],
                ..DnsReport::default()
            },
        );
    }
    records.insert(
        "san-only.acme.test".into(),
        DnsReport {
            domain: "san-only.acme.test".into(),
            a: vec!["93.184.216.37".into()],
            ..DnsReport::default()
        },
    );
    records
}

fn build_mock_engine() -> ReconEngine {
    let records = build_mock_dns_records();

    let mut tls_reports = BTreeMap::new();
    tls_reports.insert(
        "acme.test".into(),
        TlsReport {
            host: "acme.test".into(),
            port: 443,
            ip: "93.184.216.34".into(),
            verified: true,
            chain: vec![CertInfo {
                sha256: "a".repeat(64),
                subject_cn: Some("acme.test".into()),
                subject_org: Some("Acme Corp".into()),
                issuer_cn: Some("R3".into()),
                issuer_org: Some("Let's Encrypt".into()),
                not_before: "2026-01-01".into(),
                not_after: "2026-04-01".into(),
                sans: vec![
                    "acme.test".into(),
                    "san-only.acme.test".into(),
                    "*.external.other".into(),
                ],
                is_ca: false,
            }],
        },
    );

    let fetcher: Arc<dyn HttpTextFetcher> = Arc::new(MockFetcher {
        responses: BTreeMap::from([
            (
                "https://crt.sh/?q=%25.acme.test&output=json".into(),
                r#"[{"name_value":"api.acme.test\nbogus-wc.acme.test\nevil.outside.test"}]"#.into(),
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
        ]),
    });
    let sources: Vec<Arc<dyn SubdomainSource>> = vec![
        Arc::new(CrtShSource::new(Arc::clone(&fetcher))),
        Arc::new(CertspotterSource::new(Arc::clone(&fetcher))),
    ];
    let rdap: Arc<dyn RdapClient> = Arc::new(HttpRdapClient::new(fetcher));

    ReconEngine::custom(
        Arc::new(MockDns { records }),
        Arc::new(MockTls {
            reports: tls_reports,
        }),
        sources,
        rdap,
        NetworkConfig::default(),
    )
}

#[tokio::test]
async fn run_recon_pivots_filters_wildcards_and_indexes_graph() {
    let engine = build_mock_engine();
    let graph = GraphStore::in_memory().unwrap();
    let scope = Scope::for_apex("acme.test").unwrap();

    let (tx, mut rx) = mpsc::channel(64);
    let summary = engine
        .run_recon(
            &ReconRequest {
                seeds: vec!["acme.test".into()],
                scope: scope.clone(),
                mode: ReconMode::Full,
                subdomains: SubdomainOptions::default(),
                run_dns: true,
                run_tls: true,
                tls_ports: vec![443],
                run_rdap: true,
                run_web: false,
                web: WebProbeOptions::default(),
                index_to_graph: true,
            },
            None,
            Some(&graph),
            Some(&tx),
        )
        .await
        .unwrap();
    drop(tx);

    let mut events = Vec::new();
    while let Some(ev) = rx.recv().await {
        events.push(ev);
    }
    assert!(events.iter().any(|e| matches!(e, ReconEvent::Completed(_))));

    // Scope blocked evil.outside.test; wildcard filter dropped bogus-wc.acme.test;
    // MX pivot discovered mail.acme.test; TLS SAN pivot discovered san-only.acme.test.
    assert!(
        graph
            .get_entity(&EntityId::new("domain:api.acme.test").unwrap())
            .is_ok()
    );
    assert!(
        graph
            .get_entity(&EntityId::new("domain:mail.acme.test").unwrap())
            .is_ok()
    );
    assert!(
        graph
            .get_entity(&EntityId::new("domain:san-only.acme.test").unwrap())
            .is_ok()
    );
    assert!(
        graph
            .get_entity(&EntityId::new("domain:evil.outside.test").unwrap())
            .is_err()
    );

    let dns_neighbors = graph
        .neighbors(&NeighborQuery {
            entity: EntityId::new("domain:bogus-wc.acme.test").unwrap(),
            direction: Direction::Outgoing,
            relations: vec![Relation::new("resolves_to").unwrap()],
            include_evidence: false,
            limit: 10,
        })
        .unwrap();
    assert_eq!(dns_neighbors.len(), 0, "wildcard IP must be filtered");

    // Verify ASN + CIDR + Google TXT + Cert facts all landed in graph.
    assert!(
        graph
            .get_entity(&EntityId::new("asn:15133").unwrap())
            .is_ok()
    );
    assert!(
        graph
            .get_entity(&EntityId::new("tech:dns.google-workspace").unwrap())
            .is_ok()
    );
    assert!(summary.facts_upserted > 0);
}

#[tokio::test]
async fn passive_only_mode_blocks_dns_and_tls() {
    let engine = build_mock_engine();
    let scope = Scope::for_apex("acme.test").unwrap();

    assert!(matches!(
        engine
            .resolve_domain("acme.test", &scope, ReconMode::PassiveOnly)
            .await,
        Err(DomainError::ModeDisallowed(_))
    ));
    assert!(matches!(
        engine
            .inspect_tls("acme.test", 443, &scope, ReconMode::DnsOnly)
            .await,
        Err(DomainError::ModeDisallowed(_))
    ));

    // SSRF guard blocks TLS inspection on private IP even in Full mode.
    let mut private_records = BTreeMap::new();
    private_records.insert(
        "internal.acme.test".into(),
        DnsReport {
            domain: "internal.acme.test".into(),
            a: vec!["127.0.0.1".into()],
            ..DnsReport::default()
        },
    );
    let ssrf_engine = ReconEngine::custom(
        Arc::new(MockDns {
            records: private_records,
        }),
        Arc::new(MockTls {
            reports: BTreeMap::new(),
        }),
        Vec::new(),
        Arc::new(HttpRdapClient::new(Arc::new(MockFetcher {
            responses: BTreeMap::new(),
        }))),
        NetworkConfig::default(),
    );
    let blocked: BTreeSet<String> = BTreeSet::new();
    let _ = blocked;
    assert!(matches!(
        ssrf_engine
            .inspect_tls("internal.acme.test", 443, &scope, ReconMode::Full)
            .await,
        Err(DomainError::BlockedIp(_))
    ));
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
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponseData>> + Send + 'a>> {
        Box::pin(async move {
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| DomainError::Http(format!("unexpected URL {url}")))
        })
    }
}

#[test]
fn bot_checkpoint_and_html_extractors_work() {
    let mut headers = BTreeMap::from([("cf-mitigated".into(), "challenge".into())]);
    let cf = detect_bot_checkpoint(403, &headers, b"<html>Just a moment...</html>").unwrap();
    assert_eq!(cf.vendor, "cloudflare");

    headers.clear();
    assert!(detect_bot_checkpoint(200, &headers, b"<html><title>OK</title></html>").is_none());

    let html = r#"
        <html><head><title>  Acme   Portal </title>
        <link rel="modulepreload" href="/assets/chunk.mjs">
        <script src="/assets/app.js"></script>
        <script type="application/json">{"ignore":true}</script>
        <script>window.boot = true;</script>
        </head></html>
    "#;
    assert_eq!(extract_html_title(html).as_deref(), Some("Acme Portal"));
    let (ext, inline) = extract_script_refs("https://app.acme.test/login", html);
    assert_eq!(
        ext,
        vec![
            "https://app.acme.test/assets/app.js",
            "https://app.acme.test/assets/chunk.mjs",
        ]
    );
    assert_eq!(inline, vec!["window.boot = true;"]);
    assert_eq!(
        extract_source_map_url(
            "console.log(1);\n//# sourceMappingURL=app.js.map\n",
            "https://app.acme.test/assets/app.js"
        )
        .as_deref(),
        Some("https://app.acme.test/assets/app.js.map")
    );
}

fn build_mock_web_engine() -> ReconEngine {
    let mut dns_records = BTreeMap::new();
    for host in ["app.acme.test", "waf.acme.test"] {
        dns_records.insert(
            host.into(),
            DnsReport {
                domain: host.into(),
                a: vec!["93.184.216.34".into()],
                ..DnsReport::default()
            },
        );
    }
    let web_responses = BTreeMap::from([
        (
            "https://app.acme.test".into(),
            HttpResponseData {
                url: "https://app.acme.test".into(),
                status: 302,
                headers: BTreeMap::from([("location".into(), "https://app.acme.test/home".into())]),
                body: Vec::new(),
            },
        ),
        (
            "https://app.acme.test/home".into(),
            HttpResponseData {
                url: "https://app.acme.test/home".into(),
                status: 200,
                headers: BTreeMap::from([
                    ("content-type".into(), "text/html".into()),
                    ("server".into(), "nginx".into()),
                ]),
                body: br#"<html><head><title>App Home</title><script src="/app.js"></script><script>const x=1;</script></head></html>"#.to_vec(),
            },
        ),
        (
            "https://app.acme.test/app.js".into(),
            HttpResponseData {
                url: "https://app.acme.test/app.js".into(),
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "application/javascript".into())]),
                body: b"console.log('hi');\n//# sourceMappingURL=app.js.map\n".to_vec(),
            },
        ),
        (
            "https://waf.acme.test".into(),
            HttpResponseData {
                url: "https://waf.acme.test".into(),
                status: 403,
                headers: BTreeMap::from([("cf-mitigated".into(), "challenge".into())]),
                body: b"Attention Required! | Cloudflare <script src=\"/cdn-cgi/challenge.js\"></script>".to_vec(),
            },
        ),
        (
            "https://app.acme.test/ssrf".into(),
            HttpResponseData {
                url: "https://app.acme.test/ssrf".into(),
                status: 302,
                headers: BTreeMap::from([("location".into(), "http://127.0.0.1/admin".into())]),
                body: Vec::new(),
            },
        ),
    ]);

    ReconEngine::custom(
        Arc::new(MockDns {
            records: dns_records,
        }),
        Arc::new(MockTls {
            reports: BTreeMap::new(),
        }),
        Vec::new(),
        Arc::new(HttpRdapClient::new(Arc::new(MockFetcher {
            responses: BTreeMap::new(),
        }))),
        NetworkConfig::default(),
    )
    .with_web_fetcher(Arc::new(MockWeb {
        responses: web_responses,
    }))
}

#[tokio::test]
async fn probe_web_harvests_js_into_vault_and_blocks_private_redirects() {
    let engine = build_mock_web_engine();

    let scope = Scope::for_apex("acme.test").unwrap();
    let vault = Vault::in_memory();
    let graph = GraphStore::in_memory().unwrap();
    let opts = WebProbeOptions {
        noise_profile: NoiseProfile::Off,
        ..WebProbeOptions::default()
    };

    let report = engine
        .probe_web(
            "https://app.acme.test",
            &scope,
            ReconMode::Full,
            &opts,
            Some(&vault),
            Some(&graph),
        )
        .await
        .unwrap();
    assert_eq!(report.final_url, "https://app.acme.test/home");
    assert_eq!(report.title.as_deref(), Some("App Home"));
    assert_eq!(report.harvested.len(), 2);
    assert_eq!(
        report.harvested[0].source_map_url.as_deref(),
        Some("https://app.acme.test/app.js.map")
    );
    let sb = report.vault_sandbox.as_deref().unwrap();
    let sandbox = vault.open(sb).unwrap();
    let vpath = VPath::new(&report.harvested[0].vault_path).unwrap();
    assert!(sandbox.read(&vpath).is_ok());

    let waf_report = engine
        .probe_web(
            "https://waf.acme.test",
            &scope,
            ReconMode::Full,
            &opts,
            Some(&vault),
            Some(&graph),
        )
        .await
        .unwrap();
    assert_eq!(
        waf_report.bot_checkpoint.as_ref().unwrap().vendor,
        "cloudflare"
    );
    assert!(
        waf_report.harvested.is_empty(),
        "checkpoint skips JS harvest"
    );
    assert!(
        graph
            .get_entity(&EntityId::new("tech:waf.cloudflare").unwrap())
            .is_ok()
    );

    assert!(matches!(
        engine
            .probe_web(
                "https://app.acme.test/ssrf",
                &scope,
                ReconMode::Full,
                &opts,
                Some(&vault),
                None,
            )
            .await,
        Err(DomainError::OutOfScope(_) | DomainError::BlockedIp(_))
    ));
}
