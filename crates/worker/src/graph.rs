//! Indexes Vault sources, derived artifacts, and `signal` detections into `GraphService`.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use proto::graph::v1 as pb;
use proto::graph::v1::graph_service_client::GraphServiceClient;
use schema::{artifact_id, domain_id, ip_id, kinds, relations, tech_id, vault_source, website_id};
use tonic::transport::{Channel, Endpoint};
use unveil::Report;

use crate::deob::MAX_MESSAGE_BYTES;
use crate::error::WorkerError;

/// One processed Vault source + its deobfuscation report ready for graph indexing.
pub struct IndexedSource<'a> {
    pub sandbox: &'a str,
    pub snapshot: u64,
    pub source_path: &'a str,
    pub source_origin: Option<&'a str>,
    pub source_digest: &'a str,
    pub deobfuscated_path: &'a str,
    pub deobfuscated_digest: &'a str,
    pub report: &'a Report,
}

/// Connects to a `GraphService` endpoint with `64 MiB` message limits.
///
/// # Errors
///
/// Returns [`WorkerError::Transport`] when the endpoint URI is invalid or the
/// initial connection cannot be established.
pub async fn connect_graph(endpoint: &str) -> Result<GraphServiceClient<Channel>, WorkerError> {
    let channel = Endpoint::from_shared(endpoint.to_owned())?
        .connect()
        .await?;
    Ok(GraphServiceClient::new(channel)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES))
}

/// Builds a [`pb::UpsertFactsRequest`] batch from processed Vault sources.
#[must_use]
pub fn build_fact_batch(items: &[IndexedSource<'_>]) -> pb::UpsertFactsRequest {
    let mut entities: BTreeMap<String, pb::EntityInput> = BTreeMap::new();
    let mut edges = Vec::new();

    for item in items {
        index_one(item, &mut entities, &mut edges);
    }

    pb::UpsertFactsRequest {
        entities: entities.into_values().collect(),
        edges,
    }
}

fn index_one(
    item: &IndexedSource<'_>,
    entities: &mut BTreeMap<String, pb::EntityInput>,
    edges: &mut Vec<pb::EdgeInput>,
) {
    let source_artifact_id = artifact_id(item.source_digest)
        .unwrap_or_else(|| format!("{}:sha256:{}", kinds::ARTIFACT, item.source_digest));
    entities
        .entry(source_artifact_id.clone())
        .or_insert_with(|| pb::EntityInput {
            id: source_artifact_id.clone(),
            kind: kinds::ARTIFACT.into(),
            label: item.source_path.to_owned(),
            properties: HashMap::from([
                ("sandbox".into(), item.sandbox.to_owned()),
                ("path".into(), item.source_path.to_owned()),
                ("role".into(), "source".into()),
            ]),
        });

    let web_id = item
        .source_origin
        .and_then(parse_origin)
        .map(|origin| attach_origin(&origin, &source_artifact_id, item, entities, edges));

    if item.deobfuscated_digest != item.source_digest {
        let deob_id = artifact_id(item.deobfuscated_digest)
            .unwrap_or_else(|| format!("{}:sha256:{}", kinds::ARTIFACT, item.deobfuscated_digest));
        entities
            .entry(deob_id.clone())
            .or_insert_with(|| pb::EntityInput {
                id: deob_id.clone(),
                kind: kinds::ARTIFACT.into(),
                label: item.deobfuscated_path.to_owned(),
                properties: HashMap::from([
                    ("sandbox".into(), item.sandbox.to_owned()),
                    ("path".into(), item.deobfuscated_path.to_owned()),
                    ("role".into(), "deobfuscated".into()),
                ]),
            });
        edges.push(pb::EdgeInput {
            from: deob_id,
            relation: relations::DERIVED_FROM.into(),
            to: source_artifact_id.clone(),
            properties: HashMap::new(),
            evidence: vec![vault_evidence(
                item,
                item.deobfuscated_path,
                item.deobfuscated_digest,
                "deobfuscate",
                pb::Confidence::High,
                format!("derived from {}", item.source_path),
                None,
            )],
        });
    }

    attach_signals(
        item,
        &source_artifact_id,
        web_id.as_deref(),
        entities,
        edges,
    );
}

fn attach_origin(
    origin: &ParsedOrigin,
    source_artifact_id: &str,
    item: &IndexedSource<'_>,
    entities: &mut BTreeMap<String, pb::EntityInput>,
    edges: &mut Vec<pb::EdgeInput>,
) -> String {
    let web_id = origin.website_id.clone();
    entities
        .entry(web_id.clone())
        .or_insert_with(|| pb::EntityInput {
            id: web_id.clone(),
            kind: kinds::WEBSITE.into(),
            label: origin.origin_label.clone(),
            properties: HashMap::from([("scheme".into(), origin.scheme.clone())]),
        });

    let (host_id, host_kind) = match &origin.host {
        HostTarget::Ip(ip) => (ip_id(*ip), kinds::IP),
        HostTarget::Domain(domain) => (
            domain_id(domain).unwrap_or_else(|| format!("{}:{domain}", kinds::DOMAIN)),
            kinds::DOMAIN,
        ),
    };
    entities
        .entry(host_id.clone())
        .or_insert_with(|| pb::EntityInput {
            id: host_id.clone(),
            kind: host_kind.into(),
            label: origin.host_label.clone(),
            properties: HashMap::new(),
        });

    let provenance = vault_evidence(
        item,
        item.source_path,
        item.source_digest,
        "vault-origin",
        pb::Confidence::High,
        origin.raw.clone(),
        None,
    );

    edges.push(pb::EdgeInput {
        from: web_id.clone(),
        relation: relations::HOSTED_ON.into(),
        to: host_id,
        properties: HashMap::new(),
        evidence: vec![provenance.clone()],
    });
    edges.push(pb::EdgeInput {
        from: web_id.clone(),
        relation: relations::SERVES.into(),
        to: source_artifact_id.to_owned(),
        properties: HashMap::new(),
        evidence: vec![provenance],
    });
    web_id
}

fn attach_signals(
    item: &IndexedSource<'_>,
    source_artifact_id: &str,
    web_id: Option<&str>,
    entities: &mut BTreeMap<String, pb::EntityInput>,
    edges: &mut Vec<pb::EdgeInput>,
) {
    for sig in &item.report.signals.signals {
        let Some(tech) = tech_id(&sig.id) else {
            continue;
        };
        entities
            .entry(tech.clone())
            .or_insert_with(|| pb::EntityInput {
                id: tech.clone(),
                kind: kinds::TECH.into(),
                label: sig.name.clone(),
                properties: HashMap::from([
                    ("signal_kind".into(), signal_kind_str(sig.kind).into()),
                    ("high_yield".into(), sig.high_yield.to_string()),
                ]),
            });

        let evidence = signal_evidence(item, sig);
        edges.push(pb::EdgeInput {
            from: source_artifact_id.to_owned(),
            relation: relations::USES.into(),
            to: tech.clone(),
            properties: HashMap::new(),
            evidence: evidence.clone(),
        });
        if let Some(web_id) = web_id {
            edges.push(pb::EdgeInput {
                from: web_id.to_owned(),
                relation: relations::USES.into(),
                to: tech,
                properties: HashMap::new(),
                evidence,
            });
        }
    }
}

fn signal_evidence(
    item: &IndexedSource<'_>,
    sig: &prism::signal::Signal,
) -> Vec<pb::EvidenceInput> {
    let confidence = signal_confidence(sig.confidence);
    if sig.evidence.is_empty() {
        return vec![vault_evidence(
            item,
            item.source_path,
            item.source_digest,
            "signal",
            confidence,
            sig.detail.clone(),
            None,
        )];
    }
    sig.evidence
        .iter()
        .map(|ev| {
            vault_evidence(
                item,
                item.source_path,
                item.source_digest,
                "signal",
                confidence,
                ev.detail.clone(),
                Some((ev.start, ev.end)),
            )
        })
        .collect()
}

fn vault_evidence(
    item: &IndexedSource<'_>,
    path: &str,
    digest: &str,
    analyzer: &str,
    confidence: pb::Confidence,
    detail: String,
    span: Option<(u32, u32)>,
) -> pb::EvidenceInput {
    let mut attributes = HashMap::from([
        ("sandbox".into(), item.sandbox.to_owned()),
        ("snapshot".into(), item.snapshot.to_string()),
        ("path".into(), path.to_owned()),
        ("artifact_digest".into(), digest.to_owned()),
    ]);
    if let Some((start, end)) = span {
        attributes.insert("span_start".into(), start.to_string());
        attributes.insert("span_end".into(), end.to_string());
    }
    pb::EvidenceInput {
        source: vault_source(item.sandbox, item.snapshot, path),
        analyzer: analyzer.to_owned(),
        confidence: confidence as i32,
        detail,
        attributes,
    }
}

struct ParsedOrigin {
    raw: String,
    scheme: String,
    website_id: String,
    origin_label: String,
    host_label: String,
    host: HostTarget,
}

enum HostTarget {
    Ip(IpAddr),
    Domain(String),
}

fn parse_origin(raw: &str) -> Option<ParsedOrigin> {
    let trimmed = raw.trim();
    let web_id = website_id(trimmed)?;
    let origin_label = web_id
        .strip_prefix(&format!("{}:", kinds::WEBSITE))
        .unwrap_or(&web_id)
        .to_owned();
    let (scheme, rest) = origin_label.split_once("://")?;
    let host_str = strip_port(rest).trim_end_matches('.').to_ascii_lowercase();
    if host_str.is_empty() {
        return None;
    }
    let host = match host_str.parse::<IpAddr>() {
        Ok(ip) => HostTarget::Ip(ip),
        Err(_) => HostTarget::Domain(host_str.clone()),
    };
    Some(ParsedOrigin {
        raw: trimmed.to_owned(),
        scheme: scheme.to_owned(),
        website_id: web_id,
        origin_label,
        host_label: host_str,
        host,
    })
}

fn strip_port(host_port: &str) -> &str {
    if let Some(after_open) = host_port.strip_prefix('[')
        && let Some((inner, _)) = after_open.split_once(']')
    {
        return inner;
    }
    host_port
        .split_once(':')
        .map_or(host_port, |(host, _)| host)
}

const fn signal_kind_str(kind: prism::signal::Kind) -> &'static str {
    match kind {
        prism::signal::Kind::Bundler => "bundler",
        prism::signal::Kind::Framework => "framework",
        prism::signal::Kind::Runtime => "runtime",
        prism::signal::Kind::Library => "library",
        prism::signal::Kind::Build => "build",
        prism::signal::Kind::Obfuscator => "obfuscator",
        prism::signal::Kind::AntiAnalysis => "anti_analysis",
        prism::signal::Kind::Security => "security",
        prism::signal::Kind::Minification => "minification",
    }
}

const fn signal_confidence(conf: prism::signal::Confidence) -> pb::Confidence {
    match conf {
        prism::signal::Confidence::Low => pb::Confidence::Low,
        prism::signal::Confidence::Medium => pb::Confidence::Medium,
        prism::signal::Confidence::High => pb::Confidence::High,
    }
}
