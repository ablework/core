use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::{
    Confidence, Direction, EdgeInput, EntityId, EntityInput, EntityKind, EntityQuery,
    EvidenceInput, FactBatch, FactPredicate, GraphError, GraphStore, ListFilter, NeighborQuery,
    Relation, TraverseQuery,
};

fn id(raw: &str) -> EntityId {
    EntityId::new(raw).unwrap()
}

fn kind(raw: &str) -> EntityKind {
    EntityKind::new(raw).unwrap()
}

fn rel(raw: &str) -> Relation {
    Relation::new(raw).unwrap()
}

fn props(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn ev(source: &str, analyzer: &str, detail: &str, attrs: &[(&str, &str)]) -> EvidenceInput {
    EvidenceInput {
        source: source.into(),
        analyzer: analyzer.into(),
        confidence: Confidence::High,
        detail: detail.into(),
        attributes: props(attrs),
    }
}

fn temp_db(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "graph-test-{name}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

#[test]
fn validates_open_ids_kinds_and_relations() {
    assert_eq!(id("cert:sha256:abc123").as_str(), "cert:sha256:abc123");
    assert_eq!(id("arbitrary-opaque-key").as_str(), "arbitrary-opaque-key");
    assert_eq!(kind("tls_certificate").as_str(), "tls_certificate");
    assert_eq!(rel("issued.by-ca").as_str(), "issued.by-ca");

    for bad_id in ["", "a b", "a\nb", &"x".repeat(513)] {
        assert!(matches!(
            EntityId::new(bad_id),
            Err(GraphError::InvalidEntityId { .. })
        ));
    }
    for bad_slug in ["", "Upper", "1start", "a b", "a/b", &"x".repeat(65)] {
        assert!(matches!(
            EntityKind::new(bad_slug),
            Err(GraphError::InvalidKind { .. })
        ));
        assert!(matches!(
            Relation::new(bad_slug),
            Err(GraphError::InvalidRelation { .. })
        ));
    }
}

#[test]
fn upserts_arbitrary_kinds_dedupes_evidence_and_merges_properties() {
    let store = GraphStore::in_memory().unwrap();
    let cert = id("cert:serial:42");
    let ca = id("opaque-ca-node");

    let batch = FactBatch {
        entities: vec![EntityInput {
            id: cert.clone(),
            kind: kind("tls_cert"),
            label: "*.example.com".into(),
            properties: props(&[("alg", "ecdsa")]),
        }],
        edges: vec![EdgeInput {
            from: cert.clone(),
            relation: rel("issued_by"),
            to: ca.clone(),
            properties: props(&[("chain", "verified")]),
            evidence: vec![ev(
                "ct://log.example/123",
                "ct-watcher",
                "SCT entry",
                &[("log_id", "nimbus"), ("leaf", "99")],
            )],
        }],
    };

    let r1 = store.upsert_batch(&batch).unwrap();
    assert_eq!(r1.revision, 1);
    assert_eq!(r1.evidence_added, 1);

    // Repeating identical evidence does not duplicate it.
    let r2 = store.upsert_batch(&batch).unwrap();
    assert_eq!(r2.revision, 2);
    assert_eq!(r2.evidence_added, 0);

    // Implicitly created endpoint got fallback kind "unknown"; explicit upsert upgrades it.
    assert_eq!(store.get_entity(&ca).unwrap().kind.as_str(), "unknown");
    store
        .upsert_batch(&FactBatch {
            entities: vec![
                EntityInput {
                    id: ca.clone(),
                    kind: kind("ca_authority"),
                    label: "Let's Encrypt".into(),
                    properties: BTreeMap::new(),
                },
                EntityInput {
                    id: cert.clone(),
                    kind: kind("tls_cert"),
                    label: String::new(),
                    properties: props(&[("days", "90")]),
                },
            ],
            edges: vec![],
        })
        .unwrap();

    let fetched_cert = store.get_entity(&cert).unwrap();
    assert_eq!(fetched_cert.label, "*.example.com");
    assert_eq!(
        fetched_cert.properties.get("alg").map(String::as_str),
        Some("ecdsa")
    );
    assert_eq!(
        fetched_cert.properties.get("days").map(String::as_str),
        Some("90")
    );
    assert_eq!(store.get_entity(&ca).unwrap().kind.as_str(), "ca_authority");

    let neighbors = store
        .neighbors(&NeighborQuery {
            entity: cert,
            direction: Direction::Outgoing,
            relations: vec![rel("issued_by")],
            include_evidence: true,
            limit: 10,
        })
        .unwrap();
    assert_eq!(neighbors.len(), 1);
    assert_eq!(neighbors[0].peer.id, ca);
    assert_eq!(neighbors[0].edge.evidence.len(), 1);
    assert_eq!(neighbors[0].edge.evidence[0].source, "ct://log.example/123");
    assert_eq!(
        neighbors[0].edge.evidence[0]
            .attributes
            .get("log_id")
            .map(String::as_str),
        Some("nimbus")
    );
}

struct AcmeFixture {
    d_match: EntityId,
    ip: EntityId,
    org_acme: EntityId,
    react: EntityId,
    site: EntityId,
}

fn seed_acme_fixture(store: &GraphStore) -> AcmeFixture {
    let d_match = id("domain:app.acme.test");
    let d_other_org = id("domain:app.other.test");
    let ip = id("ip:10.0.0.1");
    let org_acme = id("org:acme");
    let org_other = id("org:other");
    let react = id("tech:library.react");
    let site = id("website:https://app.acme.test");
    let artifact = id("artifact:sha256:deadbeef");

    let edge = |from: EntityId, relation: &str, to: EntityId, evidence| EdgeInput {
        from,
        relation: rel(relation),
        to,
        properties: BTreeMap::new(),
        evidence,
    };

    store
        .upsert_batch(&FactBatch {
            entities: vec![
                EntityInput {
                    id: site.clone(),
                    kind: kind("website"),
                    label: "https://app.acme.test".into(),
                    properties: props(&[("env", "prod")]),
                },
                EntityInput {
                    id: react.clone(),
                    kind: kind("tech"),
                    label: "React".into(),
                    properties: props(&[("kind", "framework")]),
                },
            ],
            edges: vec![
                edge(d_match.clone(), "resolves_to", ip.clone(), vec![]),
                edge(d_match.clone(), "owned_by", org_acme.clone(), vec![]),
                edge(d_other_org.clone(), "resolves_to", ip.clone(), vec![]),
                edge(d_other_org, "owned_by", org_other, vec![]),
                edge(site.clone(), "hosted_on", d_match.clone(), vec![]),
                edge(site.clone(), "serves", artifact.clone(), vec![]),
                edge(
                    artifact,
                    "uses",
                    react.clone(),
                    vec![ev("vault://site@2/app.js", "signal", "React marker", &[])],
                ),
            ],
        })
        .unwrap();

    AcmeFixture {
        d_match,
        ip,
        org_acme,
        react,
        site,
    }
}

#[test]
fn queries_multi_hop_and_predicate_intersections() {
    let store = GraphStore::in_memory().unwrap();
    let AcmeFixture {
        d_match,
        ip,
        org_acme,
        react,
        site,
    } = seed_acme_fixture(&store);

    let matches = store
        .query_entities(&EntityQuery {
            kind: Some(kind("domain")),
            predicates: vec![
                FactPredicate {
                    direction: Direction::Outgoing,
                    relation: rel("resolves_to"),
                    peer_id: Some(ip),
                    peer_kind: None,
                },
                FactPredicate {
                    direction: Direction::Outgoing,
                    relation: rel("owned_by"),
                    peer_id: Some(org_acme),
                    peer_kind: None,
                },
            ],
            limit: 10,
        })
        .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].id, d_match);

    let prod_sites = store
        .list_entities(&ListFilter {
            kind: Some(kind("website")),
            property_key: Some("env".into()),
            property_value: Some("prod".into()),
            ..ListFilter::default()
        })
        .unwrap();
    assert_eq!(prod_sites.len(), 1);
    assert_eq!(prod_sites[0].id, site);

    let sub = store
        .traverse(&TraverseQuery {
            start: site,
            direction: Direction::Outgoing,
            relations: vec![],
            max_depth: 3,
            max_nodes: 20,
        })
        .unwrap();
    assert!(sub.entities.iter().any(|e| e.id == react));
    assert!(sub.entities.iter().any(|e| e.id == d_match));

    assert!(store.delete_entity(&d_match).unwrap());
    assert!(matches!(
        store.get_entity(&d_match),
        Err(GraphError::NotFound(_))
    ));
}

#[test]
fn disk_store_persists_across_reopen() {
    let path = temp_db("persist");
    let asn = id("asn:13335");
    let net = id("cidr:1.1.1.0/24");
    {
        let store = GraphStore::open(&path).unwrap();
        store
            .upsert_batch(&FactBatch {
                entities: vec![EntityInput {
                    id: asn.clone(),
                    kind: kind("asn"),
                    label: "AS13335".into(),
                    properties: BTreeMap::new(),
                }],
                edges: vec![EdgeInput {
                    from: asn.clone(),
                    relation: rel("announces"),
                    to: net,
                    properties: BTreeMap::new(),
                    evidence: vec![ev("bgp://ris", "bgp", "route", &[])],
                }],
            })
            .unwrap();
    }

    let reopened = GraphStore::open(&path).unwrap();
    let stats = reopened.stats().unwrap();
    assert_eq!(stats.revision, 1);
    assert_eq!(stats.evidence_count, 1);
    assert_eq!(reopened.get_entity(&asn).unwrap().kind.as_str(), "asn");

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}
