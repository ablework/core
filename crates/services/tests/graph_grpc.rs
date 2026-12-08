use std::collections::HashMap;
use std::error::Error;
use std::path::PathBuf;

use graph::GraphStore;
use proto::graph::v1 as pb;
use proto::graph::v1::graph_service_client::GraphServiceClient;
use services::{MAX_MESSAGE_BYTES, serve_on_listener};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::Code;
use tonic::transport::Channel;
use vault::Vault;

type TestResult = Result<(), Box<dyn Error>>;

async fn spawn_graph_server(
    graph: GraphStore,
) -> Result<(GraphServiceClient<Channel>, oneshot::Sender<()>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, Vault::in_memory(), graph, async move {
            let _ = rx.await;
        })
        .await;
    });
    let endpoint = format!("http://{addr}");
    let client = GraphServiceClient::connect(endpoint)
        .await?
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    Ok((client, tx))
}

fn temp_db(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    Ok(std::env::temp_dir().join(format!(
        "services-graph-{name}-{}-{nanos}.sqlite",
        std::process::id()
    )))
}

async fn seed_acme_graph(
    client: &mut GraphServiceClient<Channel>,
    digest: &str,
) -> Result<pb::UpsertFactsResponse, Box<dyn Error>> {
    let artifact_id = format!("artifact:sha256:{digest}");
    let res = client
        .upsert_facts(pb::UpsertFactsRequest {
            entities: vec![
                pb::EntityInput {
                    id: "website:https://acme.test".into(),
                    kind: "website".into(),
                    label: "https://acme.test".into(),
                    properties: HashMap::from([("tier".into(), "prod".into())]),
                },
                pb::EntityInput {
                    id: "cert:serial:99".into(),
                    kind: "tls_cert".into(),
                    label: "*.acme.test".into(),
                    properties: HashMap::new(),
                },
            ],
            edges: vec![
                pb::EdgeInput {
                    from: "website:https://acme.test".into(),
                    relation: "hosted_on".into(),
                    to: "domain:acme.test".into(),
                    properties: HashMap::new(),
                    evidence: vec![],
                },
                pb::EdgeInput {
                    from: "domain:acme.test".into(),
                    relation: "resolves_to".into(),
                    to: "ip:192.0.2.10".into(),
                    properties: HashMap::new(),
                    evidence: vec![],
                },
                pb::EdgeInput {
                    from: "domain:acme.test".into(),
                    relation: "owned_by".into(),
                    to: "org:acme".into(),
                    properties: HashMap::new(),
                    evidence: vec![],
                },
                pb::EdgeInput {
                    from: "cert:serial:99".into(),
                    relation: "issued_for".into(),
                    to: "domain:acme.test".into(),
                    properties: HashMap::new(),
                    evidence: vec![],
                },
                pb::EdgeInput {
                    from: "website:https://acme.test".into(),
                    relation: "serves".into(),
                    to: artifact_id.clone(),
                    properties: HashMap::new(),
                    evidence: vec![],
                },
                pb::EdgeInput {
                    from: artifact_id,
                    relation: "uses".into(),
                    to: "tech:library.react".into(),
                    properties: HashMap::new(),
                    evidence: vec![pb::EvidenceInput {
                        source: "vault://acme@1/sources/https/acme.test/app.js".into(),
                        analyzer: "signal".into(),
                        confidence: pb::Confidence::High as i32,
                        detail: "React marker".into(),
                        attributes: HashMap::from([
                            ("sandbox".into(), "acme".into()),
                            ("snapshot".into(), "1".into()),
                            ("artifact_digest".into(), digest.to_owned()),
                        ]),
                    }],
                },
            ],
        })
        .await?
        .into_inner();
    Ok(res)
}

#[tokio::test]
async fn graph_service_upserts_queries_and_traverses() -> TestResult {
    let (mut client, shutdown) = spawn_graph_server(GraphStore::in_memory()?).await?;
    let digest = "a".repeat(64);
    let artifact_id = format!("artifact:sha256:{digest}");

    let upserted = seed_acme_graph(&mut client, &digest).await?;
    assert_eq!(upserted.revision, 1);
    assert_eq!(upserted.evidence_added, 1);

    let cert = client
        .get_entity(pb::GetEntityRequest {
            id: "cert:serial:99".into(),
        })
        .await?
        .into_inner();
    assert_eq!(cert.kind, "tls_cert");

    let neighbors = client
        .get_neighbors(pb::GetNeighborsRequest {
            entity: artifact_id.clone(),
            direction: pb::Direction::Outgoing as i32,
            relations: vec!["uses".into()],
            include_evidence: true,
            limit: 10,
        })
        .await?
        .into_inner();
    assert_eq!(neighbors.neighbors.len(), 1);
    let edge = neighbors.neighbors[0]
        .edge
        .as_ref()
        .ok_or("missing edge in neighbor")?;
    assert_eq!(edge.evidence.len(), 1);
    assert_eq!(
        edge.evidence[0]
            .attributes
            .get("sandbox")
            .map(String::as_str),
        Some("acme")
    );

    let matched = client
        .query_entities(pb::QueryEntitiesRequest {
            kind: Some("domain".into()),
            predicates: vec![
                pb::FactPredicate {
                    direction: pb::Direction::Outgoing as i32,
                    relation: "resolves_to".into(),
                    peer_id: Some("ip:192.0.2.10".into()),
                    peer_kind: None,
                },
                pb::FactPredicate {
                    direction: pb::Direction::Outgoing as i32,
                    relation: "owned_by".into(),
                    peer_id: Some("org:acme".into()),
                    peer_kind: None,
                },
            ],
            limit: 10,
        })
        .await?
        .into_inner();
    assert_eq!(matched.entities.len(), 1);
    assert_eq!(matched.entities[0].id, "domain:acme.test");

    let sub = client
        .traverse(pb::TraverseRequest {
            start: "website:https://acme.test".into(),
            direction: pb::Direction::Outgoing as i32,
            relations: vec![],
            max_depth: 3,
            max_nodes: 20,
        })
        .await?
        .into_inner();
    assert!(sub.entities.iter().any(|e| e.id == "tech:library.react"));

    let stats = client.get_stats(pb::GetStatsRequest {}).await?.into_inner();
    assert_eq!(stats.evidence_count, 1);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn graph_service_validates_inputs_and_cascades_delete() -> TestResult {
    let (mut client, shutdown) = spawn_graph_server(GraphStore::in_memory()?).await?;
    seed_acme_graph(&mut client, &"a".repeat(64)).await?;

    let bad_id = client
        .get_entity(pb::GetEntityRequest {
            id: "has space".into(),
        })
        .await
        .err()
        .ok_or("expected invalid id to fail")?;
    assert_eq!(bad_id.code(), Code::InvalidArgument);

    let bad_kind = client
        .list_entities(pb::ListEntitiesRequest {
            kind: Some("BadKind".into()),
            label_contains: None,
            property_key: None,
            property_value: None,
            limit: 10,
        })
        .await
        .err()
        .ok_or("expected invalid kind to fail")?;
    assert_eq!(bad_kind.code(), Code::InvalidArgument);

    let del = client
        .delete_entity(pb::DeleteEntityRequest {
            id: "domain:acme.test".into(),
        })
        .await?
        .into_inner();
    assert!(del.deleted);
    let missing = client
        .get_entity(pb::GetEntityRequest {
            id: "domain:acme.test".into(),
        })
        .await
        .err()
        .ok_or("expected deleted entity to be missing")?;
    assert_eq!(missing.code(), Code::NotFound);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn disk_backed_graph_persists_across_restart() -> TestResult {
    let db = temp_db("persist")?;
    {
        let store = GraphStore::open(&db)?;
        let (mut client, shutdown) = spawn_graph_server(store).await?;
        client
            .upsert_facts(pb::UpsertFactsRequest {
                entities: vec![pb::EntityInput {
                    id: "domain:persist.test".into(),
                    kind: "domain".into(),
                    label: "persist.test".into(),
                    properties: HashMap::new(),
                }],
                edges: vec![],
            })
            .await?;
        let _ = shutdown.send(());
    }

    let reopened = GraphStore::open(&db)?;
    assert_eq!(
        reopened
            .get_entity(&graph::EntityId::new("domain:persist.test")?)?
            .label,
        "persist.test"
    );

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}-wal", db.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db.display()));
    Ok(())
}
