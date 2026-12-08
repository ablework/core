use std::error::Error;

use graph::GraphStore;
use proto::graph::v1 as pb_graph;
use proto::graph::v1::graph_service_client::GraphServiceClient;
use proto::vault::v1 as pb;
use proto::vault::v1::vault_service_client::VaultServiceClient;
use services::serve_on_listener;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::transport::Channel;
use unveil::Options;
use vault::Vault;
use worker::{connect_graph, connect_vault, deobfuscate_and_index, deobfuscate_sandbox};

type TestResult = Result<(), Box<dyn Error>>;

const OBFUSCATED: &str = r#"var greeting = "\x68\x65\x6c\x6c\x6f"; console.log(greeting + "!");"#;
const WEBPACK_OBFUSCATED: &str = r#"function __webpack_require__(id) { return id; } var greeting = "\x68\x65\x6c\x6c\x6f"; console.log(greeting);"#;
const SOURCE_URL: &str = "https://site.test/static/app.js";
const SOURCE_PATH: &str = "sources/https/site.test/static/app.js";
const DEOB_PATH: &str = "deobfuscated/https/site.test/static/app.js";

async fn spawn_backend_server() -> Result<
    (
        VaultServiceClient<Channel>,
        GraphServiceClient<Channel>,
        oneshot::Sender<()>,
    ),
    Box<dyn Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    let graph = GraphStore::in_memory()?;
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, Vault::in_memory(), graph, async move {
            let _ = rx.await;
        })
        .await;
    });
    let endpoint = format!("http://{addr}");
    let vault_client = connect_vault(&endpoint).await?;
    let graph_client = connect_graph(&endpoint).await?;
    Ok((vault_client, graph_client, tx))
}

async fn setup_site_sandbox(client: &mut VaultServiceClient<Channel>, js: &[u8]) -> TestResult {
    client
        .create_sandbox(pb::CreateSandboxRequest {
            name: "site".into(),
            target: Some("https://site.test".into()),
            limits: None,
            if_not_exists: false,
        })
        .await?;
    commit_source(client, None, SOURCE_URL, js.to_vec()).await?;
    Ok(())
}

async fn commit_source(
    client: &mut VaultServiceClient<Channel>,
    expected_head: Option<u64>,
    url: &str,
    content: Vec<u8>,
) -> Result<pb::Snapshot, Box<dyn Error>> {
    let snap = client
        .commit_snapshot(pb::CommitSnapshotRequest {
            sandbox: "site".into(),
            expected_head,
            check_head: true,
            message: None,
            puts: vec![pb::FilePut {
                path: None,
                source_url: Some(url.into()),
                content,
                kind: pb::FileKind::Unspecified as i32,
                origin: None,
                derived_from: None,
            }],
            removes: vec![],
        })
        .await?
        .into_inner();
    Ok(snap)
}

async fn read_text(
    client: &mut VaultServiceClient<Channel>,
    sandbox: &str,
    path: &str,
) -> Result<String, Box<dyn Error>> {
    let resp = client
        .read_file(pb::ReadFileRequest {
            sandbox: sandbox.into(),
            path: path.into(),
            snapshot_id: None,
        })
        .await?
        .into_inner();
    Ok(String::from_utf8(resp.content)?)
}

#[tokio::test]
async fn worker_deobfuscates_and_reuses_incrementally() -> TestResult {
    let (mut client, _, shutdown) = spawn_backend_server().await?;
    setup_site_sandbox(&mut client, OBFUSCATED.as_bytes()).await?;

    let first = deobfuscate_sandbox(&mut client, "site", &Options::default()).await?;
    assert_eq!(first.snapshot, 2);
    assert_eq!(first.processed, [SOURCE_PATH]);
    assert_eq!(first.reused, Vec::<String>::new());

    let output = read_text(&mut client, "site", DEOB_PATH).await?;
    assert!(output.contains("\"hello\""), "{output}");
    for report in ["manifest", "graph", "unresolved", "signals"] {
        let path = format!("reports/https/site.test/static/app.js/{report}.json");
        let json: serde_json::Value =
            serde_json::from_str(&read_text(&mut client, "site", &path).await?)?;
        assert!(json.is_object(), "{path}");
    }

    let reused = deobfuscate_sandbox(&mut client, "site", &Options::default()).await?;
    assert_eq!(reused.snapshot, 2);
    assert_eq!(reused.reused, [SOURCE_PATH]);
    assert_eq!(reused.processed, Vec::<String>::new());

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn worker_updates_skips_binary_and_cleans_removed() -> TestResult {
    let (mut client, _, shutdown) = spawn_backend_server().await?;
    setup_site_sandbox(&mut client, OBFUSCATED.as_bytes()).await?;
    let initial = deobfuscate_sandbox(&mut client, "site", &Options::default()).await?;

    commit_source(
        &mut client,
        Some(initial.snapshot),
        SOURCE_URL,
        br#"var w = "\x77\x6f\x72\x6c\x64";"#.to_vec(),
    )
    .await?;
    let updated = deobfuscate_sandbox(&mut client, "site", &Options::default()).await?;
    assert_eq!(updated.processed, [SOURCE_PATH]);
    assert!(updated.removed > 0);
    let output = read_text(&mut client, "site", DEOB_PATH).await?;
    assert!(output.contains("\"world\""), "{output}");

    commit_source(
        &mut client,
        Some(updated.snapshot),
        "https://site.test/blob.bin",
        vec![0xff, 0xfe, 0x00],
    )
    .await?;
    let with_bin = deobfuscate_sandbox(&mut client, "site", &Options::default()).await?;
    assert_eq!(with_bin.skipped.len(), 1);
    assert_eq!(with_bin.skipped[0].path, "sources/https/site.test/blob.bin");

    client
        .commit_snapshot(pb::CommitSnapshotRequest {
            sandbox: "site".into(),
            expected_head: Some(with_bin.snapshot),
            check_head: true,
            message: Some("remove js".into()),
            puts: vec![],
            removes: vec![SOURCE_PATH.into()],
        })
        .await?;
    let cleaned = deobfuscate_sandbox(&mut client, "site", &Options::default()).await?;
    assert_eq!(cleaned.processed, Vec::<String>::new());
    assert!(cleaned.removed > 0);

    let snap = client
        .get_snapshot(pb::GetSnapshotRequest {
            sandbox: "site".into(),
            snapshot_id: None,
        })
        .await?
        .into_inner();
    assert_eq!(snap.files.len(), 1);
    assert_eq!(snap.files[0].path, "sources/https/site.test/blob.bin");

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn worker_indexes_website_artifact_and_signal_facts_into_graph() -> TestResult {
    let (mut vault, mut graph, shutdown) = spawn_backend_server().await?;
    setup_site_sandbox(&mut vault, WEBPACK_OBFUSCATED.as_bytes()).await?;

    let summary =
        deobfuscate_and_index(&mut vault, &mut graph, "site", &Options::default()).await?;
    assert_eq!(summary.snapshot, 2);
    assert!(summary.facts_indexed > 0);

    let site_neighbors = graph
        .get_neighbors(pb_graph::GetNeighborsRequest {
            entity: "website:https://site.test".into(),
            direction: pb_graph::Direction::Outgoing as i32,
            relations: vec![],
            include_evidence: true,
            limit: 50,
        })
        .await?
        .into_inner();

    assert!(
        site_neighbors
            .neighbors
            .iter()
            .any(|n| { n.peer.as_ref().is_some_and(|p| p.id == "domain:site.test") })
    );
    assert!(site_neighbors.neighbors.iter().any(|n| {
        n.peer
            .as_ref()
            .is_some_and(|p| p.id == "tech:bundler.webpack")
    }));

    // Verify provenance points back to Vault sandbox, snapshot 2, and path.
    let webpack_edge = site_neighbors
        .neighbors
        .iter()
        .find(|n| {
            n.peer
                .as_ref()
                .is_some_and(|p| p.id == "tech:bundler.webpack")
        })
        .and_then(|n| n.edge.as_ref())
        .ok_or("missing website -> webpack edge")?;
    assert_ne!(webpack_edge.evidence.len(), 0);
    let ev = &webpack_edge.evidence[0];
    assert_eq!(ev.source, format!("vault://site@2/{SOURCE_PATH}"));
    assert_eq!(
        ev.attributes.get("sandbox").map(String::as_str),
        Some("site")
    );
    assert_eq!(ev.attributes.get("snapshot").map(String::as_str), Some("2"));
    assert_eq!(
        ev.attributes.get("path").map(String::as_str),
        Some(SOURCE_PATH)
    );
    assert!(ev.attributes.contains_key("span_start"));

    // Undirected traversal from website reaches both source and derived artifact nodes.
    let sub = graph
        .traverse(pb_graph::TraverseRequest {
            start: "website:https://site.test".into(),
            direction: pb_graph::Direction::Both as i32,
            relations: vec![],
            max_depth: 3,
            max_nodes: 50,
        })
        .await?
        .into_inner();
    let artifact_count = sub.entities.iter().filter(|e| e.kind == "artifact").count();
    assert_eq!(artifact_count, 2);

    let stats = graph
        .get_stats(pb_graph::GetStatsRequest {})
        .await?
        .into_inner();
    assert!(stats.evidence_count >= 2);

    let _ = shutdown.send(());
    Ok(())
}
