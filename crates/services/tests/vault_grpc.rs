use std::error::Error;
use std::path::PathBuf;

use graph::GraphStore;
use proto::vault::v1 as pb;
use proto::vault::v1::vault_service_client::VaultServiceClient;
use services::{MAX_MESSAGE_BYTES, serve_on_listener};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::Code;
use tonic::transport::Channel;
use vault::Vault;

type TestResult = Result<(), Box<dyn Error>>;

async fn spawn_server(
    vault: Vault,
) -> Result<(VaultServiceClient<Channel>, oneshot::Sender<()>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Ok(graph) = GraphStore::in_memory() {
            let _ = serve_on_listener(listener, vault, graph, async move {
                let _ = rx.await;
            })
            .await;
        }
    });
    let endpoint = format!("http://{addr}");
    let client = VaultServiceClient::connect(endpoint)
        .await?
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    Ok((client, tx))
}

fn temp_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "services-test-{name}-{}-{nanos}",
        std::process::id(),
    ));
    std::fs::create_dir_all(&root)?;
    Ok(root)
}

#[tokio::test]
async fn sandbox_lifecycle_round_trip() -> TestResult {
    let (mut client, shutdown) = spawn_server(Vault::in_memory()).await?;

    let created = client
        .create_sandbox(pb::CreateSandboxRequest {
            name: "site".into(),
            target: Some("https://site.test".into()),
            limits: None,
            if_not_exists: false,
        })
        .await?
        .into_inner();
    assert_eq!(created.name, "site");
    assert_eq!(created.target.as_deref(), Some("https://site.test"));
    assert_eq!(created.head, None);

    let err = client
        .create_sandbox(pb::CreateSandboxRequest {
            name: "site".into(),
            target: None,
            limits: None,
            if_not_exists: false,
        })
        .await
        .err()
        .ok_or("expected duplicate create_sandbox to fail")?;
    assert_eq!(err.code(), Code::AlreadyExists);

    let reused = client
        .create_sandbox(pb::CreateSandboxRequest {
            name: "site".into(),
            target: None,
            limits: None,
            if_not_exists: true,
        })
        .await?
        .into_inner();
    assert_eq!(reused.target.as_deref(), Some("https://site.test"));

    let listed = client
        .list_sandboxes(pb::ListSandboxesRequest {})
        .await?
        .into_inner();
    assert_eq!(listed.names, ["site"]);

    client
        .delete_sandbox(pb::DeleteSandboxRequest {
            name: "site".into(),
        })
        .await?;
    let missing = client
        .get_sandbox(pb::GetSandboxRequest {
            name: "site".into(),
        })
        .await
        .err()
        .ok_or("expected deleted sandbox lookup to fail")?;
    assert_eq!(missing.code(), Code::NotFound);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn snapshot_reads_conflicts_and_validation() -> TestResult {
    let (mut client, shutdown) = spawn_server(Vault::in_memory()).await?;

    client
        .create_sandbox(pb::CreateSandboxRequest {
            name: "site".into(),
            target: Some("https://site.test".into()),
            limits: None,
            if_not_exists: false,
        })
        .await?;

    let snap1 = client
        .commit_snapshot(pb::CommitSnapshotRequest {
            sandbox: "site".into(),
            expected_head: None,
            check_head: true,
            message: Some("initial".into()),
            puts: vec![pb::FilePut {
                path: None,
                source_url: Some("https://site.test/app.js".into()),
                content: b"var a = 1;".to_vec(),
                kind: pb::FileKind::Unspecified as i32,
                origin: None,
                derived_from: None,
            }],
            removes: vec![],
        })
        .await?
        .into_inner();
    assert_eq!(snap1.id, 1);
    assert_eq!(snap1.files.len(), 1);
    assert_eq!(snap1.files[0].path, "sources/https/site.test/app.js");

    let file = client
        .read_file(pb::ReadFileRequest {
            sandbox: "site".into(),
            path: "sources/https/site.test/app.js".into(),
            snapshot_id: None,
        })
        .await?
        .into_inner();
    assert_eq!(file.content, b"var a = 1;");

    let blob = client
        .read_blob(pb::ReadBlobRequest {
            sandbox: "site".into(),
            digest: snap1.files[0].digest.clone(),
        })
        .await?
        .into_inner();
    assert_eq!(blob.content, b"var a = 1;");

    let conflict = client
        .commit_snapshot(pb::CommitSnapshotRequest {
            sandbox: "site".into(),
            expected_head: None,
            check_head: true,
            message: None,
            puts: vec![],
            removes: vec![],
        })
        .await
        .err()
        .ok_or("expected stale expected_head to conflict")?;
    assert_eq!(conflict.code(), Code::Aborted);

    let history = client
        .list_history(pb::ListHistoryRequest {
            sandbox: "site".into(),
        })
        .await?
        .into_inner();
    assert_eq!(history.snapshot_ids, [1]);

    let bad = client
        .read_file(pb::ReadFileRequest {
            sandbox: "site".into(),
            path: "../escape".into(),
            snapshot_id: None,
        })
        .await
        .err()
        .ok_or("expected invalid path to fail")?;
    assert_eq!(bad.code(), Code::InvalidArgument);

    let _ = shutdown.send(());
    Ok(())
}

#[tokio::test]
async fn disk_backed_server_persists_snapshots() -> TestResult {
    let dir = temp_dir("persist")?;
    let vault = Vault::open_dir(&dir)?;
    let (mut client, shutdown) = spawn_server(vault).await?;

    client
        .create_sandbox(pb::CreateSandboxRequest {
            name: "persisted".into(),
            target: None,
            limits: None,
            if_not_exists: false,
        })
        .await?;
    client
        .commit_snapshot(pb::CommitSnapshotRequest {
            sandbox: "persisted".into(),
            expected_head: None,
            check_head: false,
            message: None,
            puts: vec![pb::FilePut {
                path: Some("notes/a.txt".into()),
                source_url: None,
                content: b"hello".to_vec(),
                kind: pb::FileKind::Report as i32,
                origin: None,
                derived_from: None,
            }],
            removes: vec![],
        })
        .await?;
    let _ = shutdown.send(());

    let reopened = Vault::open_dir(&dir)?;
    let sandbox = reopened.open("persisted")?;
    assert_eq!(sandbox.read(&vault::VPath::new("notes/a.txt")?)?, b"hello");

    std::fs::remove_dir_all(dir)?;
    Ok(())
}
