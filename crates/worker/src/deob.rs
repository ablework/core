//! Deobfuscation worker running against a remote `VaultService`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use proto::graph::v1::graph_service_client::GraphServiceClient;
use proto::vault::v1 as pb;
use proto::vault::v1::vault_service_client::VaultServiceClient;
use ring::digest::{SHA256, digest};
use serde::Serialize;
use tonic::transport::{Channel, Endpoint};
use unveil::{Options, Report};

use crate::error::WorkerError;
use crate::graph::{IndexedSource, build_fact_batch};

/// Maximum gRPC frame size configured on worker clients (`64 MiB`).
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Outcome of one [`deobfuscate_sandbox`] or [`deobfuscate_and_index`] run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DeobfuscateSummary {
    /// Snapshot holding the results (unchanged head when nothing was redone).
    pub snapshot: u64,
    /// Sources the pipeline ran on.
    pub processed: Vec<String>,
    /// Sources whose outputs were already up to date.
    pub reused: Vec<String>,
    /// Sources that could not be processed.
    pub skipped: Vec<Skipped>,
    /// Derived files dropped because their source changed or disappeared.
    pub removed: usize,
    /// Deobfuscator issues across processed sources.
    pub issues: usize,
    /// Graph edges upserted when indexing into `GraphService`.
    pub facts_indexed: usize,
}

/// A source that was not processed, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// Connects to a `VaultService` endpoint with `64 MiB` message limits.
///
/// # Errors
///
/// Returns [`WorkerError::Transport`] when the endpoint URI is invalid or the
/// initial connection cannot be established.
pub async fn connect_vault(endpoint: &str) -> Result<VaultServiceClient<Channel>, WorkerError> {
    let channel = Endpoint::from_shared(endpoint.to_owned())?
        .connect()
        .await?;
    Ok(VaultServiceClient::new(channel)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES))
}

/// Pulls every source file from `sandbox`, runs the static deobfuscator on
/// changed/new sources, and commits derived outputs back over gRPC.
///
/// # Errors
///
/// Returns [`WorkerError::Rpc`] on gRPC failures (including optimistic concurrency
/// conflicts as `Code::Aborted`), [`WorkerError::TaskJoin`] if a blocking task
/// panics, or [`WorkerError::Json`] if an artifact fails to serialize.
pub async fn deobfuscate_sandbox(
    client: &mut VaultServiceClient<Channel>,
    sandbox: &str,
    options: &Options,
) -> Result<DeobfuscateSummary, WorkerError> {
    run_pass(client, None, sandbox, options).await
}

/// Runs [`deobfuscate_sandbox`] and indexes discovered websites, domains,
/// artifacts, derivations, and `signal` facts into `GraphService`.
///
/// # Errors
///
/// Returns any error from [`deobfuscate_sandbox`] or [`WorkerError::Rpc`] if
/// `GraphService::upsert_facts` fails.
pub async fn deobfuscate_and_index(
    vault: &mut VaultServiceClient<Channel>,
    graph: &mut GraphServiceClient<Channel>,
    sandbox: &str,
    options: &Options,
) -> Result<DeobfuscateSummary, WorkerError> {
    run_pass(vault, Some(graph), sandbox, options).await
}

struct PendingArtifact {
    source_path: String,
    source_origin: Option<String>,
    source_digest: String,
    deobfuscated_path: String,
    report: Report,
}

#[tracing::instrument(skip(client, graph, options))]
async fn run_pass(
    client: &mut VaultServiceClient<Channel>,
    graph: Option<&mut GraphServiceClient<Channel>>,
    sandbox: &str,
    options: &Options,
) -> Result<DeobfuscateSummary, WorkerError> {
    let snapshot = client
        .get_snapshot(pb::GetSnapshotRequest {
            sandbox: sandbox.to_owned(),
            snapshot_id: None,
        })
        .await?
        .into_inner();

    let pipeline = pipeline_fingerprint(options);
    let sources = collect_sources(&snapshot.files);
    let by_path: BTreeMap<&str, &pb::FileEntry> = snapshot
        .files
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let removes = collect_stale_derived(&snapshot.files, &sources, &pipeline);
    let remove_set: BTreeSet<&str> = removes.iter().map(String::as_str).collect();

    let mut summary = DeobfuscateSummary {
        snapshot: snapshot.id,
        removed: removes.len(),
        ..DeobfuscateSummary::default()
    };
    let mut puts = Vec::new();
    let mut artifacts = Vec::new();

    for (path, entry) in &sources {
        let rest = path.strip_prefix("sources/").unwrap_or(path.as_str());
        let flat_path = format!("deobfuscated/{rest}");
        if is_up_to_date(
            &by_path,
            &remove_set,
            &flat_path,
            path,
            &entry.digest,
            &pipeline,
        ) {
            summary.reused.push(path.clone());
            continue;
        }
        if let Some(pending) = process_source(
            client,
            sandbox,
            entry,
            rest,
            &pipeline,
            options,
            &mut puts,
            &mut summary,
        )
        .await?
        {
            artifacts.push(pending);
        }
    }

    if puts.is_empty() && removes.is_empty() {
        tracing::info!(
            snapshot = snapshot.id,
            reused = summary.reused.len(),
            skipped = summary.skipped.len(),
            "deobfuscation up to date"
        );
        return Ok(summary);
    }

    let committed = client
        .commit_snapshot(pb::CommitSnapshotRequest {
            sandbox: sandbox.to_owned(),
            expected_head: (snapshot.id > 0).then_some(snapshot.id),
            check_head: true,
            message: Some("deobfuscate".to_owned()),
            puts,
            removes,
        })
        .await?
        .into_inner();
    summary.snapshot = committed.id;

    if let Some(graph) = graph {
        summary.facts_indexed = index_committed(graph, sandbox, &committed, &artifacts).await?;
    }

    tracing::info!(
        snapshot = committed.id,
        processed = summary.processed.len(),
        reused = summary.reused.len(),
        skipped = summary.skipped.len(),
        removed = summary.removed,
        facts = summary.facts_indexed,
        "deobfuscation finished"
    );
    Ok(summary)
}

async fn index_committed(
    graph: &mut GraphServiceClient<Channel>,
    sandbox: &str,
    committed: &pb::Snapshot,
    artifacts: &[PendingArtifact],
) -> Result<usize, WorkerError> {
    if artifacts.is_empty() {
        return Ok(0);
    }
    let digests: BTreeMap<&str, &str> = committed
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.digest.as_str()))
        .collect();
    let indexed: Vec<IndexedSource<'_>> = artifacts
        .iter()
        .map(|item| IndexedSource {
            sandbox,
            snapshot: committed.id,
            source_path: &item.source_path,
            source_origin: item.source_origin.as_deref(),
            source_digest: &item.source_digest,
            deobfuscated_path: &item.deobfuscated_path,
            deobfuscated_digest: digests
                .get(item.deobfuscated_path.as_str())
                .copied()
                .unwrap_or(&item.source_digest),
            report: &item.report,
        })
        .collect();
    let batch = build_fact_batch(&indexed);
    if batch.entities.is_empty() && batch.edges.is_empty() {
        return Ok(0);
    }
    let res = graph.upsert_facts(batch).await?.into_inner();
    Ok(usize::try_from(res.edges_upserted).unwrap_or(usize::MAX))
}

fn collect_sources(files: &[pb::FileEntry]) -> BTreeMap<String, &pb::FileEntry> {
    files
        .iter()
        .filter(|entry| entry.kind == pb::FileKind::Source as i32)
        .map(|entry| (entry.path.clone(), entry))
        .collect()
}

fn collect_stale_derived(
    files: &[pb::FileEntry],
    sources: &BTreeMap<String, &pb::FileEntry>,
    pipeline: &str,
) -> Vec<String> {
    files
        .iter()
        .filter(|entry| {
            entry.derived_from.as_ref().is_some_and(|derived| {
                derived.pipeline != pipeline
                    || sources
                        .get(&derived.source)
                        .is_none_or(|source| source.digest != derived.digest)
            })
        })
        .map(|entry| entry.path.clone())
        .collect()
}

fn is_up_to_date(
    by_path: &BTreeMap<&str, &pb::FileEntry>,
    remove_set: &BTreeSet<&str>,
    flat_path: &str,
    source_path: &str,
    source_digest: &str,
    pipeline: &str,
) -> bool {
    !remove_set.contains(flat_path)
        && by_path
            .get(flat_path)
            .and_then(|flat| flat.derived_from.as_ref())
            .is_some_and(|derived| {
                derived.source == source_path
                    && derived.digest == source_digest
                    && derived.pipeline == pipeline
            })
}

#[allow(clippy::too_many_arguments)]
async fn process_source(
    client: &mut VaultServiceClient<Channel>,
    sandbox: &str,
    entry: &pb::FileEntry,
    rest: &str,
    pipeline: &str,
    options: &Options,
    puts: &mut Vec<pb::FilePut>,
    summary: &mut DeobfuscateSummary,
) -> Result<Option<PendingArtifact>, WorkerError> {
    let file = client
        .read_file(pb::ReadFileRequest {
            sandbox: sandbox.to_owned(),
            path: entry.path.clone(),
            snapshot_id: None,
        })
        .await?
        .into_inner();

    let Ok(text) = String::from_utf8(file.content) else {
        tracing::warn!(source = %entry.path, "skipping non-UTF-8 source");
        summary.skipped.push(Skipped {
            path: entry.path.clone(),
            reason: "not valid UTF-8".to_owned(),
        });
        return Ok(None);
    };

    tracing::info!(source = %entry.path, bytes = text.len(), "deobfuscating");
    let source_path = entry.path.clone();
    let opts = *options;
    let report =
        tokio::task::spawn_blocking(move || Report::run(Path::new(&source_path), &text, &opts))
            .await?;

    let derivation = pb::Derivation {
        source: entry.path.clone(),
        digest: entry.digest.clone(),
        pipeline: pipeline.to_owned(),
    };
    let deobfuscated_path = format!("deobfuscated/{rest}");

    puts.push(make_put(
        deobfuscated_path.clone(),
        report.flat_source().into_bytes(),
        pb::FileKind::Deobfuscated,
        derivation.clone(),
    ));
    if report.files.len() > 1 {
        for recovered in &report.files {
            puts.push(make_put(
                format!("recovered/{rest}/{}", recovered.path),
                recovered.contents.as_bytes().to_vec(),
                pb::FileKind::Recovered,
                derivation.clone(),
            ));
        }
    }
    build_report_puts(&report, rest, &derivation, puts)?;

    summary.issues += report.manifest.totals.issues;
    summary.processed.push(entry.path.clone());
    Ok(Some(PendingArtifact {
        source_path: entry.path.clone(),
        source_origin: entry.origin.clone(),
        source_digest: entry.digest.clone(),
        deobfuscated_path,
        report,
    }))
}

fn build_report_puts(
    report: &Report,
    rest: &str,
    derivation: &pb::Derivation,
    puts: &mut Vec<pb::FilePut>,
) -> Result<(), WorkerError> {
    let manifest_path = format!("reports/{rest}/manifest.json");
    let graph_path = format!("reports/{rest}/graph.json");
    let unresolved_path = format!("reports/{rest}/unresolved.json");
    let signals_path = format!("reports/{rest}/signals.json");

    let mut signals = report
        .signals
        .to_json()
        .map_err(|source| WorkerError::Json {
            path: signals_path.clone(),
            source,
        })?
        .into_bytes();
    if !signals.ends_with(b"\n") {
        signals.push(b'\n');
    }

    let artifacts = [
        (
            manifest_path.clone(),
            to_json_bytes(&manifest_path, &report.manifest)?,
        ),
        (
            graph_path.clone(),
            to_json_bytes(&graph_path, &report.graph)?,
        ),
        (
            unresolved_path.clone(),
            to_json_bytes(&unresolved_path, &report.unresolved)?,
        ),
        (signals_path, signals),
    ];
    for (path, bytes) in artifacts {
        puts.push(make_put(
            path,
            bytes,
            pb::FileKind::Report,
            derivation.clone(),
        ));
    }
    Ok(())
}

fn make_put(
    path: String,
    content: Vec<u8>,
    kind: pb::FileKind,
    derivation: pb::Derivation,
) -> pb::FilePut {
    pb::FilePut {
        path: Some(path),
        source_url: None,
        content,
        kind: kind as i32,
        origin: None,
        derived_from: Some(derivation),
    }
}

fn to_json_bytes<T: Serialize>(path: &str, value: &T) -> Result<Vec<u8>, WorkerError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|source| WorkerError::Json {
        path: path.to_owned(),
        source,
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn pipeline_fingerprint(options: &Options) -> String {
    let options = format!("{options:?}");
    let sum = digest(&SHA256, options.as_bytes());
    let mut hex = String::with_capacity(12);
    for byte in sum.as_ref().iter().take(6) {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("deobfuscate/{}/{hex}", env!("CARGO_PKG_VERSION"))
}
