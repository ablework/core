//! Standalone worker binary that deobfuscates one sandbox via `VaultService`
//! and indexes extracted facts into `GraphService`.

use std::env;
use std::error::Error;

use tracing_subscriber::EnvFilter;
use unveil::Options;
use worker::{
    WorkerError, connect_graph, connect_vault, deobfuscate_and_index, deobfuscate_sandbox,
};

struct Config {
    vault_addr: String,
    graph_addr: Option<String>,
    sandbox: String,
}

impl Config {
    fn from_args() -> Result<Self, WorkerError> {
        let mut vault_addr =
            env::var("VAULT_ADDR").unwrap_or_else(|_| "http://127.0.0.1:50051".into());
        let mut graph_addr: Option<String> = env::var("GRAPH_ADDR").ok();
        let mut sandbox: Option<String> = env::var("VAULT_SANDBOX").ok();
        let mut no_graph = false;

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--vault" => {
                    vault_addr = args.next().ok_or_else(|| {
                        WorkerError::InvalidConfig("missing value for --vault".into())
                    })?;
                }
                "--graph" => {
                    graph_addr = Some(args.next().ok_or_else(|| {
                        WorkerError::InvalidConfig("missing value for --graph".into())
                    })?);
                }
                "--no-graph" => {
                    no_graph = true;
                }
                "--sandbox" => {
                    sandbox = Some(args.next().ok_or_else(|| {
                        WorkerError::InvalidConfig("missing value for --sandbox".into())
                    })?);
                }
                other => {
                    return Err(WorkerError::InvalidConfig(format!(
                        "unknown argument: {other}"
                    )));
                }
            }
        }

        let sandbox = sandbox.ok_or_else(|| {
            WorkerError::InvalidConfig("provide --sandbox <name> or VAULT_SANDBOX".into())
        })?;
        let graph_addr = if no_graph {
            None
        } else {
            Some(graph_addr.unwrap_or_else(|| vault_addr.clone()))
        };
        Ok(Self {
            vault_addr,
            graph_addr,
            sandbox,
        })
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();
    let config = Config::from_args()?;
    let mut vault = connect_vault(&config.vault_addr).await?;
    let summary = match &config.graph_addr {
        Some(graph_addr) => {
            let mut graph = connect_graph(graph_addr).await?;
            deobfuscate_and_index(&mut vault, &mut graph, &config.sandbox, &Options::default())
                .await?
        }
        None => deobfuscate_sandbox(&mut vault, &config.sandbox, &Options::default()).await?,
    };
    tracing::info!(
        sandbox = %config.sandbox,
        snapshot = summary.snapshot,
        processed = summary.processed.len(),
        reused = summary.reused.len(),
        skipped = summary.skipped.len(),
        removed = summary.removed,
        issues = summary.issues,
        facts_indexed = summary.facts_indexed,
        "worker pass complete"
    );
    Ok(())
}
