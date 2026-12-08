//! Standalone gRPC backend server hosting `VaultService`, `GraphService`, and `DomainService`.

use std::env;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use domain::{NetworkConfig, ReconEngine};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Debug)]
struct Config {
    listen: SocketAddr,
    storage: StorageMode,
    network: NetworkConfig,
}

#[derive(Debug)]
enum StorageMode {
    Disk {
        vault_dir: PathBuf,
        graph_db: PathBuf,
    },
    Memory,
}

impl Config {
    fn from_args() -> Result<Self, Box<dyn Error + Send + Sync>> {
        let mut listen = env::var("SERVICES_LISTEN").unwrap_or_else(|_| "127.0.0.1:50051".into());
        let mut vault_dir = env::var("VAULT_DIR").unwrap_or_else(|_| ".vault".into());
        let mut graph_db = env::var("GRAPH_DB").ok();
        let mut dns_raw = env::var("DNS_RESOLVERS").ok();
        let mut proxy_url = env::var("RECON_PROXY").ok();
        let mut in_memory = false;

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => {
                    listen = args.next().ok_or("missing value for --listen")?;
                }
                "--vault-dir" => {
                    vault_dir = args.next().ok_or("missing value for --vault-dir")?;
                }
                "--graph-db" => {
                    graph_db = Some(args.next().ok_or("missing value for --graph-db")?);
                }
                "--dns-resolvers" => {
                    dns_raw = Some(args.next().ok_or("missing value for --dns-resolvers")?);
                }
                "--proxy" => {
                    proxy_url = Some(args.next().ok_or("missing value for --proxy")?);
                }
                "--in-memory" => {
                    in_memory = true;
                }
                other => {
                    return Err(format!("unknown argument: {other}").into());
                }
            }
        }

        let listen: SocketAddr = listen.parse()?;
        let storage = if in_memory {
            StorageMode::Memory
        } else {
            let vault_dir = PathBuf::from(vault_dir);
            let graph_db = graph_db.map_or_else(|| vault_dir.join("graph.sqlite"), PathBuf::from);
            StorageMode::Disk {
                vault_dir,
                graph_db,
            }
        };

        let mut network = NetworkConfig {
            proxy_url: proxy_url.filter(|p| !p.trim().is_empty()),
            ..NetworkConfig::default()
        };
        if let Some(raw) = dns_raw {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let addr = if let Ok(addr) = part.parse::<SocketAddr>() {
                    addr
                } else {
                    SocketAddr::new(part.parse::<IpAddr>()?, 53)
                };
                network.dns_resolvers.push(addr);
            }
        }

        Ok(Self {
            listen,
            storage,
            network,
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
    let (vault_store, graph_store) = match &config.storage {
        StorageMode::Disk {
            vault_dir,
            graph_db,
        } => {
            tracing::info!(
                vault_dir = %vault_dir.display(),
                graph_db = %graph_db.display(),
                "opening disk vault and graph store"
            );
            (
                vault::Vault::open_dir(vault_dir)?,
                graph::GraphStore::open(graph_db)?,
            )
        }
        StorageMode::Memory => {
            tracing::info!("starting in-memory vault and graph store");
            (vault::Vault::in_memory(), graph::GraphStore::in_memory()?)
        }
    };

    let recon_engine = Arc::new(ReconEngine::live(config.network)?);
    let listener = TcpListener::bind(config.listen).await?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, "gRPC services listening");

    services::serve_with_engine_on_listener(
        listener,
        vault_store,
        graph_store,
        recon_engine,
        async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received");
        },
    )
    .await
}
