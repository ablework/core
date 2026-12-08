//! gRPC service host for `ablework/core`.
//!
//! Hosts [`vault::VaultGrpcService`], [`graph::GraphGrpcService`], and
//! [`domain::DomainGrpcService`] alongside v1 gRPC server reflection.

pub mod domain;
pub mod graph;
pub mod vault;

use std::error::Error;
use std::future::Future;
use std::sync::Arc;

use ::domain::{NetworkConfig, ReconEngine};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::transport::server::Router;

pub use crate::domain::DomainGrpcService;
pub use crate::graph::GraphGrpcService;
pub use crate::vault::{MAX_MESSAGE_BYTES, VaultGrpcService};

/// Builds a Tonic [`Router`] serving `VaultService`, `GraphService`,
/// `DomainService` (with default network config), and v1 server reflection.
///
/// # Errors
///
/// Returns an error when initializing the live recon engine or validating
/// embedded protobuf descriptors fails.
pub fn build_router(
    vault_store: ::vault::Vault,
    graph_store: ::graph::GraphStore,
) -> Result<Router, Box<dyn Error + Send + Sync>> {
    let engine = Arc::new(ReconEngine::live(NetworkConfig::default())?);
    Ok(build_router_with_engine(vault_store, graph_store, engine)?)
}

/// Builds a Tonic [`Router`] using an explicit [`ReconEngine`] instance.
///
/// # Errors
///
/// Returns an error when any embedded protobuf descriptor fails validation.
pub fn build_router_with_engine(
    vault_store: ::vault::Vault,
    graph_store: ::graph::GraphStore,
    recon_engine: Arc<ReconEngine>,
) -> Result<Router, tonic_reflection::server::Error> {
    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(proto::vault::v1::FILE_DESCRIPTOR_SET)
        .register_encoded_file_descriptor_set(proto::graph::v1::FILE_DESCRIPTOR_SET)
        .register_encoded_file_descriptor_set(proto::domain::v1::FILE_DESCRIPTOR_SET)
        .build_v1()?;
    let domain_svc =
        DomainGrpcService::with_engine(recon_engine, vault_store.clone(), graph_store.clone());
    Ok(Server::builder()
        .add_service(VaultGrpcService::new(vault_store).into_server())
        .add_service(GraphGrpcService::new(graph_store).into_server())
        .add_service(domain_svc.into_server())
        .add_service(reflection))
}

/// Serves all configured gRPC services on an already-bound [`TcpListener`]
/// until `shutdown` resolves.
///
/// # Errors
///
/// Returns an error when server reflection fails to initialize or Tonic's
/// transport server exits with an error.
pub async fn serve_on_listener<F>(
    listener: TcpListener,
    vault_store: ::vault::Vault,
    graph_store: ::graph::GraphStore,
    shutdown: F,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    F: Future<Output = ()> + Send + 'static,
{
    let router = build_router(vault_store, graph_store)?;
    let incoming = TcpListenerStream::new(listener);
    router
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await?;
    Ok(())
}

/// Serves all configured gRPC services with a custom [`ReconEngine`].
///
/// # Errors
///
/// Returns an error when server reflection fails to initialize or Tonic's
/// transport server exits with an error.
pub async fn serve_with_engine_on_listener<F>(
    listener: TcpListener,
    vault_store: ::vault::Vault,
    graph_store: ::graph::GraphStore,
    recon_engine: Arc<ReconEngine>,
    shutdown: F,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    F: Future<Output = ()> + Send + 'static,
{
    let router = build_router_with_engine(vault_store, graph_store, recon_engine)?;
    let incoming = TcpListenerStream::new(listener);
    router
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await?;
    Ok(())
}
