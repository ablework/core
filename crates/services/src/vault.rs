//! gRPC implementation of `ablework.vault.v1.VaultService`.

use std::sync::{Arc, Mutex};

use proto::vault::v1 as pb;
use proto::vault::v1::vault_service_server::{VaultService, VaultServiceServer};
use tonic::{Request, Response, Status};
use vault::{
    CreateOptions, Derivation, Digest, Entry, Kind, Limits, SandboxMeta, Snapshot, VPath, Vault,
    VaultError,
};

/// Maximum gRPC frame size accepted and emitted by [`VaultGrpcService`].
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Tonic gRPC service backed by a [`Vault`].
///
/// Blocking storage operations are dispatched onto Tokio's blocking pool, and
/// mutating operations serialize under an in-process lock so concurrent RPCs
/// never race on `sandbox.json`.
#[derive(Debug, Clone)]
pub struct VaultGrpcService {
    vault: Vault,
    commit_lock: Arc<Mutex<()>>,
}

impl VaultGrpcService {
    /// Wraps `vault` as a gRPC service.
    #[must_use]
    pub fn new(vault: Vault) -> Self {
        Self {
            vault,
            commit_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Converts this service into a [`VaultServiceServer`] with the workspace
    /// message-size limit (`64 MiB`).
    #[must_use]
    pub fn into_server(self) -> VaultServiceServer<Self> {
        VaultServiceServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    async fn run_blocking<F, T>(&self, task: F) -> Result<T, Status>
    where
        F: FnOnce(&Vault, &Mutex<()>) -> Result<T, Status> + Send + 'static,
        T: Send + 'static,
    {
        let vault = self.vault.clone();
        let lock = Arc::clone(&self.commit_lock);
        tokio::task::spawn_blocking(move || task(&vault, &lock))
            .await
            .map_err(|error| Status::internal(format!("blocking task failed: {error}")))?
    }
}

#[tonic::async_trait]
impl VaultService for VaultGrpcService {
    async fn create_sandbox(
        &self,
        request: Request<pb::CreateSandboxRequest>,
    ) -> Result<Response<pb::SandboxInfo>, Status> {
        let req = request.into_inner();
        let limits = match req.limits {
            Some(limits) => limits_from_proto(limits)?,
            None => Limits::default(),
        };
        let options = CreateOptions {
            target: req.target,
            limits,
        };
        let info = self
            .run_blocking(move |vault, lock| {
                let _guard = lock_commit(lock)?;
                let sandbox = if req.if_not_exists {
                    vault.open_or_create(&req.name, options)
                } else {
                    vault.create(&req.name, options)
                }
                .map_err(status_from_error)?;
                Ok(meta_to_proto(sandbox.meta()))
            })
            .await?;
        Ok(Response::new(info))
    }

    async fn get_sandbox(
        &self,
        request: Request<pb::GetSandboxRequest>,
    ) -> Result<Response<pb::SandboxInfo>, Status> {
        let req = request.into_inner();
        let info = self
            .run_blocking(move |vault, _| {
                let sandbox = vault.open(&req.name).map_err(status_from_error)?;
                Ok(meta_to_proto(sandbox.meta()))
            })
            .await?;
        Ok(Response::new(info))
    }

    async fn list_sandboxes(
        &self,
        _request: Request<pb::ListSandboxesRequest>,
    ) -> Result<Response<pb::ListSandboxesResponse>, Status> {
        let names = self
            .run_blocking(move |vault, _| vault.list().map_err(status_from_error))
            .await?;
        Ok(Response::new(pb::ListSandboxesResponse { names }))
    }

    async fn delete_sandbox(
        &self,
        request: Request<pb::DeleteSandboxRequest>,
    ) -> Result<Response<pb::DeleteSandboxResponse>, Status> {
        let req = request.into_inner();
        self.run_blocking(move |vault, lock| {
            let _guard = lock_commit(lock)?;
            vault.delete(&req.name).map_err(status_from_error)
        })
        .await?;
        Ok(Response::new(pb::DeleteSandboxResponse {}))
    }

    async fn get_snapshot(
        &self,
        request: Request<pb::GetSnapshotRequest>,
    ) -> Result<Response<pb::Snapshot>, Status> {
        let req = request.into_inner();
        let snapshot = self
            .run_blocking(move |vault, _| {
                let sandbox = vault.open(&req.sandbox).map_err(status_from_error)?;
                let snap = match req.snapshot_id {
                    Some(id) => sandbox.snapshot(id),
                    None => sandbox.head_snapshot(),
                }
                .map_err(status_from_error)?;
                Ok(snapshot_to_proto(&snap))
            })
            .await?;
        Ok(Response::new(snapshot))
    }

    async fn list_history(
        &self,
        request: Request<pb::ListHistoryRequest>,
    ) -> Result<Response<pb::ListHistoryResponse>, Status> {
        let req = request.into_inner();
        let snapshot_ids = self
            .run_blocking(move |vault, _| {
                let sandbox = vault.open(&req.sandbox).map_err(status_from_error)?;
                sandbox.history().map_err(status_from_error)
            })
            .await?;
        Ok(Response::new(pb::ListHistoryResponse { snapshot_ids }))
    }

    async fn read_file(
        &self,
        request: Request<pb::ReadFileRequest>,
    ) -> Result<Response<pb::ReadFileResponse>, Status> {
        let req = request.into_inner();
        let response = self
            .run_blocking(move |vault, _| {
                let sandbox = vault.open(&req.sandbox).map_err(status_from_error)?;
                let vpath = VPath::new(req.path).map_err(status_from_error)?;
                let snapshot = match req.snapshot_id {
                    Some(id) => sandbox.snapshot(id),
                    None => sandbox.head_snapshot(),
                }
                .map_err(status_from_error)?;
                let entry = snapshot
                    .get(&vpath)
                    .ok_or_else(|| Status::not_found(format!("file {vpath:?} not found")))?;
                let content = sandbox.read_entry(entry).map_err(status_from_error)?;
                Ok(pb::ReadFileResponse {
                    entry: Some(entry_to_proto(&vpath, entry)),
                    content,
                })
            })
            .await?;
        Ok(Response::new(response))
    }

    async fn read_blob(
        &self,
        request: Request<pb::ReadBlobRequest>,
    ) -> Result<Response<pb::ReadBlobResponse>, Status> {
        let req = request.into_inner();
        let response = self
            .run_blocking(move |vault, _| {
                let sandbox = vault.open(&req.sandbox).map_err(status_from_error)?;
                let digest = Digest::try_from(req.digest).map_err(status_from_error)?;
                let content = sandbox.read_digest(&digest).map_err(status_from_error)?;
                Ok(pb::ReadBlobResponse {
                    digest: digest.into(),
                    content,
                })
            })
            .await?;
        Ok(Response::new(response))
    }

    async fn commit_snapshot(
        &self,
        request: Request<pb::CommitSnapshotRequest>,
    ) -> Result<Response<pb::Snapshot>, Status> {
        let req = request.into_inner();
        let committed = self
            .run_blocking(move |vault, lock| commit_blocking(vault, lock, req))
            .await?;
        Ok(Response::new(committed))
    }
}

fn commit_blocking(
    vault: &Vault,
    lock: &Mutex<()>,
    req: pb::CommitSnapshotRequest,
) -> Result<pb::Snapshot, Status> {
    let _guard = lock_commit(lock)?;
    let mut sandbox = vault.open(&req.sandbox).map_err(status_from_error)?;
    let mut draft = if req.check_head {
        sandbox.stage_expecting(req.expected_head)
    } else {
        sandbox.stage()
    }
    .map_err(status_from_error)?;

    for path in req.removes {
        let vpath = VPath::new(path).map_err(status_from_error)?;
        draft.remove(&vpath);
    }
    for put in req.puts {
        apply_put(&mut draft, put)?;
    }

    let snapshot = draft
        .commit(req.message.as_deref())
        .map_err(status_from_error)?;
    Ok(snapshot_to_proto(&snapshot))
}

fn apply_put(draft: &mut vault::Draft<'_>, put: pb::FilePut) -> Result<(), Status> {
    match (put.source_url, put.path) {
        (Some(_), Some(_)) => Err(Status::invalid_argument(
            "FilePut cannot specify both path and source_url",
        )),
        (Some(url), None) => {
            if put.derived_from.is_some() || put.origin.is_some() {
                return Err(Status::invalid_argument(
                    "source_url FilePut derives origin and kind automatically",
                ));
            }
            draft
                .put_source(&url, &put.content)
                .map(|_| ())
                .map_err(status_from_error)
        }
        (None, Some(path)) => {
            let vpath = VPath::new(path).map_err(status_from_error)?;
            let kind = kind_from_proto(put.kind)?;
            if let Some(derivation) = put.derived_from {
                let derivation = derivation_from_proto(derivation)?;
                draft
                    .put_derived(vpath, &put.content, kind, derivation)
                    .map_err(status_from_error)?;
            } else {
                draft
                    .put(vpath, &put.content, kind)
                    .map_err(status_from_error)?;
            }
            Ok(())
        }
        (None, None) => Err(Status::invalid_argument(
            "FilePut requires either path or source_url",
        )),
    }
}

fn lock_commit(lock: &Mutex<()>) -> Result<std::sync::MutexGuard<'_, ()>, Status> {
    lock.lock()
        .map_err(|_| Status::internal("service commit lock poisoned"))
}

fn limits_from_proto(limits: pb::Limits) -> Result<Limits, Status> {
    let max_files = usize::try_from(limits.max_files)
        .map_err(|_| Status::invalid_argument("max_files exceeds platform usize"))?;
    Ok(Limits {
        max_file_bytes: limits.max_file_bytes,
        max_files,
    })
}

fn meta_to_proto(meta: &SandboxMeta) -> pb::SandboxInfo {
    pb::SandboxInfo {
        name: meta.name.clone(),
        target: meta.target.clone(),
        head: meta.head,
        limits: Some(pb::Limits {
            max_file_bytes: meta.limits.max_file_bytes,
            max_files: meta.limits.max_files as u64,
        }),
    }
}

fn snapshot_to_proto(snapshot: &Snapshot) -> pb::Snapshot {
    let files = snapshot
        .files
        .iter()
        .map(|(path, entry)| entry_to_proto(path, entry))
        .collect();
    pb::Snapshot {
        id: snapshot.id,
        parent: snapshot.parent,
        message: snapshot.message.clone(),
        files,
    }
}

fn entry_to_proto(path: &VPath, entry: &Entry) -> pb::FileEntry {
    pb::FileEntry {
        path: path.as_str().to_owned(),
        digest: entry.digest.as_str().to_owned(),
        size: entry.size,
        kind: kind_to_proto(entry.kind) as i32,
        origin: entry.origin.clone(),
        derived_from: entry.derived_from.as_ref().map(|d| pb::Derivation {
            source: d.source.as_str().to_owned(),
            digest: d.digest.as_str().to_owned(),
            pipeline: d.pipeline.clone(),
        }),
    }
}

fn kind_to_proto(kind: Kind) -> pb::FileKind {
    match kind {
        Kind::Source => pb::FileKind::Source,
        Kind::Deobfuscated => pb::FileKind::Deobfuscated,
        Kind::Recovered => pb::FileKind::Recovered,
        Kind::Report => pb::FileKind::Report,
    }
}

fn kind_from_proto(raw: i32) -> Result<Kind, Status> {
    match pb::FileKind::try_from(raw) {
        Ok(pb::FileKind::Source) => Ok(Kind::Source),
        Ok(pb::FileKind::Deobfuscated) => Ok(Kind::Deobfuscated),
        Ok(pb::FileKind::Recovered) => Ok(Kind::Recovered),
        Ok(pb::FileKind::Report) => Ok(Kind::Report),
        Ok(pb::FileKind::Unspecified) | Err(_) => {
            Err(Status::invalid_argument(format!("invalid FileKind: {raw}")))
        }
    }
}

fn derivation_from_proto(derivation: pb::Derivation) -> Result<Derivation, Status> {
    Ok(Derivation {
        source: VPath::new(derivation.source).map_err(status_from_error)?,
        digest: Digest::try_from(derivation.digest).map_err(status_from_error)?,
        pipeline: derivation.pipeline,
    })
}

// Passed directly as a function item to `Result::map_err`.
#[allow(clippy::needless_pass_by_value)]
fn status_from_error(error: VaultError) -> Status {
    match &error {
        VaultError::InvalidPath { .. }
        | VaultError::InvalidName { .. }
        | VaultError::InvalidUrl { .. }
        | VaultError::InvalidDigest(_)
        | VaultError::FileTooLarge { .. }
        | VaultError::TooManyFiles { .. } => Status::invalid_argument(error.to_string()),
        VaultError::AlreadyExists(_) => Status::already_exists(error.to_string()),
        VaultError::NotFound(_) | VaultError::SnapshotNotFound(_) | VaultError::FileNotFound(_) => {
            Status::not_found(error.to_string())
        }
        VaultError::Conflict { .. } => Status::aborted(error.to_string()),
        VaultError::CorruptObject(_) => Status::data_loss(error.to_string()),
        VaultError::Symlink(_)
        | VaultError::UnsupportedSchema(_)
        | VaultError::Io { .. }
        | VaultError::Json { .. }
        | VaultError::Poisoned => Status::internal(error.to_string()),
    }
}
