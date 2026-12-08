//! Vaults, sandboxes, and staged changes.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::backend::{Backend, DiskBackend, MemoryBackend};
use crate::digest::Digest;
use crate::error::{Result, VaultError};
use crate::manifest::{Derivation, Entry, Kind, Limits, SCHEMA, SandboxMeta, Snapshot};
use crate::path::VPath;
use crate::url::source_path;

const META_FILE: &str = "sandbox.json";

/// A collection of sandboxes sharing one storage backend.
#[derive(Debug, Clone)]
pub struct Vault {
    backend: Arc<dyn Backend>,
}

/// Settings for a new sandbox.
#[derive(Debug, Clone, Default)]
pub struct CreateOptions {
    /// What the sandbox is about, for example `https://example.com`.
    pub target: Option<String>,
    pub limits: Limits,
}

impl Vault {
    /// Wraps any backend.
    #[must_use]
    pub fn new(backend: impl Backend + 'static) -> Self {
        Self {
            backend: Arc::new(backend),
        }
    }

    /// Opens (creating if needed) a vault directory on disk.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be created or is a symlink.
    pub fn open_dir(root: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::new(DiskBackend::open(root)?))
    }

    /// A vault that lives only in memory.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(MemoryBackend::new())
    }

    /// Creates an empty sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidName`] for unsafe names,
    /// [`VaultError::AlreadyExists`] when the name is taken, or a storage error.
    #[tracing::instrument(skip(self, options))]
    pub fn create(&self, name: &str, options: CreateOptions) -> Result<Sandbox> {
        let root = sandbox_root(name)?;
        let meta_path = root.join(META_FILE)?;
        if self.backend.exists(&meta_path)? {
            return Err(VaultError::AlreadyExists(name.to_owned()));
        }
        let meta = SandboxMeta {
            schema: SCHEMA,
            name: name.to_owned(),
            target: options.target,
            head: None,
            limits: options.limits,
        };
        write_json(self.backend.as_ref(), &meta_path, &meta)?;
        tracing::info!("created sandbox");
        Ok(Sandbox {
            backend: Arc::clone(&self.backend),
            root,
            meta,
        })
    }

    /// Opens an existing sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] when it does not exist, or a storage error.
    pub fn open(&self, name: &str) -> Result<Sandbox> {
        let root = sandbox_root(name)?;
        let meta = load_meta(self.backend.as_ref(), &root)?
            .ok_or_else(|| VaultError::NotFound(name.to_owned()))?;
        Ok(Sandbox {
            backend: Arc::clone(&self.backend),
            root,
            meta,
        })
    }

    /// Opens a sandbox, creating it first when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the name is unsafe or storage fails.
    pub fn open_or_create(&self, name: &str, options: CreateOptions) -> Result<Sandbox> {
        match self.open(name) {
            Err(VaultError::NotFound(_)) => self.create(name, options),
            other => other,
        }
    }

    /// Names of all sandboxes, sorted.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot be listed.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for name in self.backend.list_dir(None)? {
            let Ok(root) = sandbox_root(&name) else {
                continue;
            };
            if self.backend.exists(&root.join(META_FILE)?)? {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// Permanently removes a sandbox and all of its history.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] when it does not exist, or a storage error.
    #[tracing::instrument(skip(self))]
    pub fn delete(&self, name: &str) -> Result<()> {
        let root = sandbox_root(name)?;
        if !self.backend.exists(&root.join(META_FILE)?)? {
            return Err(VaultError::NotFound(name.to_owned()));
        }
        self.backend.remove_all(&root)?;
        tracing::info!("deleted sandbox");
        Ok(())
    }
}

/// One isolated target: its files, history, and limits.
#[derive(Debug, Clone)]
pub struct Sandbox {
    backend: Arc<dyn Backend>,
    root: VPath,
    meta: SandboxMeta,
}

impl Sandbox {
    /// Sandbox name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.meta.name
    }

    /// Optional target description.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.meta.target.as_deref()
    }

    /// Size guards.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.meta.limits
    }

    /// Latest committed snapshot id, as of the last load or commit.
    #[must_use]
    pub fn head(&self) -> Option<u64> {
        self.meta.head
    }

    /// Full metadata.
    #[must_use]
    pub fn meta(&self) -> &SandboxMeta {
        &self.meta
    }

    /// Re-reads metadata so `head` reflects commits made by other handles.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox vanished or storage fails.
    pub fn refresh(&mut self) -> Result<()> {
        self.meta = self.reload_meta()?;
        Ok(())
    }

    /// Loads a committed snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::SnapshotNotFound`] or a storage error.
    pub fn snapshot(&self, id: u64) -> Result<Snapshot> {
        read_json(self.backend.as_ref(), &self.snapshot_path(id)?)?
            .ok_or(VaultError::SnapshotNotFound(id))
    }

    /// The head snapshot, or an empty snapshot (`id == 0`) before the first commit.
    ///
    /// # Errors
    ///
    /// Returns a storage error.
    pub fn head_snapshot(&self) -> Result<Snapshot> {
        match self.meta.head {
            Some(id) => self.snapshot(id),
            None => Ok(Snapshot::empty()),
        }
    }

    /// Snapshot ids from head back to the first commit.
    ///
    /// # Errors
    ///
    /// Returns a storage error.
    pub fn history(&self) -> Result<Vec<u64>> {
        let mut ids = Vec::new();
        let mut next = self.meta.head;
        while let Some(id) = next {
            ids.push(id);
            next = self.snapshot(id)?.parent;
        }
        Ok(ids)
    }

    /// Reads a file from the head snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::FileNotFound`], [`VaultError::CorruptObject`], or a
    /// storage error.
    pub fn read(&self, path: &VPath) -> Result<Vec<u8>> {
        self.read_at(&self.head_snapshot()?, path)
    }

    /// Reads a file from a specific snapshot.
    ///
    /// # Errors
    ///
    /// Same as [`Sandbox::read`].
    pub fn read_at(&self, snapshot: &Snapshot, path: &VPath) -> Result<Vec<u8>> {
        let entry = snapshot
            .get(path)
            .ok_or_else(|| VaultError::FileNotFound(path.to_string()))?;
        self.read_entry(entry)
    }

    /// Reads and integrity-checks the blob behind an entry.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::CorruptObject`] when the blob is missing or its
    /// hash does not match, or a storage error.
    pub fn read_entry(&self, entry: &Entry) -> Result<Vec<u8>> {
        self.read_digest(&entry.digest)
    }

    /// Reads and integrity-checks the blob stored under `digest`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::CorruptObject`] when the blob is missing or its
    /// hash does not match, or a storage error.
    pub fn read_digest(&self, digest: &Digest) -> Result<Vec<u8>> {
        let object = digest.object_path(&self.root)?;
        let bytes = self
            .backend
            .read(&object)?
            .ok_or_else(|| VaultError::CorruptObject(digest.to_string()))?;
        if Digest::of(&bytes) != *digest {
            tracing::error!(%digest, "object hash mismatch");
            return Err(VaultError::CorruptObject(digest.to_string()));
        }
        Ok(bytes)
    }

    /// Starts a change set on top of the current head.
    ///
    /// # Errors
    ///
    /// Returns a storage error.
    pub fn stage(&mut self) -> Result<Draft<'_>> {
        let base = self.head_snapshot()?;
        Ok(Draft {
            parent: self.meta.head,
            files: base.files.clone(),
            base: base.files,
            sandbox: self,
        })
    }

    /// Reloads metadata, checks that head matches `expected_head`, and starts
    /// a change set on top of it.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Conflict`] when head differs from `expected_head`,
    /// or a storage error.
    pub fn stage_expecting(&mut self, expected_head: Option<u64>) -> Result<Draft<'_>> {
        self.refresh()?;
        if self.meta.head != expected_head {
            return Err(VaultError::Conflict {
                expected: expected_head,
                found: self.meta.head,
            });
        }
        self.stage()
    }

    /// Writes every file of `snapshot` into a real directory for browsing.
    /// Returns the number of files written.
    ///
    /// # Errors
    ///
    /// Returns a storage error, or [`VaultError::Symlink`] when `dest`
    /// contains symlinks.
    #[tracing::instrument(skip(self, snapshot, dest), fields(sandbox = %self.name(), snapshot = snapshot.id))]
    pub fn export(&self, snapshot: &Snapshot, dest: impl AsRef<Path>) -> Result<usize> {
        let out = DiskBackend::open(dest)?;
        for (path, entry) in &snapshot.files {
            out.write(path, &self.read_entry(entry)?)?;
        }
        tracing::info!(files = snapshot.files.len(), "exported snapshot");
        Ok(snapshot.files.len())
    }

    fn reload_meta(&self) -> Result<SandboxMeta> {
        load_meta(self.backend.as_ref(), &self.root)?
            .ok_or_else(|| VaultError::NotFound(self.meta.name.clone()))
    }

    fn snapshot_path(&self, id: u64) -> Result<VPath> {
        self.root.join(&format!("snapshots/{id}.json"))
    }
}

/// A pending change set. Nothing is visible until [`Draft::commit`].
///
/// Blobs are written as files are added (content-addressed, so this is
/// idempotent); the snapshot that references them is written on commit.
#[derive(Debug)]
pub struct Draft<'a> {
    sandbox: &'a mut Sandbox,
    parent: Option<u64>,
    base: BTreeMap<VPath, Entry>,
    files: BTreeMap<VPath, Entry>,
}

impl Draft<'_> {
    /// Adds or replaces a file.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::FileTooLarge`], [`VaultError::TooManyFiles`], or a
    /// storage error.
    pub fn put(&mut self, path: VPath, bytes: &[u8], kind: Kind) -> Result<Digest> {
        self.insert(path, bytes, kind, None, None)
    }

    /// Adds a collected source under the path derived from its URL
    /// (see [`source_path`]) and returns that path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidUrl`] or any error of [`Draft::put`].
    pub fn put_source(&mut self, url: &str, bytes: &[u8]) -> Result<VPath> {
        let path = source_path(url)?;
        self.insert(
            path.clone(),
            bytes,
            Kind::Source,
            Some(url.trim().to_owned()),
            None,
        )?;
        Ok(path)
    }

    /// Adds a file produced from a source by an analyzer.
    ///
    /// # Errors
    ///
    /// Same as [`Draft::put`].
    pub fn put_derived(
        &mut self,
        path: VPath,
        bytes: &[u8],
        kind: Kind,
        derivation: Derivation,
    ) -> Result<Digest> {
        self.insert(path, bytes, kind, None, Some(derivation))
    }

    /// Removes a file; returns its entry when it existed.
    pub fn remove(&mut self, path: &VPath) -> Option<Entry> {
        self.files.remove(path)
    }

    /// Keeps only the files for which `keep` returns `true`.
    pub fn retain(&mut self, mut keep: impl FnMut(&VPath, &Entry) -> bool) {
        self.files.retain(|path, entry| keep(path, entry));
    }

    /// Entry at `path` in the staged state.
    #[must_use]
    pub fn get(&self, path: &VPath) -> Option<&Entry> {
        self.files.get(path)
    }

    /// Every staged file.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<VPath, Entry> {
        &self.files
    }

    /// `true` when the staged state differs from its parent.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.files != self.base || self.parent.is_none()
    }

    /// Commits the staged state as a new snapshot and moves head to it.
    /// An unchanged draft returns the existing head without writing anything.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Conflict`] when another handle committed since
    /// [`Sandbox::stage`], or a storage error.
    pub fn commit(self, message: Option<&str>) -> Result<Snapshot> {
        let Draft {
            sandbox,
            parent,
            base,
            files,
        } = self;
        if let Some(parent) = parent
            && files == base
        {
            return sandbox.snapshot(parent);
        }
        let mut meta = sandbox.reload_meta()?;
        if meta.head != parent {
            return Err(VaultError::Conflict {
                expected: parent,
                found: meta.head,
            });
        }
        let id = parent.map_or(1, |parent| parent + 1);
        let snapshot = Snapshot {
            schema: SCHEMA,
            id,
            parent,
            message: message.map(str::to_owned),
            files,
        };
        // Snapshot first, then head: a crash in between leaves head valid.
        write_json(
            sandbox.backend.as_ref(),
            &sandbox.snapshot_path(id)?,
            &snapshot,
        )?;
        meta.head = Some(id);
        write_json(
            sandbox.backend.as_ref(),
            &sandbox.root.join(META_FILE)?,
            &meta,
        )?;
        sandbox.meta = meta;
        tracing::info!(
            sandbox = %sandbox.meta.name,
            snapshot = id,
            files = snapshot.files.len(),
            "committed snapshot"
        );
        Ok(snapshot)
    }

    fn insert(
        &mut self,
        path: VPath,
        bytes: &[u8],
        kind: Kind,
        origin: Option<String>,
        derived_from: Option<Derivation>,
    ) -> Result<Digest> {
        let limits = self.sandbox.meta.limits;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > limits.max_file_bytes {
            return Err(VaultError::FileTooLarge {
                path: path.to_string(),
                size,
                limit: limits.max_file_bytes,
            });
        }
        if !self.files.contains_key(&path) && self.files.len() >= limits.max_files {
            return Err(VaultError::TooManyFiles {
                count: self.files.len() + 1,
                limit: limits.max_files,
            });
        }
        let digest = Digest::of(bytes);
        let object = digest.object_path(&self.sandbox.root)?;
        if !self.sandbox.backend.exists(&object)? {
            self.sandbox.backend.write(&object, bytes)?;
        }
        tracing::debug!(%path, %digest, size, ?kind, "staged file");
        self.files.insert(
            path,
            Entry {
                digest: digest.clone(),
                size,
                kind,
                origin,
                derived_from,
            },
        );
        Ok(digest)
    }
}

/// Validates a sandbox name and returns its storage root.
fn sandbox_root(name: &str) -> Result<VPath> {
    let invalid = |reason| VaultError::InvalidName {
        name: name.to_owned(),
        reason,
    };
    if name.is_empty() || name.len() > 128 {
        return Err(invalid("must be 1-128 bytes"));
    }
    if name.starts_with('.') {
        return Err(invalid("must not start with '.'"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(invalid("allowed characters are A-Z a-z 0-9 . - _"));
    }
    VPath::new(name)
}

fn load_meta(backend: &dyn Backend, root: &VPath) -> Result<Option<SandboxMeta>> {
    let meta: Option<SandboxMeta> = read_json(backend, &root.join(META_FILE)?)?;
    if let Some(meta) = &meta
        && meta.schema != SCHEMA
    {
        return Err(VaultError::UnsupportedSchema(meta.schema));
    }
    Ok(meta)
}

fn read_json<T: DeserializeOwned>(backend: &dyn Backend, path: &VPath) -> Result<Option<T>> {
    let Some(bytes) = backend.read(path)? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|source| VaultError::Json {
            path: path.to_string(),
            source,
        })
}

fn to_json_bytes<T: Serialize>(path: &VPath, value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|source| VaultError::Json {
        path: path.to_string(),
        source,
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_json<T: Serialize>(backend: &dyn Backend, path: &VPath, value: &T) -> Result<()> {
    backend.write(path, &to_json_bytes(path, value)?)
}
