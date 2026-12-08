//! Storage backends: where a vault's bytes physically live.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Result, VaultError};
use crate::path::VPath;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Byte storage addressed by [`VPath`].
///
/// Implementations must never touch anything outside their own root.
pub trait Backend: Send + Sync + fmt::Debug {
    /// Reads a file, or `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the storage cannot be read.
    fn read(&self, path: &VPath) -> Result<Option<Vec<u8>>>;

    /// Creates or replaces a file, creating parent directories as needed.
    /// Replacement must be atomic: readers see the old or the new bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the storage cannot be written.
    fn write(&self, path: &VPath, bytes: &[u8]) -> Result<()>;

    /// `true` when a file exists at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error when the storage cannot be queried.
    fn exists(&self, path: &VPath) -> Result<bool>;

    /// Sorted names directly under `dir` (`None` = root). Missing dirs are empty.
    ///
    /// # Errors
    ///
    /// Returns an error when the storage cannot be listed.
    fn list_dir(&self, dir: Option<&VPath>) -> Result<Vec<String>>;

    /// Removes a file or a whole subtree. Missing paths are not an error.
    ///
    /// # Errors
    ///
    /// Returns an error when the storage cannot be modified.
    fn remove_all(&self, path: &VPath) -> Result<()>;
}

/// Ephemeral in-process storage, mainly for tests and one-shot jobs.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    files: Mutex<BTreeMap<VPath, Vec<u8>>>,
}

impl MemoryBackend {
    /// Empty storage.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<VPath, Vec<u8>>>> {
        self.files.lock().map_err(|_| VaultError::Poisoned)
    }
}

impl Backend for MemoryBackend {
    fn read(&self, path: &VPath) -> Result<Option<Vec<u8>>> {
        Ok(self.lock()?.get(path).cloned())
    }

    fn write(&self, path: &VPath, bytes: &[u8]) -> Result<()> {
        self.lock()?.insert(path.clone(), bytes.to_vec());
        Ok(())
    }

    fn exists(&self, path: &VPath) -> Result<bool> {
        Ok(self.lock()?.contains_key(path))
    }

    fn list_dir(&self, dir: Option<&VPath>) -> Result<Vec<String>> {
        let files = self.lock()?;
        let mut names: Vec<String> = files
            .keys()
            .filter_map(|path| match dir {
                Some(dir) => path.strip_prefix(dir),
                None => Some(path.as_str()),
            })
            .filter_map(|rest| rest.split('/').next())
            .map(str::to_owned)
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn remove_all(&self, path: &VPath) -> Result<()> {
        self.lock()?.retain(|key, _| !key.starts_with(path));
        Ok(())
    }
}

/// Persistent storage rooted at one directory.
///
/// Every access walks the path component by component and refuses symlinks,
/// so a planted link cannot redirect reads or writes outside the root.
/// Writes go to a temporary sibling first and are then renamed into place.
#[derive(Debug, Clone)]
pub struct DiskBackend {
    root: PathBuf,
}

impl DiskBackend {
    /// Opens (creating if needed) a storage directory.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be created or resolved,
    /// or when the root itself is a symlink.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        let display = root.display().to_string();
        fs::create_dir_all(root).map_err(|error| VaultError::io(&display, error))?;
        let meta = fs::symlink_metadata(root).map_err(|error| VaultError::io(&display, error))?;
        if meta.file_type().is_symlink() {
            return Err(VaultError::Symlink(display));
        }
        let root = fs::canonicalize(root).map_err(|error| VaultError::io(&display, error))?;
        tracing::debug!(root = %root.display(), "opened disk backend");
        Ok(Self { root })
    }

    /// The canonical root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Maps `path` under the root, refusing any existing symlink component.
    fn resolve(&self, path: &VPath) -> Result<PathBuf> {
        let mut current = self.root.clone();
        let mut missing = false;
        for segment in path.segments() {
            current.push(segment);
            if missing {
                continue;
            }
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(VaultError::Symlink(path.to_string()));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => missing = true,
                Err(error) => return Err(VaultError::io(path.as_str(), error)),
            }
        }
        Ok(current)
    }
}

impl Backend for DiskBackend {
    fn read(&self, path: &VPath) -> Result<Option<Vec<u8>>> {
        let full = self.resolve(path)?;
        match fs::read(&full) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(VaultError::io(path.as_str(), error)),
        }
    }

    fn write(&self, path: &VPath, bytes: &[u8]) -> Result<()> {
        let full = self.resolve(path)?;
        let parent = full
            .parent()
            .ok_or_else(|| VaultError::io(path.as_str(), io::Error::other("no parent")))?;
        fs::create_dir_all(parent).map_err(|error| VaultError::io(path.as_str(), error))?;
        // Re-check after creating directories so a link raced into place is caught.
        let full = self.resolve(path)?;
        let tmp = parent.join(format!(
            ".{}.tmp-{}-{}",
            path.file_name(),
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> io::Result<()> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&tmp, &full)
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::io(path.as_str(), error));
        }
        Ok(())
    }

    fn exists(&self, path: &VPath) -> Result<bool> {
        let full = self.resolve(path)?;
        match fs::symlink_metadata(&full) {
            Ok(meta) => Ok(meta.is_file()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(VaultError::io(path.as_str(), error)),
        }
    }

    fn list_dir(&self, dir: Option<&VPath>) -> Result<Vec<String>> {
        let (full, label) = match dir {
            Some(dir) => (self.resolve(dir)?, dir.to_string()),
            None => (self.root.clone(), String::new()),
        };
        let entries = match fs::read_dir(&full) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(VaultError::io(label, error)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| VaultError::io(&label, error))?;
            // Skip non-UTF-8 names and hidden temporaries; neither is ours.
            if let Ok(name) = entry.file_name().into_string()
                && !name.starts_with('.')
            {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    fn remove_all(&self, path: &VPath) -> Result<()> {
        let full = self.resolve(path)?;
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(VaultError::io(path.as_str(), error)),
        };
        let result = if meta.is_dir() {
            fs::remove_dir_all(&full)
        } else {
            fs::remove_file(&full)
        };
        result.map_err(|error| VaultError::io(path.as_str(), error))
    }
}
