mod disk;
mod paths;
mod sandbox;
mod urls;

use std::path::PathBuf;

/// Unique scratch directory under the system temp dir.
pub(crate) fn temp_dir(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "vault-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}
