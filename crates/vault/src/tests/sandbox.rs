use crate::{Backend, CreateOptions, Kind, Limits, MemoryBackend, VPath, Vault, VaultError};

fn path(raw: &str) -> VPath {
    VPath::new(raw).unwrap()
}

#[test]
fn create_open_list_delete() {
    let vault = Vault::in_memory();
    vault
        .create(
            "example.com",
            CreateOptions {
                target: Some("https://example.com".into()),
                ..CreateOptions::default()
            },
        )
        .unwrap();
    vault.create("other", CreateOptions::default()).unwrap();
    assert!(matches!(
        vault.create("other", CreateOptions::default()),
        Err(VaultError::AlreadyExists(_))
    ));
    assert_eq!(vault.list().unwrap(), ["example.com", "other"]);

    let opened = vault.open("example.com").unwrap();
    assert_eq!(opened.target(), Some("https://example.com"));
    assert_eq!(opened.head(), None);

    vault.delete("other").unwrap();
    assert_eq!(vault.list().unwrap(), ["example.com"]);
    assert!(matches!(vault.open("other"), Err(VaultError::NotFound(_))));
}

#[test]
fn rejects_unsafe_sandbox_names() {
    let vault = Vault::in_memory();
    for name in ["", "..", ".hidden", "a/b", "a\\b", "a b", "x:y"] {
        assert!(
            matches!(
                vault.create(name, CreateOptions::default()),
                Err(VaultError::InvalidName { .. })
            ),
            "{name:?} should be rejected"
        );
    }
}

#[test]
fn snapshots_keep_history_and_dedupe_blobs() {
    let vault = Vault::in_memory();
    let mut sandbox = vault.create("site", CreateOptions::default()).unwrap();

    let mut draft = sandbox.stage().unwrap();
    let app = draft
        .put_source("https://site.test/app.js", b"var a = 1;")
        .unwrap();
    draft
        .put_source("https://site.test/copy.js", b"var a = 1;")
        .unwrap();
    let first = draft.commit(Some("initial crawl")).unwrap();
    assert_eq!(first.id, 1);
    assert_eq!(first.files.len(), 2);
    let entry = first.get(&app).unwrap();
    assert_eq!(entry.kind, Kind::Source);
    assert_eq!(entry.origin.as_deref(), Some("https://site.test/app.js"));
    assert_eq!(first.files.values().next().unwrap().digest, entry.digest);

    let mut draft = sandbox.stage().unwrap();
    draft
        .put_source("https://site.test/app.js", b"var a = 2;")
        .unwrap();
    let second = draft.commit(None).unwrap();
    assert_eq!(second.id, 2);
    assert_eq!(second.parent, Some(1));

    assert_eq!(sandbox.read(&app).unwrap(), b"var a = 2;");
    assert_eq!(sandbox.read_at(&first, &app).unwrap(), b"var a = 1;");
    assert_eq!(sandbox.history().unwrap(), [2, 1]);

    // Reopening sees the same state.
    let reopened = vault.open("site").unwrap();
    assert_eq!(reopened.head(), Some(2));
    assert_eq!(reopened.head_snapshot().unwrap(), second);
}

#[test]
fn unchanged_draft_does_not_create_a_snapshot() {
    let vault = Vault::in_memory();
    let mut sandbox = vault.create("site", CreateOptions::default()).unwrap();
    let mut draft = sandbox.stage().unwrap();
    draft.put(path("notes.txt"), b"x", Kind::Report).unwrap();
    draft.commit(None).unwrap();

    let mut draft = sandbox.stage().unwrap();
    draft.put(path("notes.txt"), b"x", Kind::Report).unwrap();
    assert!(!draft.is_dirty());
    assert_eq!(draft.commit(None).unwrap().id, 1);
    assert_eq!(sandbox.head(), Some(1));
}

#[test]
fn remove_drops_file_from_new_snapshot_only() {
    let vault = Vault::in_memory();
    let mut sandbox = vault.create("site", CreateOptions::default()).unwrap();
    let mut draft = sandbox.stage().unwrap();
    let app = draft.put_source("https://site.test/app.js", b"1").unwrap();
    let first = draft.commit(None).unwrap();

    let mut draft = sandbox.stage().unwrap();
    assert!(draft.remove(&app).is_some());
    draft.commit(None).unwrap();
    assert!(matches!(
        sandbox.read(&app),
        Err(VaultError::FileNotFound(_))
    ));
    assert_eq!(sandbox.read_at(&first, &app).unwrap(), b"1");
}

#[test]
fn concurrent_commits_conflict() {
    let vault = Vault::in_memory();
    let mut a = vault.create("site", CreateOptions::default()).unwrap();
    let mut b = vault.open("site").unwrap();

    let mut draft = a.stage().unwrap();
    draft.put(path("a"), b"a", Kind::Source).unwrap();
    draft.commit(None).unwrap();

    let mut draft = b.stage().unwrap();
    draft.put(path("b"), b"b", Kind::Source).unwrap();
    assert!(matches!(
        draft.commit(None),
        Err(VaultError::Conflict {
            expected: None,
            found: Some(1)
        })
    ));

    b.refresh().unwrap();
    let mut draft = b.stage().unwrap();
    draft.put(path("b"), b"b", Kind::Source).unwrap();
    assert_eq!(draft.commit(None).unwrap().files.len(), 2);
}

#[test]
fn limits_are_enforced() {
    let vault = Vault::in_memory();
    let mut sandbox = vault
        .create(
            "site",
            CreateOptions {
                target: None,
                limits: Limits {
                    max_file_bytes: 4,
                    max_files: 2,
                },
            },
        )
        .unwrap();
    let mut draft = sandbox.stage().unwrap();
    assert!(matches!(
        draft.put(path("big"), b"12345", Kind::Source),
        Err(VaultError::FileTooLarge {
            size: 5,
            limit: 4,
            ..
        })
    ));
    draft.put(path("a"), b"1", Kind::Source).unwrap();
    draft.put(path("b"), b"2", Kind::Source).unwrap();
    // Replacing an existing file is fine; adding a third is not.
    draft.put(path("a"), b"3", Kind::Source).unwrap();
    assert!(matches!(
        draft.put(path("c"), b"4", Kind::Source),
        Err(VaultError::TooManyFiles { count: 3, limit: 2 })
    ));
}

#[test]
fn corrupt_objects_are_detected() {
    let backend = std::sync::Arc::new(MemoryBackend::new());
    let vault = Vault::new(SharedMemory(std::sync::Arc::clone(&backend)));
    let mut sandbox = vault.create("site", CreateOptions::default()).unwrap();
    let mut draft = sandbox.stage().unwrap();
    let digest = draft.put(path("a.js"), b"original", Kind::Source).unwrap();
    draft.commit(None).unwrap();

    let object = digest.object_path(&path("site")).unwrap();
    backend.write(&object, b"tampered").unwrap();
    assert!(matches!(
        sandbox.read(&path("a.js")),
        Err(VaultError::CorruptObject(_))
    ));
}

#[test]
fn identical_inputs_produce_identical_metadata() {
    let snapshot_json = || {
        let vault = Vault::in_memory();
        let mut sandbox = vault.create("site", CreateOptions::default()).unwrap();
        let mut draft = sandbox.stage().unwrap();
        draft.put_source("https://site.test/b.js", b"b").unwrap();
        draft.put_source("https://site.test/a.js", b"a").unwrap();
        serde_json::to_string(&draft.commit(None).unwrap()).unwrap()
    };
    assert_eq!(snapshot_json(), snapshot_json());
}

/// Lets a test keep a handle to the backend it gave the vault.
#[derive(Debug)]
struct SharedMemory(std::sync::Arc<MemoryBackend>);

impl Backend for SharedMemory {
    fn read(&self, path: &VPath) -> crate::Result<Option<Vec<u8>>> {
        self.0.read(path)
    }
    fn write(&self, path: &VPath, bytes: &[u8]) -> crate::Result<()> {
        self.0.write(path, bytes)
    }
    fn exists(&self, path: &VPath) -> crate::Result<bool> {
        self.0.exists(path)
    }
    fn list_dir(&self, dir: Option<&VPath>) -> crate::Result<Vec<String>> {
        self.0.list_dir(dir)
    }
    fn remove_all(&self, path: &VPath) -> crate::Result<()> {
        self.0.remove_all(path)
    }
}
