use super::temp_dir;
use crate::{Backend, CreateOptions, DiskBackend, Kind, VPath, Vault, VaultError};

#[test]
fn disk_vault_persists_across_reopen_and_exports() {
    let root = temp_dir("persist");
    let app;
    {
        let vault = Vault::open_dir(&root).unwrap();
        let mut sandbox = vault.create("site", CreateOptions::default()).unwrap();
        let mut draft = sandbox.stage().unwrap();
        app = draft
            .put_source("https://site.test/js/app.js", b"let x = 1;")
            .unwrap();
        draft.commit(None).unwrap();
    }
    let vault = Vault::open_dir(&root).unwrap();
    assert_eq!(vault.list().unwrap(), ["site"]);
    let sandbox = vault.open("site").unwrap();
    assert_eq!(sandbox.read(&app).unwrap(), b"let x = 1;");

    let out = temp_dir("export");
    let count = sandbox
        .export(&sandbox.head_snapshot().unwrap(), &out)
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        std::fs::read(out.join("sources/https/site.test/js/app.js")).unwrap(),
        b"let x = 1;"
    );

    vault.delete("site").unwrap();
    assert_eq!(vault.list().unwrap(), Vec::<String>::new());
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(out).unwrap();
}

#[test]
fn disk_backend_round_trips_and_lists() {
    let root = temp_dir("roundtrip");
    let backend = DiskBackend::open(&root).unwrap();
    let file = VPath::new("a/b/c.txt").unwrap();
    assert_eq!(backend.read(&file).unwrap(), None);
    backend.write(&file, b"one").unwrap();
    backend.write(&file, b"two").unwrap();
    assert_eq!(backend.read(&file).unwrap().unwrap(), b"two");
    assert!(backend.exists(&file).unwrap());
    assert_eq!(backend.list_dir(None).unwrap(), ["a"]);
    assert_eq!(
        backend.list_dir(Some(&VPath::new("a/b").unwrap())).unwrap(),
        ["c.txt"]
    );
    backend.remove_all(&VPath::new("a").unwrap()).unwrap();
    assert!(!backend.exists(&file).unwrap());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn disk_backend_refuses_symlinks() {
    let root = temp_dir("symlink");
    let outside = temp_dir("symlink-outside");
    let backend = DiskBackend::open(&root).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("evil")).unwrap();

    let through_link = VPath::new("evil/payload.txt").unwrap();
    assert!(matches!(
        backend.write(&through_link, b"x"),
        Err(VaultError::Symlink(_))
    ));
    assert!(matches!(
        backend.read(&through_link),
        Err(VaultError::Symlink(_))
    ));
    assert!(!outside.join("payload.txt").exists());

    // A sandbox whose directory is a link cannot be used either.
    let vault = Vault::new(backend);
    std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
    assert!(matches!(
        vault.create("linked", CreateOptions::default()),
        Err(VaultError::Symlink(_))
    ));

    let mut sandbox = vault.create("ok", CreateOptions::default()).unwrap();
    let mut draft = sandbox.stage().unwrap();
    draft
        .put(VPath::new("f").unwrap(), b"1", Kind::Source)
        .unwrap();
    draft.commit(None).unwrap();

    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}
