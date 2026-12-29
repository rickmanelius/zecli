use std::time::Duration;
use tempfile::TempDir;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::ExitCode;
use zecli::secret::vault::generate_random_key;
use zecli::storage::WalletPaths;
use zecli::storage::db::{open_encrypted_connection, open_wallet_db};
use zecli::storage::index::WalletIndex;
use zecli::storage::lock::{LockKind, WalletLock};

#[test]
fn wallet_db_is_encrypted_ciphertext_at_rest_and_rejects_wrong_key() {
    let tmp = TempDir::new().unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "petty");
    let key = generate_random_key();

    // Open, migrate, and write into ext_zecli_meta
    {
        let mut wdb = open_wallet_db(&paths, WalletNetwork::Test, &key).unwrap();
        wdb.transactionally_with_extension(|_wdb, ext| {
            ext.execute(
                "INSERT INTO ext_zecli_meta (key, value) VALUES (?1, ?2)",
                ("network", "test"),
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    }

    // Raw file header must NOT start with plaintext SQLite magic bytes
    let raw = std::fs::read(&paths.db_path).unwrap();
    assert!(
        raw.len() >= 4096,
        "SQLCipher DB must have at least one encrypted page"
    );
    assert!(
        !raw.starts_with(b"SQLite format 3\0"),
        "database header must be SQLCipher ciphertext, not plaintext SQLite"
    );

    // Permissions on DB and sidecars must be 0600 on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&paths.db_path, &paths.wal_path, &paths.shm_path] {
            if p.exists() {
                let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
            }
        }
    }

    // Owner-only protected NTFS DACLs on Windows for wallet dir, DB, and -wal/-shm sidecars
    #[cfg(windows)]
    {
        use zecli::fs_security::verify_windows_owner_only_dacl;
        verify_windows_owner_only_dacl(&paths.dir).unwrap();
        for p in [&paths.db_path, &paths.wal_path, &paths.shm_path] {
            if p.exists() {
                verify_windows_owner_only_dacl(p).unwrap();
            }
        }
    }

    // Opening with wrong key must fail with ExitCode::Auth
    let wrong_key = generate_random_key();
    let err = open_encrypted_connection(&paths.db_path, &wrong_key).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Auth);

    // Re-opening with right key is idempotent and preserves extension rows
    let conn = open_encrypted_connection(&paths.db_path, &key).unwrap();
    let val: String = conn
        .query_row(
            "SELECT value FROM ext_zecli_meta WHERE key = 'network'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(val, "test");
}

#[test]
fn rolled_back_extension_transaction_commits_nothing() {
    let tmp = TempDir::new().unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "rollback");
    let key = generate_random_key();
    let mut wdb = open_wallet_db(&paths, WalletNetwork::Regtest, &key).unwrap();

    let res: std::result::Result<(), rusqlite::Error> =
        wdb.transactionally_with_extension(|_wdb, ext| {
            ext.execute(
                "INSERT INTO ext_zecli_meta (key, value) VALUES (?1, ?2)",
                ("ephemeral", "should-rollback"),
            )?;
            Err(rusqlite::Error::InvalidQuery)
        });
    assert!(res.is_err());

    let conn = open_encrypted_connection(&paths.db_path, &key).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM ext_zecli_meta WHERE key = 'ephemeral'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn advisory_file_lock_prevents_concurrent_exclusive_contention() {
    let tmp = TempDir::new().unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "concurrent");

    let first = WalletLock::acquire(
        &paths.lock_path,
        LockKind::Exclusive,
        Duration::from_secs(1),
    )
    .expect("first exclusive lock succeeds");

    #[cfg(windows)]
    {
        use zecli::fs_security::verify_windows_owner_only_dacl;
        verify_windows_owner_only_dacl(&paths.dir).unwrap();
        verify_windows_owner_only_dacl(&paths.lock_path).unwrap();
    }

    // Competing exclusive lock must fail with ExitCode::Lock
    let second = WalletLock::acquire(
        &paths.lock_path,
        LockKind::Exclusive,
        Duration::from_millis(50),
    );
    match second {
        Ok(_) => panic!("expected exclusive lock contention"),
        Err(err) => assert_eq!(err.exit_code(), ExitCode::Lock),
    }

    // Competing shared lock while exclusive lock is held also fails with ExitCode::Lock
    let reader = WalletLock::acquire(
        &paths.lock_path,
        LockKind::Shared,
        Duration::from_millis(50),
    );
    match reader {
        Ok(_) => panic!("expected shared lock contention"),
        Err(err) => assert_eq!(err.exit_code(), ExitCode::Lock),
    }

    // Dropping first releases lock cleanly
    drop(first);
    let after = WalletLock::acquire(
        &paths.lock_path,
        LockKind::Exclusive,
        Duration::from_millis(50),
    );
    assert!(after.is_ok());
}

#[test]
fn wallet_index_tracks_only_discovery_metadata_with_default_and_rename() {
    let tmp = TempDir::new().unwrap();
    WalletIndex::with_exclusive_lock(tmp.path(), |idx| {
        idx.register("petty", WalletNetwork::Main, AuthMode::Vault, None)?;
        idx.register("staging", WalletNetwork::Test, AuthMode::Keychain, None)?;
        Ok(())
    })
    .unwrap();

    let idx = WalletIndex::load(tmp.path()).unwrap();
    assert_eq!(idx.resolve(None).unwrap().name, "petty");
    assert_eq!(
        idx.resolve(Some("staging")).unwrap().network,
        WalletNetwork::Test
    );

    WalletIndex::with_exclusive_lock(tmp.path(), |idx| {
        idx.set_default("staging")?;
        idx.rename("petty", "agent-ops")?;
        Ok(())
    })
    .unwrap();

    let idx = WalletIndex::load(tmp.path()).unwrap();
    assert_eq!(idx.resolve(None).unwrap().name, "staging");
    assert!(idx.find("agent-ops").is_some());
    assert!(idx.find("petty").is_none());
}
