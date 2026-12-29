use std::io::Cursor;
use tempfile::TempDir;
use zecli::error::ExitCode;
use zecli::fs_security::{
    ensure_private_dir, reject_if_symlink, tighten_private_file, write_private_file_atomic,
};
use zecli::secret::headless::{CredentialInputs, resolve_passphrase_from};
use zecli::secret::keychain::{CredentialStore, MemoryCredentialStore};
use zecli::secret::vault::{
    VaultFile, WalletSecrets, generate_random_key, open_with_key, open_with_passphrase,
    seal_with_key, seal_with_passphrase,
};

#[test]
fn aead_vault_round_trips_secrets_with_passphrase_and_rejects_wrong_passphrase() {
    let db_key = generate_random_key();
    let secrets = WalletSecrets::new(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
        db_key,
        2_500_000,
    );

    let vault: VaultFile =
        seal_with_passphrase("petty-cash", &secrets, "correct horse battery").unwrap();
    let opened = open_with_passphrase("petty-cash", &vault, "correct horse battery").unwrap();
    assert_eq!(opened.mnemonic(), secrets.mnemonic());
    assert_eq!(opened.db_key(), secrets.db_key());
    assert_eq!(opened.birthday_height(), 2_500_000);

    let wrong = open_with_passphrase("petty-cash", &vault, "wrong passphrase").unwrap_err();
    assert_eq!(wrong.exit_code(), ExitCode::Auth);

    // Vault AAD binds ciphertext to wallet name so swapping files across wallets fails
    let swapped =
        open_with_passphrase("other-wallet", &vault, "correct horse battery").unwrap_err();
    assert_eq!(swapped.exit_code(), ExitCode::Auth);
}

#[test]
fn aead_vault_round_trips_with_random_wrapping_key() {
    let wrapping_key = generate_random_key();
    let db_key = generate_random_key();
    let secrets = WalletSecrets::new("test phrase words".into(), db_key, 100);

    let vault = seal_with_key("desktop-wallet", &secrets, &wrapping_key).unwrap();
    let opened = open_with_key("desktop-wallet", &vault, &wrapping_key).unwrap();
    assert_eq!(opened.mnemonic(), "test phrase words");
    assert_eq!(opened.db_key(), &db_key);

    let other_key = generate_random_key();
    let err = open_with_key("desktop-wallet", &vault, &other_key).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Auth);
}

#[test]
fn credential_store_fails_closed_on_duplicate_entry_instead_of_overwriting() {
    let store = MemoryCredentialStore::new();
    store.store_new("zecli", "petty-cash", "secret-1").unwrap();
    assert_eq!(store.get("zecli", "petty-cash").unwrap(), "secret-1");

    let dup_err = store
        .store_new("zecli", "petty-cash", "secret-2")
        .unwrap_err();
    assert_eq!(dup_err.exit_code(), ExitCode::Auth);
    // Original secret must remain untouched
    assert_eq!(store.get("zecli", "petty-cash").unwrap(), "secret-1");

    store.delete("zecli", "petty-cash").unwrap();
    assert!(store.get("zecli", "petty-cash").is_err());
}

#[test]
fn headless_passphrase_resolution_precedence_and_non_tty_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let pw_file = tmp.path().join("vault.pass");
    write_private_file_atomic(&pw_file, b"from-file-secret\n").unwrap();

    // 1. Password file wins over stdin and env
    let inputs = CredentialInputs::new(
        Some(pw_file.clone()),
        true,
        Some("from-env-secret".into()),
        false,
    );
    let mut stdin = Cursor::new(b"from-stdin-secret\n".to_vec());
    let resolved = resolve_passphrase_from(&inputs, &mut stdin).unwrap();
    assert_eq!(resolved.as_str(), "from-file-secret");

    // 2. Stdin wins over env and caches across repeated reads in the same invocation
    let inputs = CredentialInputs::new(None, true, Some("from-env-secret".into()), false);
    let mut stdin = Cursor::new(b"from-stdin-secret\n".to_vec());
    let resolved = resolve_passphrase_from(&inputs, &mut stdin).unwrap();
    assert_eq!(resolved.as_str(), "from-stdin-secret");
    let mut empty_stdin = Cursor::new(Vec::new());
    let cached_again = resolve_passphrase_from(&inputs, &mut empty_stdin).unwrap();
    assert_eq!(cached_again.as_str(), "from-stdin-secret");

    // 3. Env works when file and stdin are absent
    let inputs = CredentialInputs::new(None, false, Some("from-env-secret".into()), false);
    let mut stdin = Cursor::new(Vec::new());
    let resolved = resolve_passphrase_from(&inputs, &mut stdin).unwrap();
    assert_eq!(resolved.as_str(), "from-env-secret");

    // 4. Non-TTY with zero credential sources fails closed with ExitCode::Auth (never hangs)
    let inputs = CredentialInputs::new(None, false, None, false);
    let mut stdin = Cursor::new(Vec::new());
    let err = resolve_passphrase_from(&inputs, &mut stdin).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Auth);

    // 5. Debug formatting must redact secrets
    let dbg_inputs = format!(
        "{:?}",
        CredentialInputs::new(None, false, Some("topsecret".into()), false)
    );
    assert!(!dbg_inputs.contains("topsecret"));
    assert!(dbg_inputs.contains("[REDACTED]"));
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_wallet_dir_and_enforces_0700_and_0600_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let real_dir = tmp.path().join("real");
    let link_dir = tmp.path().join("symlink_dir");
    std::fs::create_dir(&real_dir).unwrap();
    symlink(&real_dir, &link_dir).unwrap();

    assert!(reject_if_symlink(&link_dir).is_err());
    assert!(ensure_private_dir(&link_dir).is_err());

    let secure_dir = tmp.path().join("wallets").join("nested");
    ensure_private_dir(&secure_dir).unwrap();
    let parent_mode = std::fs::metadata(tmp.path().join("wallets"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        parent_mode, 0o700,
        "intermediate created directory must also be 0700"
    );
    let dir_mode = std::fs::metadata(&secure_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    // Intermediate symlink at <root>/wallets must be rejected
    let nested_through_link = link_dir.join("child");
    assert!(ensure_private_dir(&nested_through_link).is_err());

    let secret_file = secure_dir.join("petty.vault");
    write_private_file_atomic(&secret_file, b"ciphertext").unwrap();
    tighten_private_file(&secret_file).unwrap();
    let file_mode = std::fs::metadata(&secret_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);
}

#[cfg(windows)]
#[test]
fn windows_enforces_protected_owner_only_dacls_on_dirs_and_vault_files() {
    use zecli::fs_security::verify_windows_owner_only_dacl;

    let tmp = TempDir::new().unwrap();
    let secure_dir = tmp.path().join("wallets").join("nested");
    ensure_private_dir(&secure_dir).unwrap();
    reject_if_symlink(&secure_dir).unwrap();
    verify_windows_owner_only_dacl(&tmp.path().join("wallets")).unwrap();
    verify_windows_owner_only_dacl(&secure_dir).unwrap();

    let secret_file = secure_dir.join("wallet.vault");
    write_private_file_atomic(&secret_file, b"ciphertext").unwrap();
    verify_windows_owner_only_dacl(&secret_file).unwrap();

    tighten_private_file(&secret_file).unwrap();
    verify_windows_owner_only_dacl(&secret_file).unwrap();
}
