use assert_cmd::Command;
use serde_json::Value;
use std::io::Cursor;
use tempfile::TempDir;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::{ExitCode, ZecliError};
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::{CredentialStore, KEYCHAIN_SERVICE, MemoryCredentialStore};
use zecli::storage::db::open_encrypted_connection;
use zecli::storage::index::WalletIndex;
use zecli::storage::lock::LockKind;
use zecli::sync::{read_wallet_balance, read_wallet_status};
use zecli::wallet::address::{
    derive_ephemeral_transparent_address, derive_new_shielded_address, get_account_ufvk,
    get_default_shielded_address, get_transparent_address, parse_address,
};
use zecli::wallet::history::list_transactions;
use zecli::wallet::lifecycle::{
    create_wallet, delete_wallet, delete_wallet_with_remover, import_ufvk_wallet, import_wallet,
    open_wallet, read_recovery_details, rename_wallet,
};
use zecli::wallet::recovery::{
    ALT_SCREEN_ENTER, ALT_SCREEN_EXIT, display_recovery_alternate_screen,
    read_mnemonic_from_reader, read_ufvk_from_file, read_ufvk_from_reader,
};

const TEST_MNEMONIC_12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn vault_creds(pw: &str) -> CredentialInputs {
    CredentialInputs::new(None, false, Some(pw.into()), false)
}

#[test]
fn multi_wallet_creation_isolation_default_and_rename() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let creds = vault_creds("pass-1");

    let w1 = create_wallet(
        tmp.path(),
        "petty-main",
        WalletNetwork::Main,
        AuthMode::Keychain,
        Some(2_500_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    assert!(w1.default_address.starts_with("u1"));
    assert_eq!(
        w1.recovery_phrase
            .as_ref()
            .unwrap()
            .split_whitespace()
            .count(),
        24
    );

    let w2 = create_wallet(
        tmp.path(),
        "staging-test",
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_000_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    assert!(w2.default_address.starts_with("utest1"));

    // Rename keychain wallet re-seals vault AAD and rotates keychain entry
    rename_wallet(tmp.path(), "petty-main", "agent-ops", &store, &creds).unwrap();
    assert!(store.get(KEYCHAIN_SERVICE, "agent-ops").is_ok());
    assert!(store.get(KEYCHAIN_SERVICE, "petty-main").is_err());

    let reopened = open_wallet(
        tmp.path(),
        Some("agent-ops"),
        LockKind::Shared,
        &store,
        &creds,
    )
    .unwrap();
    assert_eq!(reopened.entry.network, WalletNetwork::Main);
}

#[test]
fn deterministic_import_and_diversified_address_derivation_and_parsing() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let creds = vault_creds("import-pass");

    let w1 = import_wallet(
        tmp.path(),
        "det-1",
        TEST_MNEMONIC_12,
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_500_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    let w2 = import_wallet(
        tmp.path(),
        "det-2",
        TEST_MNEMONIC_12,
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_500_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    assert_eq!(w1.default_address, w2.default_address);

    // Invalid mnemonic fails with ExitCode::Usage
    let bad = import_wallet(
        tmp.path(),
        "bad",
        "not a real phrase",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_500_000),
        None,
        &store,
        &creds,
    )
    .unwrap_err();
    assert_eq!(bad.exit_code(), ExitCode::Usage);

    // Derive diversified shielded addresses + transparent + ephemeral transparent
    let mut opened = open_wallet(
        tmp.path(),
        Some("det-1"),
        LockKind::Exclusive,
        &store,
        &creds,
    )
    .unwrap();
    let d1 = derive_new_shielded_address(&mut opened.db).unwrap();
    let d2 = derive_new_shielded_address(&mut opened.db).unwrap();
    assert_ne!(d1, d2);
    assert!(d1.starts_with("u1"));

    let parsed_default = parse_address(&w1.default_address).unwrap();
    assert_eq!(parsed_default.kind, "unified");
    assert_eq!(
        parsed_default.receivers,
        vec!["orchard".to_string()],
        "default address must be shielded-only (Orchard/Ironwood receiver, zero transparent/Sapling)"
    );

    let parsed_ua = parse_address(&d1).unwrap();
    assert_eq!(parsed_ua.kind, "unified");
    assert_eq!(parsed_ua.network, "main");
    assert_eq!(parsed_ua.receivers, vec!["orchard".to_string()]);
    assert!(parsed_ua.supports_memo);

    let taddr = get_transparent_address(&opened.db).unwrap();
    let parsed_t = parse_address(&taddr).unwrap();
    assert_eq!(parsed_t.kind, "transparent_p2pkh");
    assert!(!parsed_t.supports_memo);

    let eph = derive_ephemeral_transparent_address(&mut opened.db).unwrap();
    assert_ne!(eph, taddr);
    assert!(eph.starts_with("t1"));
}

#[test]
fn delete_wallet_preserves_secret_if_file_removal_fails_and_deletes_secret_after_success() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let creds = vault_creds("unused");

    create_wallet(
        tmp.path(),
        "doomed",
        WalletNetwork::Main,
        AuthMode::Keychain,
        Some(2_500_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    assert!(store.get(KEYCHAIN_SERVICE, "doomed").is_ok());

    // Simulate file removal failure (e.g. immutable DB file)
    let err = delete_wallet_with_remover(tmp.path(), "doomed", &store, |_dir| {
        Err(ZecliError::Storage("simulated immutable file error".into()))
    })
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Usage);

    // Keychain secret and index entry MUST still exist so wallet remains recoverable!
    assert!(store.get(KEYCHAIN_SERVICE, "doomed").is_ok());
    assert!(
        WalletIndex::load(tmp.path())
            .unwrap()
            .find("doomed")
            .is_some()
    );

    // Real deletion removes files, index, and then keychain secret cleanly
    delete_wallet(tmp.path(), "doomed", &store).unwrap();
    assert!(store.get(KEYCHAIN_SERVICE, "doomed").is_err());
    assert!(
        WalletIndex::load(tmp.path())
            .unwrap()
            .find("doomed")
            .is_none()
    );
}

#[test]
fn recovery_display_uses_alternate_screen_and_zeroized_reader() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let creds = vault_creds("rec-pass");

    import_wallet(
        tmp.path(),
        "rec",
        TEST_MNEMONIC_12,
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_100_000),
        None,
        &store,
        &creds,
    )
    .unwrap();

    let details = read_recovery_details(tmp.path(), Some("rec"), &store, &creds).unwrap();
    assert_eq!(details.phrase, TEST_MNEMONIC_12);
    assert_eq!(details.birthday_height, 2_100_000);

    let mut out = Vec::new();
    let mut input = Cursor::new(b"\n".to_vec());
    display_recovery_alternate_screen(&details, &mut out, &mut input).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.starts_with(ALT_SCREEN_ENTER));
    assert!(rendered.ends_with(ALT_SCREEN_EXIT));
    assert!(rendered.contains(" 1. abandon"));

    let mut phrase_in = Cursor::new(format!("  {TEST_MNEMONIC_12}  \n").into_bytes());
    let read_back = read_mnemonic_from_reader(&mut phrase_in).unwrap();
    assert_eq!(read_back.as_str(), TEST_MNEMONIC_12);
}

#[test]
fn watch_only_ufvk_import_supports_inspection_and_rejects_value_moving_commands() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let creds = vault_creds("watch-pass");

    // 1. Create a standard spending wallet and extract its UFVK.
    let src = import_wallet(
        tmp.path(),
        "signer",
        TEST_MNEMONIC_12,
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_600_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    assert!(!src.watch_only);
    let opened_src =
        open_wallet(tmp.path(), Some("signer"), LockKind::Shared, &store, &creds).unwrap();
    let ufvk = get_account_ufvk(&opened_src.db).unwrap();
    assert!(ufvk.starts_with("uview1"));
    drop(opened_src);

    // 2. Verify UFVK reader helpers (stdin + file).
    let mut ufvk_cursor = Cursor::new(format!("  {ufvk}  \n").into_bytes());
    assert_eq!(
        read_ufvk_from_reader(&mut ufvk_cursor).unwrap().as_str(),
        ufvk
    );

    let ufvk_file = tmp.path().join("auditor.ufvk");
    std::fs::write(&ufvk_file, format!("{ufvk}\n")).unwrap();
    assert_eq!(read_ufvk_from_file(&ufvk_file).unwrap().as_str(), ufvk);

    // 3. Reject wrong-network UFVK (mainnet UFVK imported into testnet) with ExitCode::Usage.
    let wrong_net = import_ufvk_wallet(
        tmp.path(),
        "wrong-net",
        &ufvk,
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_600_000),
        None,
        &store,
        &creds,
    )
    .unwrap_err();
    assert_eq!(wrong_net.exit_code(), ExitCode::Usage);

    // 4. Import as watch-only wallet and verify metadata, derived addresses, status, balance, history.
    let watch = import_ufvk_wallet(
        tmp.path(),
        "auditor",
        &ufvk,
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_600_000),
        None,
        &store,
        &creds,
    )
    .unwrap();
    assert!(watch.watch_only);
    assert!(watch.recovery_phrase.is_none());
    assert_eq!(watch.default_address, src.default_address);

    let mut opened_watch = open_wallet(
        tmp.path(),
        Some("auditor"),
        LockKind::Exclusive,
        &store,
        &creds,
    )
    .unwrap();
    assert!(opened_watch.is_watch_only());
    assert!(opened_watch.entry.watch_only);
    assert!(opened_watch.secrets.is_watch_only());
    assert_eq!(
        opened_watch
            .ensure_spending_capable("send funds")
            .unwrap_err()
            .exit_code(),
        ExitCode::Usage
    );

    let def_addr = get_default_shielded_address(&opened_watch.db).unwrap();
    assert_eq!(def_addr, src.default_address);
    let div_addr = derive_new_shielded_address(&mut opened_watch.db).unwrap();
    assert_ne!(div_addr, def_addr);
    assert!(div_addr.starts_with("u1"));

    let status = read_wallet_status(
        &opened_watch.entry.name,
        opened_watch.entry.network,
        opened_watch.secrets.birthday_height(),
        &opened_watch.db,
    )
    .unwrap();
    assert_eq!(status.birthday_height, 2_600_000);

    let bal = read_wallet_balance(
        &opened_watch.entry.name,
        opened_watch.entry.network,
        &opened_watch.db,
    )
    .unwrap();
    assert_eq!(bal.total_zat, 0);

    let conn =
        open_encrypted_connection(&opened_watch.paths.db_path, opened_watch.secrets.db_key())
            .unwrap();
    let meta_flag: String = conn
        .query_row(
            "SELECT value FROM ext_zecli_meta WHERE key = 'watch_only'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(meta_flag, "true");
    assert!(list_transactions(&conn, 10).unwrap().is_empty());
    drop(conn);
    drop(opened_watch);

    // 5. Recovery details must fail closed on watch-only wallets.
    let rec_err = read_recovery_details(tmp.path(), Some("auditor"), &store, &creds).unwrap_err();
    assert_eq!(rec_err.exit_code(), ExitCode::Usage);

    // 6. End-to-end CLI binary parity with --json on watch-only wallet.
    let cli_dir = TempDir::new().unwrap();
    let pw_file = cli_dir.path().join("watch.pass");
    std::fs::write(&pw_file, "cli-watch-pass\n").unwrap();

    let import_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            cli_dir.path().to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
            "--json",
            "wallet",
            "import-ufvk",
            "cli-watch",
            "--network",
            "main",
            "--auth-mode",
            "vault",
            "--birthday",
            "2600000",
            "--ufvk-stdin",
        ])
        .write_stdin(format!("{ufvk}\n"))
        .output()
        .unwrap();
    assert_eq!(import_out.status.code(), Some(0));
    let import_json: Value =
        serde_json::from_slice(&import_out.stdout).expect("valid import-ufvk JSON");
    assert_eq!(import_json["ok"], true);
    assert_eq!(import_json["data"]["watch_only"], true);
    assert_eq!(import_json["data"]["default_address"], src.default_address);

    // Read-only commands succeed with --json
    for sub in [
        vec!["status"],
        vec!["balance"],
        vec!["address"],
        vec!["address", "--new"],
        vec!["history"],
        vec!["wallet", "list"],
    ] {
        let mut args = vec![
            "--data-dir",
            cli_dir.path().to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
            "--wallet",
            "cli-watch",
            "--json",
        ];
        args.extend(sub.iter().copied());
        let out = Command::cargo_bin("zecli")
            .unwrap()
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected {:?} to succeed on watch-only wallet, stderr: {}",
            sub,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], true);
    }

    // Value-moving commands + recovery fail with ExitCode::Usage (2)
    let forbidden: &[&[&str]] = &[
        &["send", &src.default_address, "0.01", "--dry-run"],
        &["shield", "--dry-run"],
        &[
            "swap",
            "send",
            "--to-asset",
            "base:USDC",
            "--to",
            "0x1234567890abcdef1234567890abcdef12345678",
            "--amount-out",
            "10",
            "--dry-run",
        ],
        &["wallet", "recovery", "--reveal"],
    ];
    for sub in forbidden {
        let mut args = vec![
            "--data-dir",
            cli_dir.path().to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
            "--wallet",
            "cli-watch",
            "--json",
        ];
        args.extend(sub.iter().copied());
        let out = Command::cargo_bin("zecli")
            .unwrap()
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(ExitCode::Usage.as_i32()),
            "expected {:?} to be rejected on watch-only wallet",
            sub
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "USAGE_ERROR");
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("watch-only")
        );
    }
}
