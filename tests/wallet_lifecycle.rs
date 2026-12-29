use std::io::Cursor;
use tempfile::TempDir;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::{ExitCode, ZecliError};
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::{CredentialStore, KEYCHAIN_SERVICE, MemoryCredentialStore};
use zecli::storage::index::WalletIndex;
use zecli::storage::lock::LockKind;
use zecli::wallet::address::{
    derive_ephemeral_transparent_address, derive_new_shielded_address, get_transparent_address,
    parse_address,
};
use zecli::wallet::lifecycle::{
    create_wallet, delete_wallet, delete_wallet_with_remover, import_wallet, open_wallet,
    read_recovery_details, rename_wallet,
};
use zecli::wallet::recovery::{
    ALT_SCREEN_ENTER, ALT_SCREEN_EXIT, display_recovery_alternate_screen, read_mnemonic_from_reader,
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
