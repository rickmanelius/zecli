use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;
use zcash_client_backend::data_api::Account;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::ExitCode;
use zecli::policy::rules::{WalletPolicy, load_policy};
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::MemoryCredentialStore;
use zecli::send::builder::ZIP317_MIN_FEE_ZATOSHIS;
use zecli::storage::WalletPaths;
use zecli::storage::db::open_encrypted_connection;
use zecli::storage::index::WalletIndex;
use zecli::storage::lock::LockKind;
use zecli::sync::backend::BackendMode;
use zecli::wallet::envelope::{
    create_scoped_envelope_wallet, list_envelopes, plan_envelope_sweep, retire_envelope_wallet,
};
use zecli::wallet::lifecycle::{
    create_wallet_with_options, delete_wallet, import_ufvk_wallet_with_options, open_wallet,
    rename_wallet,
};

fn creds(pass: &str) -> CredentialInputs {
    CredentialInputs::new(None, false, Some(pass.into()), false)
}

#[test]
fn parent_child_envelope_creation_inherits_network_endpoints_backend_and_policy() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let parent_creds = creds("parent-pass");
    let child_creds = creds("child-pass");

    let parent = create_wallet_with_options(
        tmp.path(),
        "treasury",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_800_000),
        None,
        Some("https://zaino-a.example:443".into()),
        vec!["https://zaino-b.example:443".into()],
        &store,
        &parent_creds,
    )
    .unwrap();
    WalletIndex::with_exclusive_lock(tmp.path(), |idx| {
        idx.set_backend("treasury", Some(BackendMode::Zaino))
    })
    .unwrap();

    let policy = WalletPolicy {
        max_tx_zatoshis: Some(10_000_000),
        max_24h_zatoshis: Some(25_000_000),
        allow_destinations: vec![parent.default_address.clone()],
        updated_at: None,
    };

    let (child, applied) = create_scoped_envelope_wallet(
        tmp.path(),
        "treasury",
        "agent-nightly",
        AuthMode::Vault,
        Some(2_800_000),
        None,
        Some("nightly inference budget".into()),
        &policy,
        &store,
        &child_creds,
    )
    .unwrap();

    assert_eq!(child.network, WalletNetwork::Main);
    assert_eq!(applied.max_tx_zatoshis, Some(10_000_000));
    assert_eq!(applied.max_24h_zatoshis, Some(25_000_000));
    assert_ne!(child.default_address, parent.default_address);

    // Child inherits parent's endpoints, backend mode, and lineage metadata
    let idx = WalletIndex::load(tmp.path()).unwrap();
    let child_entry = idx.find("agent-nightly").unwrap();
    assert_eq!(child_entry.parent_wallet.as_deref(), Some("treasury"));
    assert_eq!(
        child_entry.envelope_label.as_deref(),
        Some("nightly inference budget")
    );
    assert_eq!(child_entry.backend, Some(BackendMode::Zaino));
    assert_eq!(
        child_entry.configured_lwd_endpoints(),
        vec![
            "https://zaino-a.example:443".to_string(),
            "https://zaino-b.example/".to_string(),
        ]
    );

    // Child policy is persisted in its own encrypted SQLCipher database
    let child_opened = open_wallet(
        tmp.path(),
        Some("agent-nightly"),
        LockKind::Shared,
        &store,
        &child_creds,
    )
    .unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "agent-nightly");
    let conn = open_encrypted_connection(&paths.db_path, child_opened.secrets.db_key()).unwrap();
    let stored_policy = load_policy(&conn).unwrap();
    assert_eq!(stored_policy.max_tx_zatoshis, Some(10_000_000));
    assert_eq!(stored_policy.max_24h_zatoshis, Some(25_000_000));
    drop(conn);
    drop(child_opened);

    // Parent rename cascades parent_wallet lineage on children
    rename_wallet(
        tmp.path(),
        "treasury",
        "root-treasury",
        &store,
        &parent_creds,
    )
    .unwrap();
    let envs = list_envelopes(tmp.path(), Some("root-treasury")).unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].name, "agent-nightly");
    assert_eq!(envs[0].parent_wallet, "root-treasury");

    // Deleting parent while active child envelopes exist must fail closed
    let del_parent = delete_wallet(tmp.path(), "root-treasury", &store).unwrap_err();
    assert_eq!(del_parent.exit_code(), ExitCode::Usage);

    // Retiring a root wallet via envelope retire must fail closed
    let retire_root = retire_envelope_wallet(
        tmp.path(),
        "root-treasury",
        true,
        false,
        None,
        &store,
        &parent_creds,
    )
    .unwrap_err();
    assert_eq!(retire_root.exit_code(), ExitCode::Usage);

    // Retiring the empty child envelope succeeds and unblocks parent deletion
    let retired = retire_envelope_wallet(
        tmp.path(),
        "agent-nightly",
        true,
        false,
        None,
        &store,
        &child_creds,
    )
    .unwrap();
    assert!(retired.deleted);
    assert!(!retired.swept);
    assert_eq!(retired.parent_wallet, "root-treasury");
    assert!(list_envelopes(tmp.path(), None).unwrap().is_empty());

    delete_wallet(tmp.path(), "root-treasury", &store).unwrap();
}

#[test]
fn watch_only_parent_rejected_and_sweep_plan_enforces_exact_zatoshi_math() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let c = creds("env-pass");

    let donor = create_wallet_with_options(
        tmp.path(),
        "donor",
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_000_000),
        None,
        None,
        Vec::new(),
        &store,
        &c,
    )
    .unwrap();
    let opened_donor =
        open_wallet(tmp.path(), Some("donor"), LockKind::Shared, &store, &c).unwrap();
    let ufvk = zecli::wallet::address::primary_account_id(&opened_donor.db).unwrap();
    let encoded_ufvk =
        zcash_client_backend::data_api::WalletRead::get_account(&opened_donor.db, ufvk)
            .unwrap()
            .unwrap()
            .ufvk()
            .unwrap()
            .encode(&zecli::storage::db::NetworkParams::from(
                WalletNetwork::Test,
            ))
            .unwrap();
    drop(opened_donor);

    import_ufvk_wallet_with_options(
        tmp.path(),
        "auditor",
        &encoded_ufvk,
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_000_000),
        None,
        None,
        Vec::new(),
        &store,
        &c,
    )
    .unwrap();

    // Watch-only wallet cannot sponsor petty-cash child envelopes
    let err = create_scoped_envelope_wallet(
        tmp.path(),
        "auditor",
        "child-a",
        AuthMode::Vault,
        Some(2_000_000),
        None,
        None,
        &WalletPolicy::default(),
        &store,
        &c,
    )
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Usage);

    // Exact zatoshi sweep planning and NU7 ZIP-218 expiry delta
    let preview = plan_envelope_sweep(
        "child-a",
        "donor",
        &donor.default_address,
        WalletNetwork::Main,
        500_000,
        3_543_405,
        3_543_400,
        ZIP317_MIN_FEE_ZATOSHIS,
    )
    .unwrap();
    assert_eq!(preview.sweep_amount_zat, 490_000);
    assert_eq!(preview.fee_zat, ZIP317_MIN_FEE_ZATOSHIS);
    assert_eq!(preview.expiry_height, 3_543_525); // NU7 +120 blocks

    // Dust/empty envelope rejected
    let dust_err = plan_envelope_sweep(
        "child-a",
        "donor",
        &donor.default_address,
        WalletNetwork::Main,
        10_000,
        2_800_000,
        2_800_000,
        ZIP317_MIN_FEE_ZATOSHIS,
    )
    .unwrap_err();
    assert_eq!(dust_err.exit_code(), ExitCode::Usage);
}

#[test]
fn cli_envelope_create_list_dry_run_and_retire_round_trip_json() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().to_str().unwrap();
    let pass_file = tmp.path().join("vault.pass");
    std::fs::write(&pass_file, "envelope-cli-pass\n").unwrap();
    let pass_str = pass_file.to_str().unwrap();

    let create_parent = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--password-file",
            pass_str,
            "--json",
            "wallet",
            "create",
            "parent-main",
            "--network",
            "test",
            "--auth-mode",
            "vault",
            "--birthday",
            "2000000",
        ])
        .output()
        .unwrap();
    assert_eq!(create_parent.status.code(), Some(0));

    // Dry-run envelope creation does not mutate wallets.json
    let dry = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--password-file",
            pass_str,
            "--json",
            "envelope",
            "create",
            "bot-task-1",
            "--parent",
            "parent-main",
            "--auth-mode",
            "vault",
            "--max-tx-zec",
            "0.10",
            "--label",
            "api-topup",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["ok"], true);
    assert_eq!(dry_json["data"]["dry_run"], true);
    assert!(list_envelopes(tmp.path(), None).unwrap().is_empty());

    // Live envelope creation
    let live = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--password-file",
            pass_str,
            "--json",
            "envelope",
            "create",
            "bot-task-1",
            "--parent",
            "parent-main",
            "--auth-mode",
            "vault",
            "--birthday",
            "2000000",
            "--max-tx-zec",
            "0.10",
            "--max-24h-zec",
            "0.25",
            "--label",
            "api-topup",
        ])
        .output()
        .unwrap();
    assert_eq!(live.status.code(), Some(0));
    let live_json: Value = serde_json::from_slice(&live.stdout).unwrap();
    assert_eq!(live_json["ok"], true);
    assert_eq!(live_json["data"]["child_wallet"], "bot-task-1");
    assert_eq!(live_json["data"]["parent_wallet"], "parent-main");
    assert_eq!(live_json["data"]["policy"]["max_tx_zatoshis"], 10_000_000);

    // List envelopes
    let list = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "envelope",
            "list",
            "--parent",
            "parent-main",
        ])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["data"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["data"][0]["name"], "bot-task-1");

    // Retire envelope
    let retire = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--password-file",
            pass_str,
            "--json",
            "envelope",
            "retire",
            "bot-task-1",
            "--yes",
        ])
        .output()
        .unwrap();
    assert_eq!(retire.status.code(), Some(0));
    let retire_json: Value = serde_json::from_slice(&retire.stdout).unwrap();
    assert_eq!(retire_json["data"]["deleted"], true);
}
