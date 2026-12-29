use assert_cmd::Command;
use pczt::roles::creator::Creator;
use serde_json::Value;
use tempfile::TempDir;
use zcash_client_backend::data_api::Account;
use zcash_protocol::consensus::BranchId;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::ExitCode;
use zecli::policy::rules::{WalletPolicy, save_policy};
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::MemoryCredentialStore;
use zecli::send::pczt::{
    LocalVaultPcztSigner, PcztInspection, PcztRecipientOutput, PcztSigner, PcztSignerViewMode,
    combine_pczts, enforce_signer_policy, fingerprint_pczt_bytes, inspect_pczt, parse_pczt,
    prove_pczt, read_pczt_file, redact_for_external_signer, serialize_pczt, write_pczt_file,
};
use zecli::storage::WalletPaths;
use zecli::storage::db::open_encrypted_connection;
use zecli::storage::lock::LockKind;
use zecli::wallet::lifecycle::{create_wallet, import_ufvk_wallet_with_options, open_wallet};

fn creds(pass: &str) -> CredentialInputs {
    CredentialInputs::new(None, false, Some(pass.into()), false)
}

fn make_sample_pczt(branch: BranchId, expiry_height: u32, coin_type: u32) -> pczt::Pczt {
    Creator::new(
        u32::from(branch),
        expiry_height,
        coin_type,
        Some([0u8; 32]),
        Some([0u8; 32]),
    )
    .expect("valid PCZT creator params")
    .build()
    .expect("valid PCZT build")
}

#[test]
fn pczt_binary_round_trip_inspect_redact_combine_and_symlink_rejection() {
    let tmp = TempDir::new().unwrap();
    let pczt_a = make_sample_pczt(BranchId::Nu6, 2_800_040, 133);
    let path_a = tmp.path().join("proposal-a.pczt");
    let (bytes_a, insp_a) = write_pczt_file(&path_a, pczt_a.clone()).unwrap();

    assert_eq!(insp_a.tx_version, 5);
    assert_eq!(insp_a.consensus_branch_id, "c8e71055");
    assert_eq!(insp_a.active_upgrade, "NU6");
    assert_eq!(insp_a.expiry_height, 2_800_040);
    assert_eq!(insp_a.coin_type, 133);
    assert_eq!(insp_a.fingerprint_blake2b, fingerprint_pczt_bytes(&bytes_a));

    // Read back and verify identical fingerprint
    let (loaded, loaded_bytes) = read_pczt_file(&path_a).unwrap();
    assert_eq!(loaded_bytes, bytes_a);
    let insp_loaded = inspect_pczt(&loaded, &loaded_bytes).unwrap();
    assert_eq!(insp_loaded, insp_a);

    // Redact for external hardware signer (Full and Compact views both remain valid ZIP-374 PCZTs)
    let full_view = redact_for_external_signer(&loaded, PcztSignerViewMode::Full);
    let compact_view = redact_for_external_signer(&loaded, PcztSignerViewMode::Compact);
    let full_bytes = serialize_pczt(full_view).unwrap();
    let compact_bytes = serialize_pczt(compact_view).unwrap();
    assert!(parse_pczt(&full_bytes).is_ok());
    assert!(parse_pczt(&compact_bytes).is_ok());

    // Combiner merges two compatible PCZTs representing the same transaction
    let pczt_b = make_sample_pczt(BranchId::Nu6, 2_800_040, 133);
    let combined = combine_pczts(vec![loaded, pczt_b]).unwrap();
    let combined_bytes = serialize_pczt(combined).unwrap();
    assert!(parse_pczt(&combined_bytes).is_ok());

    // Combiner rejects single input
    assert_eq!(
        combine_pczts(vec![pczt_a]).unwrap_err().exit_code(),
        ExitCode::Usage
    );

    // Invalid / truncated binary rejected with ExitCode::Usage
    assert_eq!(parse_pczt(b"").unwrap_err().exit_code(), ExitCode::Usage);
    assert_eq!(
        parse_pczt(b"not-a-pczt").unwrap_err().exit_code(),
        ExitCode::Usage
    );

    // Symlinked PCZT input rejected on Unix
    #[cfg(unix)]
    {
        let link_path = tmp.path().join("link.pczt");
        std::os::unix::fs::symlink(&path_a, &link_path).unwrap();
        let err = read_pczt_file(&link_path).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }
}

#[test]
fn signer_policy_enforces_caps_and_allowlist_before_signing_pczt() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let c = creds("signer-pass");

    create_wallet(
        tmp.path(),
        "signer",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_800_000),
        None,
        &store,
        &c,
    )
    .unwrap();
    let opened = open_wallet(tmp.path(), Some("signer"), LockKind::Exclusive, &store, &c).unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "signer");
    let conn = open_encrypted_connection(&paths.db_path, opened.secrets.db_key()).unwrap();

    save_policy(
        &conn,
        &WalletPolicy {
            max_tx_zatoshis: Some(10_000_000),
            max_24h_zatoshis: Some(20_000_000),
            allow_destinations: vec!["u1allowed".into()],
            updated_at: None,
        },
    )
    .unwrap();

    let base = PcztInspection {
        fingerprint_blake2b: "00".repeat(32),
        byte_len: 100,
        tx_version: 5,
        consensus_branch_id: "c8e71055".into(),
        active_upgrade: "NU6".into(),
        expiry_height: 2_800_040,
        coin_type: 133,
        transparent_inputs: 0,
        transparent_outputs: 0,
        sapling_spends: 0,
        sapling_outputs: 0,
        orchard_actions: 2,
        ironwood_actions: 0,
        orchard_signed_actions: 0,
        ironwood_signed_actions: 0,
        orchard_proof_present: false,
        ironwood_proof_present: false,
        requires_orchard_proof: true,
        requires_ironwood_proof: false,
        requires_sapling_proofs: false,
        ready_to_extract: false,
        outputs: vec![PcztRecipientOutput {
            pool: "orchard".into(),
            address: "u1allowed".into(),
            value_zat: 5_000_000,
            value_zec: "0.05000000".into(),
        }],
        total_external_output_zat: 5_000_000,
        total_external_output_zec: "0.05000000".into(),
    };
    assert!(enforce_signer_policy(&conn, &base).is_ok());

    // Exceeding max_tx_zec fails closed with ExitCode::Policy (4)
    let mut over_cap = base.clone();
    over_cap.outputs[0].value_zat = 15_000_000;
    over_cap.total_external_output_zat = 15_000_000;
    assert_eq!(
        enforce_signer_policy(&conn, &over_cap)
            .unwrap_err()
            .exit_code(),
        ExitCode::Policy
    );

    // Non-allowlisted destination fails closed with ExitCode::Policy (4)
    let mut bad_dest = base.clone();
    bad_dest.outputs[0].address = "u1evil".into();
    assert_eq!(
        enforce_signer_policy(&conn, &bad_dest)
            .unwrap_err()
            .exit_code(),
        ExitCode::Policy
    );

    // Uninspectable outputs under active policy fail closed with ExitCode::Policy (4)
    let mut empty_outs = base;
    empty_outs.outputs.clear();
    empty_outs.total_external_output_zat = 0;
    assert_eq!(
        enforce_signer_policy(&conn, &empty_outs)
            .unwrap_err()
            .exit_code(),
        ExitCode::Policy
    );

    // LocalVaultPcztSigner signs cleanly offline and Prover handles empty-action PCZTs
    let mnemonic = opened.secrets.spending_mnemonic("signer").unwrap();
    let signer = LocalVaultPcztSigner::new(mnemonic);
    assert_eq!(signer.signer_kind(), "local-vault");
    let sample = make_sample_pczt(BranchId::Nu6_3, 3_500_040, 133);
    let signed = signer.sign_pczt(sample, WalletNetwork::Main).unwrap();
    let proved = prove_pczt(signed).unwrap();
    assert_eq!(*proved.global().tx_version(), 6);
}

#[test]
fn cli_pczt_inspect_combine_and_watch_only_signer_rejection_work_offline_json() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().to_str().unwrap();
    let pass_file = tmp.path().join("pczt.pass");
    std::fs::write(&pass_file, "pczt-cli-pass\n").unwrap();
    let pass_str = pass_file.to_str().unwrap();

    // Write two valid ZIP-374 v6 (NU7) PCZTs to disk
    let p1 = tmp.path().join("part1.pczt");
    let p2 = tmp.path().join("part2.pczt");
    let merged = tmp.path().join("merged.pczt");
    write_pczt_file(&p1, make_sample_pczt(BranchId::Nu7, 3_543_525, 133)).unwrap();
    write_pczt_file(&p2, make_sample_pczt(BranchId::Nu7, 3_543_525, 133)).unwrap();

    // Offline `pczt inspect --json` works with zero wallets
    let insp_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "pczt",
            "inspect",
            p1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(insp_out.status.code(), Some(0));
    let insp_json: Value = serde_json::from_slice(&insp_out.stdout).unwrap();
    assert_eq!(insp_json["ok"], true);
    assert_eq!(insp_json["data"]["tx_version"], 6);
    assert_eq!(insp_json["data"]["active_upgrade"], "NU7");
    assert_eq!(insp_json["data"]["expiry_height"], 3_543_525);

    // Offline `pczt combine --json` merges both PCZTs
    let comb_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "pczt",
            "combine",
            p1.to_str().unwrap(),
            p2.to_str().unwrap(),
            "--out",
            merged.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(comb_out.status.code(), Some(0));
    let comb_json: Value = serde_json::from_slice(&comb_out.stdout).unwrap();
    assert_eq!(comb_json["ok"], true);
    assert_eq!(comb_json["data"]["inputs"], 2);
    assert!(merged.exists());

    // Create a spending wallet and a watch-only UFVK wallet, verify watch-only cannot run `pczt sign`
    let store = MemoryCredentialStore::new();
    let c = creds("pczt-cli-pass");
    create_wallet(
        tmp.path(),
        "hot",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_800_000),
        None,
        &store,
        &c,
    )
    .unwrap();
    let opened = open_wallet(tmp.path(), Some("hot"), LockKind::Shared, &store, &c).unwrap();
    let acct = zecli::wallet::address::primary_account_id(&opened.db).unwrap();
    let ufvk = zcash_client_backend::data_api::WalletRead::get_account(&opened.db, acct)
        .unwrap()
        .unwrap()
        .ufvk()
        .unwrap()
        .encode(&zecli::storage::db::NetworkParams::from(
            WalletNetwork::Main,
        ))
        .unwrap();
    drop(opened);
    import_ufvk_wallet_with_options(
        tmp.path(),
        "watch",
        &ufvk,
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_800_000),
        None,
        None,
        Vec::new(),
        &store,
        &c,
    )
    .unwrap();

    let signed_out = tmp.path().join("signed.pczt");
    let watch_sign = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--wallet",
            "watch",
            "--password-file",
            pass_str,
            "--json",
            "pczt",
            "sign",
            p1.to_str().unwrap(),
            "--out",
            signed_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(watch_sign.status.code(), Some(ExitCode::Usage.as_i32()));

    // Spending wallet signs offline with exit code 0
    let hot_sign = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--wallet",
            "hot",
            "--password-file",
            pass_str,
            "--json",
            "pczt",
            "sign",
            p1.to_str().unwrap(),
            "--out",
            signed_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(hot_sign.status.code(), Some(0));
    let hot_json: Value = serde_json::from_slice(&hot_sign.stdout).unwrap();
    assert_eq!(hot_json["ok"], true);
    assert_eq!(hot_json["data"]["signer_kind"], "local-vault");
    assert_eq!(hot_json["data"]["policy_checked"], true);
}
