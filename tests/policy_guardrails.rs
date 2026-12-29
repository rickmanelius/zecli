use tempfile::TempDir;
use zecli::config::WalletNetwork;
use zecli::error::ExitCode;
use zecli::policy::ledger::{ROLLING_WINDOW_SECS, record_spend, rolling_24h_spend_zatoshis};
use zecli::policy::rules::{WalletPolicy, clear_policy, evaluate_policy, load_policy, save_policy};
use zecli::secret::vault::generate_random_key;
use zecli::storage::WalletPaths;
use zecli::storage::db::{open_encrypted_connection, open_wallet_db};

#[test]
fn unconfigured_wallet_policy_allows_any_spend() {
    let tmp = TempDir::new().unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "default-open");
    let key = generate_random_key();
    let _wdb = open_wallet_db(&paths, WalletNetwork::Main, &key).unwrap();
    let conn = open_encrypted_connection(&paths.db_path, &key).unwrap();

    let policy = load_policy(&conn).unwrap();
    assert!(policy.is_empty());
    assert!(evaluate_policy(&policy, 0, 500_000_000, "u1any").is_ok());
}

#[test]
fn per_tx_cap_and_rolling_24h_cap_enforce_policy_exit_code_4() {
    let tmp = TempDir::new().unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "capped");
    let key = generate_random_key();
    let _wdb = open_wallet_db(&paths, WalletNetwork::Main, &key).unwrap();
    let conn = open_encrypted_connection(&paths.db_path, &key).unwrap();

    let policy = WalletPolicy {
        max_tx_zatoshis: Some(25_000_000),  // 0.25 ZEC
        max_24h_zatoshis: Some(50_000_000), // 0.50 ZEC
        allow_destinations: vec![],
        updated_at: None,
    };
    save_policy(&conn, &policy).unwrap();
    let loaded = load_policy(&conn).unwrap();
    assert_eq!(loaded.max_tx_zatoshis, Some(25_000_000));
    assert_eq!(loaded.max_24h_zatoshis, Some(50_000_000));

    // Per-tx cap: 0.26 ZEC blocked with ExitCode::Policy (4), 0.25 ZEC allowed
    let err = evaluate_policy(&loaded, 0, 26_000_000, "u1dest").unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Policy);
    assert!(evaluate_policy(&loaded, 0, 25_000_000, "u1dest").is_ok());

    // Record two 0.25 ZEC spends within 24 hours
    let t0 = 1_750_000_000i64;
    record_spend(&conn, "tx1", 25_000_000, "u1dest", "send", t0).unwrap();
    record_spend(
        &conn,
        "tx2",
        25_000_000,
        "base:USDC:0xabc",
        "swap",
        t0 + 3600,
    )
    .unwrap();

    let spent_at_t1 = rolling_24h_spend_zatoshis(&conn, t0 + 7200).unwrap();
    assert_eq!(spent_at_t1, 50_000_000);

    // Third 0.01 ZEC spend within 24h is rejected with ExitCode::Policy
    let cap_err = evaluate_policy(&loaded, spent_at_t1, 1_000_000, "u1dest").unwrap_err();
    assert_eq!(cap_err.exit_code(), ExitCode::Policy);

    // Once tx1 ages strictly past 86,400 seconds, 0.25 ZEC becomes available again
    let spent_after_expiry = rolling_24h_spend_zatoshis(&conn, t0 + ROLLING_WINDOW_SECS).unwrap();
    assert_eq!(spent_after_expiry, 25_000_000);
    assert!(evaluate_policy(&loaded, spent_after_expiry, 25_000_000, "u1dest").is_ok());

    // Clearing policy removes all restrictions
    clear_policy(&conn).unwrap();
    assert!(load_policy(&conn).unwrap().is_empty());
}

#[test]
fn destination_allowlist_and_checked_zatoshi_overflow_protection() {
    let policy = WalletPolicy {
        max_tx_zatoshis: None,
        max_24h_zatoshis: Some(100_000_000),
        allow_destinations: vec!["u1allowed".into(), "base:USDC:0xAbCdEf0123456789".into()],
        updated_at: None,
    };

    assert!(evaluate_policy(&policy, 0, 10_000, "u1allowed").is_ok());
    assert!(evaluate_policy(&policy, 0, 10_000, "base:USDC:0xabcdef0123456789").is_ok());

    let denied = evaluate_policy(&policy, 0, 10_000, "base:USDC:0xdeadbeef").unwrap_err();
    assert_eq!(denied.exit_code(), ExitCode::Policy);

    // Near-u64::MAX checked addition fails cleanly with ExitCode::Policy instead of wrapping
    let overflow = evaluate_policy(&policy, u64::MAX - 5, 100, "u1allowed").unwrap_err();
    assert_eq!(overflow.exit_code(), ExitCode::Policy);
}
