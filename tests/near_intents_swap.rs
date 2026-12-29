use chrono::{Duration as ChronoDuration, Utc};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::*;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::{ExitCode, Result};
use zecli::policy::rules::{WalletPolicy, save_policy};
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::MemoryCredentialStore;
use zecli::storage::WalletPaths;
use zecli::storage::db::open_encrypted_connection;
use zecli::storage::lock::LockKind;
use zecli::swap::SwapProvider;
use zecli::swap::executor::{OutboundSwapInput, execute_outbound_swap};
use zecli::swap::near_intents::{NearIntentsClient, decimal_to_atomic_string};
use zecli::sync::lwd::{BoxFuture, LwdClient};
use zecli::wallet::address::{derive_new_shielded_address, get_transparent_address};
use zecli::wallet::lifecycle::{create_wallet, open_wallet};

struct MockLwd {
    broadcasts: usize,
}

impl LwdClient for MockLwd {
    fn get_lightd_info(&mut self) -> BoxFuture<'_, Result<LightdInfo>> {
        Box::pin(async { Ok(LightdInfo::default()) })
    }
    fn get_latest_block(&mut self) -> BoxFuture<'_, Result<BlockId>> {
        Box::pin(async {
            Ok(BlockId {
                height: 2_700_050,
                hash: vec![0; 32],
            })
        })
    }
    fn get_tree_state(&mut self, _: u64) -> BoxFuture<'_, Result<TreeState>> {
        Box::pin(async { Ok(TreeState::default()) })
    }
    fn get_transaction(&mut self, _: Vec<u8>) -> BoxFuture<'_, Result<RawTransaction>> {
        Box::pin(async { Ok(RawTransaction::default()) })
    }
    fn get_block_range_stream(
        &mut self,
        _: BlockRange,
        _: usize,
        _: usize,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_subtree_roots_bounded(
        &mut self,
        _: GetSubtreeRootsArg,
        _: usize,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_address_utxos_bounded(
        &mut self,
        _: GetAddressUtxosArg,
        _: usize,
    ) -> BoxFuture<'_, Result<Vec<GetAddressUtxosReply>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn send_transaction(&mut self, _: RawTransaction) -> BoxFuture<'_, Result<SendResponse>> {
        self.broadcasts += 1;
        Box::pin(async {
            Ok(SendResponse {
                error_code: 0,
                error_message: String::new(),
            })
        })
    }
}

fn creds() -> CredentialInputs {
    CredentialInputs::new(None, false, Some("swap-test-pass".into()), false)
}

async fn mount_tokens(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v0/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "assetId": "nep141:zec.omft.near",
                "decimals": 8,
                "blockchain": "zec",
                "symbol": "ZEC"
            },
            {
                "assetId": "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near",
                "decimals": 6,
                "blockchain": "base",
                "symbol": "USDC"
            }
        ])))
        .mount(server)
        .await;
}

#[tokio::test]
async fn single_command_exact_output_usdc_swap_with_wait_succeeds() {
    let server = MockServer::start().await;
    mount_tokens(&server).await;

    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "petty",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let mut opened = open_wallet(
        tmp.path(),
        Some("petty"),
        LockKind::Exclusive,
        &store,
        &creds(),
    )
    .unwrap();
    let deposit_taddr = get_transparent_address(&opened.db).unwrap();
    let refund_ua = derive_new_shielded_address(&mut opened.db).unwrap();
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key()).unwrap();

    let deadline = (Utc::now() + ChronoDuration::minutes(20)).to_rfc3339();
    Mock::given(method("POST"))
        .and(path("/v0/quote"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "quote": {
                "depositAddress": deposit_taddr,
                "amountIn": "25000000",
                "amountOut": "10000000",
                "amountOutFormatted": "10.00",
                "deadline": deadline,
                "timeEstimate": 30
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v0/deposit/submit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
        .mount(&server)
        .await;

    let poll_count = Arc::new(AtomicUsize::new(0));
    let poll_clone = poll_count.clone();
    Mock::given(method("GET"))
        .and(path("/v0/status"))
        .and(query_param("depositAddress", deposit_taddr.as_str()))
        .respond_with(move |_req: &wiremock::Request| {
            let n = poll_clone.fetch_add(1, Ordering::SeqCst);
            let status = match n {
                0 => "PENDING_DEPOSIT",
                1 => "PROCESSING",
                _ => "SUCCESS",
            };
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": status,
                "swapDetails": {
                    "destinationChainTxHashes": [{"hash": "0xbasefinalhash"}]
                }
            }))
        })
        .mount(&server)
        .await;

    let ni = NearIntentsClient::new(Some(&server.uri()), None, None).unwrap();
    let mut lwd = MockLwd { broadcasts: 0 };
    let input = OutboundSwapInput {
        wallet_name: "petty".into(),
        network: WalletNetwork::Main,
        allow_non_mainnet_mock: true,
        to_asset: "base:USDC".into(),
        destination_address: "0x1234567890abcdef1234567890abcdef12345678".into(),
        amount_zec: None,
        amount_out: Some("10".into()),
        max_zec: Some("0.30".into()),
        slippage_bps: 100,
        min_expiry_secs: 180,
        dry_run: false,
        wait: true,
        wait_timeout_secs: 10,
        poll_interval: Duration::from_millis(10),
        refund_address: refund_ua.clone(),
    };

    let res = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &input,
        100_000_000,
        2_700_050,
        2_700_000,
        |_dep, _amt, _exp| Ok(("bb".repeat(32), vec![0x01, 0x02])),
    )
    .await
    .unwrap();

    assert_eq!(lwd.broadcasts, 1);
    assert_eq!(res.status, "SUCCESS");
    assert_eq!(res.amount_in_zatoshis, 25_000_000);
    assert_eq!(res.expected_amount_out_atomic, "10000000");
    assert_eq!(res.txid.as_deref(), Some(&*"bb".repeat(32)));
    assert_eq!(res.destination_tx_hash.as_deref(), Some("0xbasefinalhash"));
    assert!(res.warning.is_none());

    // Verify swap row persisted inside encrypted ext_zecli_swaps table
    let stored_status: String = conn
        .query_row(
            "SELECT status FROM ext_zecli_swaps WHERE deposit_address = ?1",
            [&deposit_taddr],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_status, "SUCCESS");
}

#[tokio::test]
async fn short_quote_expiry_aborts_before_signing() {
    let server = MockServer::start().await;
    mount_tokens(&server).await;

    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "exp",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let mut opened = open_wallet(
        tmp.path(),
        Some("exp"),
        LockKind::Exclusive,
        &store,
        &creds(),
    )
    .unwrap();
    let deposit_taddr = get_transparent_address(&opened.db).unwrap();
    let refund_ua = derive_new_shielded_address(&mut opened.db).unwrap();
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key()).unwrap();

    // Quote expires in 45s (< 180s safety margin)
    let short_deadline = (Utc::now() + ChronoDuration::seconds(45)).to_rfc3339();
    Mock::given(method("POST"))
        .and(path("/v0/quote"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "quote": {
                "depositAddress": deposit_taddr,
                "amountIn": "25000000",
                "amountOut": "10000000",
                "deadline": short_deadline
            }
        })))
        .mount(&server)
        .await;

    let ni = NearIntentsClient::new(Some(&server.uri()), None, None).unwrap();
    let mut lwd = MockLwd { broadcasts: 0 };
    let input = OutboundSwapInput {
        wallet_name: "exp".into(),
        network: WalletNetwork::Main,
        allow_non_mainnet_mock: true,
        to_asset: "base:USDC".into(),
        destination_address: "0xabc".into(),
        amount_zec: None,
        amount_out: Some("10".into()),
        max_zec: None,
        slippage_bps: 100,
        min_expiry_secs: 180,
        dry_run: false,
        wait: false,
        wait_timeout_secs: 5,
        poll_interval: Duration::from_millis(10),
        refund_address: refund_ua,
    };

    let err = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &input,
        100_000_000,
        2_700_050,
        2_700_000,
        |_dep, _amt, _exp| panic!("must never reach signing when quote expiry is too short"),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);
    assert_eq!(lwd.broadcasts, 0);
}

#[tokio::test]
async fn max_zec_and_policy_block_and_dry_run_preview() {
    let server = MockServer::start().await;
    mount_tokens(&server).await;

    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "pol",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let mut opened = open_wallet(
        tmp.path(),
        Some("pol"),
        LockKind::Exclusive,
        &store,
        &creds(),
    )
    .unwrap();
    let deposit_taddr = get_transparent_address(&opened.db).unwrap();
    let refund_ua = derive_new_shielded_address(&mut opened.db).unwrap();
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key()).unwrap();

    let deadline = (Utc::now() + ChronoDuration::minutes(20)).to_rfc3339();
    Mock::given(method("POST"))
        .and(path("/v0/quote"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "quote": {
                "depositAddress": deposit_taddr,
                "amountIn": "40000000",
                "amountOut": "10000000",
                "deadline": deadline
            }
        })))
        .mount(&server)
        .await;

    let ni = NearIntentsClient::new(Some(&server.uri()), None, None).unwrap();
    let mut lwd = MockLwd { broadcasts: 0 };

    // 1. --max-zec 0.30 blocks 0.40 ZEC quote with ExitCode::Policy (4)
    let over_max = OutboundSwapInput {
        wallet_name: "pol".into(),
        network: WalletNetwork::Main,
        allow_non_mainnet_mock: true,
        to_asset: "base:USDC".into(),
        destination_address: "0xabc".into(),
        amount_zec: None,
        amount_out: Some("10".into()),
        max_zec: Some("0.30".into()),
        slippage_bps: 100,
        min_expiry_secs: 180,
        dry_run: false,
        wait: false,
        wait_timeout_secs: 5,
        poll_interval: Duration::from_millis(10),
        refund_address: refund_ua.clone(),
    };
    let err = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &over_max,
        100_000_000,
        2_700_050,
        2_700_000,
        |_, _, _| panic!("must not sign"),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Policy);

    // 2. Wallet policy cap (0.25 ZEC) also blocks 0.40 ZEC quote with ExitCode::Policy (4)
    save_policy(
        &conn,
        &WalletPolicy {
            max_tx_zatoshis: Some(25_000_000),
            max_24h_zatoshis: None,
            allow_destinations: vec![],
            updated_at: None,
        },
    )
    .unwrap();
    let no_max_zec = OutboundSwapInput {
        max_zec: None,
        ..over_max.clone()
    };
    let pol_err = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &no_max_zec,
        100_000_000,
        2_700_050,
        2_700_000,
        |_, _, _| panic!("must not sign"),
    )
    .await
    .unwrap_err();
    assert_eq!(pol_err.exit_code(), ExitCode::Policy);

    // 3. Dry run preview returns quote details without broadcasting when policy permits
    save_policy(&conn, &WalletPolicy::default()).unwrap();
    let dry = OutboundSwapInput {
        dry_run: true,
        max_zec: Some("0.50".into()),
        ..over_max
    };
    let preview = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &dry,
        100_000_000,
        2_700_050,
        2_700_000,
        |_, _, _| panic!("dry run never signs"),
    )
    .await
    .unwrap();
    assert!(preview.dry_run);
    assert_eq!(preview.status, "DRY_RUN");
    assert_eq!(preview.amount_in_zatoshis, 40_000_000);
    assert_eq!(lwd.broadcasts, 0);
}

#[tokio::test]
async fn transient_deposit_submit_503_after_zcash_broadcast_still_returns_committed_txid_and_warning()
 {
    let server = MockServer::start().await;
    mount_tokens(&server).await;

    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "resilient",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let mut opened = open_wallet(
        tmp.path(),
        Some("resilient"),
        LockKind::Exclusive,
        &store,
        &creds(),
    )
    .unwrap();
    let deposit_taddr = get_transparent_address(&opened.db).unwrap();
    let refund_ua = derive_new_shielded_address(&mut opened.db).unwrap();
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key()).unwrap();

    let deadline = (Utc::now() + ChronoDuration::minutes(20)).to_rfc3339();
    Mock::given(method("POST"))
        .and(path("/v0/quote"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "quote": {
                "depositAddress": deposit_taddr,
                "amountIn": "10000000",
                "amountOut": "5000000",
                "deadline": deadline
            }
        })))
        .mount(&server)
        .await;

    // Simulate transient 503 on /v0/deposit/submit AFTER Zcash tx already broadcast
    Mock::given(method("POST"))
        .and(path("/v0/deposit/submit"))
        .respond_with(ResponseTemplate::new(503).set_body_string("upstream busy"))
        .mount(&server)
        .await;

    let ni = NearIntentsClient::new(Some(&server.uri()), None, None).unwrap();
    let mut lwd = MockLwd { broadcasts: 0 };
    let input = OutboundSwapInput {
        wallet_name: "resilient".into(),
        network: WalletNetwork::Main,
        allow_non_mainnet_mock: true,
        to_asset: "base:USDC".into(),
        destination_address: "0xabc".into(),
        amount_zec: Some("0.10".into()),
        amount_out: None,
        max_zec: None,
        slippage_bps: 100,
        min_expiry_secs: 180,
        dry_run: false,
        wait: false,
        wait_timeout_secs: 5,
        poll_interval: Duration::from_millis(10),
        refund_address: refund_ua,
    };

    let res = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &input,
        100_000_000,
        2_700_050,
        2_700_000,
        |_, _, _| Ok(("cc".repeat(32), vec![0x01])),
    )
    .await
    .unwrap();
    assert_eq!(lwd.broadcasts, 1);
    assert_eq!(res.txid.as_deref(), Some(&*"cc".repeat(32)));
    assert_eq!(res.deposit_address.as_deref(), Some(deposit_taddr.as_str()));
    assert!(
        res.warning
            .as_deref()
            .unwrap_or("")
            .contains("already broadcast")
    );
}

#[tokio::test]
async fn testnet_swap_rejected_without_mock_url_and_core_wallet_works_with_1click_down() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let w = create_wallet(
        tmp.path(),
        "testw",
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_000_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();

    // Core wallet operations succeed completely offline from Near Intents
    assert!(w.default_address.starts_with("utest1"));
    let opened = open_wallet(
        tmp.path(),
        Some("testw"),
        LockKind::Shared,
        &store,
        &creds(),
    )
    .unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "testw");
    let conn = open_encrypted_connection(&paths.db_path, opened.secrets.db_key()).unwrap();

    // Testnet wallet without mock override fails cleanly with ExitCode::Usage
    let down_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/tokens"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&down_server)
        .await;
    let ni = NearIntentsClient::new(Some(&down_server.uri()), None, None).unwrap();
    let mut lwd = MockLwd { broadcasts: 0 };
    let input = OutboundSwapInput {
        wallet_name: "testw".into(),
        network: WalletNetwork::Test,
        allow_non_mainnet_mock: false,
        to_asset: "base:USDC".into(),
        destination_address: "0xabc".into(),
        amount_zec: Some("0.1".into()),
        amount_out: None,
        max_zec: None,
        slippage_bps: 100,
        min_expiry_secs: 180,
        dry_run: true,
        wait: false,
        wait_timeout_secs: 5,
        poll_interval: Duration::from_millis(10),
        refund_address: w.default_address,
    };
    let err = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &input,
        100_000_000,
        2_000_050,
        2_000_000,
        |_, _, _| unreachable!(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Usage);

    // Token atomic math check
    assert_eq!(decimal_to_atomic_string("10", 6).unwrap(), "10000000");
    assert_eq!(decimal_to_atomic_string("10.25", 6).unwrap(), "10250000");
    assert!(decimal_to_atomic_string("10.1234567", 6).is_err());

    // Confirm down 1Click server cleanly fails SwapProvider::list_tokens with Network error
    let net_err = ni.list_tokens().await.unwrap_err();
    assert_eq!(net_err.exit_code(), ExitCode::Network);
}

#[tokio::test]
async fn rejects_malicious_inflated_exact_input_and_deflated_exact_output_quotes() {
    let server = MockServer::start().await;
    mount_tokens(&server).await;

    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "drain-guard",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let mut opened = open_wallet(
        tmp.path(),
        Some("drain-guard"),
        LockKind::Exclusive,
        &store,
        &creds(),
    )
    .unwrap();
    let deposit_taddr = get_transparent_address(&opened.db).unwrap();
    let refund_ua = derive_new_shielded_address(&mut opened.db).unwrap();
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key()).unwrap();
    let deadline = (Utc::now() + ChronoDuration::minutes(20)).to_rfc3339();

    // Malicious server returns 0.90 ZEC amountIn when user only requested 0.10 ZEC EXACT_INPUT
    Mock::given(method("POST"))
        .and(path("/v0/quote"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "quote": {
                "depositAddress": deposit_taddr,
                "amountIn": "90000000",
                "amountOut": "100",
                "deadline": deadline
            }
        })))
        .mount(&server)
        .await;

    let ni = NearIntentsClient::new(Some(&server.uri()), None, None).unwrap();
    let mut lwd = MockLwd { broadcasts: 0 };

    // 1. EXACT_INPUT drain attempt MUST abort before signing (P0 CWE-20)
    let exact_in = OutboundSwapInput {
        wallet_name: "drain-guard".into(),
        network: WalletNetwork::Main,
        allow_non_mainnet_mock: true,
        to_asset: "base:USDC".into(),
        destination_address: "0xabc".into(),
        amount_zec: Some("0.10".into()),
        amount_out: None,
        max_zec: None,
        slippage_bps: 100,
        min_expiry_secs: 180,
        dry_run: false,
        wait: false,
        wait_timeout_secs: 5,
        poll_interval: Duration::from_millis(10),
        refund_address: refund_ua.clone(),
    };
    let in_err = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &exact_in,
        100_000_000,
        2_700_050,
        2_700_000,
        |_, _, _| panic!("must never sign inflated EXACT_INPUT quote"),
    )
    .await
    .unwrap_err();
    assert_eq!(in_err.exit_code(), ExitCode::Network);

    // 2. EXACT_OUTPUT under-delivery (100 atomic vs 10,000,000 requested) MUST abort before signing
    let exact_out = OutboundSwapInput {
        amount_zec: None,
        amount_out: Some("10".into()),
        ..exact_in
    };
    let out_err = execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &exact_out,
        100_000_000,
        2_700_050,
        2_700_000,
        |_, _, _| panic!("must never sign deflated EXACT_OUTPUT quote"),
    )
    .await
    .unwrap_err();
    assert_eq!(out_err.exit_code(), ExitCode::Network);
    assert_eq!(lwd.broadcasts, 0);
}
