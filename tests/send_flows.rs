use tempfile::TempDir;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::*;
use zecli::config::{AuthMode, WalletNetwork};
use zecli::error::{ExitCode, Result};
use zecli::policy::ledger::rolling_24h_spend_zatoshis;
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::MemoryCredentialStore;
use zecli::send::broadcast::{broadcast_and_record_spend, broadcast_raw_tx};
use zecli::send::builder::{
    EphemeralUtxoItem, SendAmount, SendPlanInput, ZIP317_MIN_FEE_ZATOSHIS, build_send_preview,
    plan_ephemeral_shielding_batches, resolve_send_amount, verify_fee_unchanged,
};
use zecli::storage::WalletPaths;
use zecli::storage::db::open_encrypted_connection;
use zecli::storage::lock::LockKind;
use zecli::sync::lwd::{BoxFuture, LwdClient};
use zecli::wallet::address::get_transparent_address;
use zecli::wallet::history::{decode_utf8_memo, list_transactions};
use zecli::wallet::lifecycle::{create_wallet, open_wallet};

struct MockBroadcastClient {
    error_code: i32,
    error_message: String,
    broadcast_count: usize,
}

impl LwdClient for MockBroadcastClient {
    fn get_lightd_info(&mut self) -> BoxFuture<'_, Result<LightdInfo>> {
        Box::pin(async { Ok(LightdInfo::default()) })
    }
    fn get_latest_block(&mut self) -> BoxFuture<'_, Result<BlockId>> {
        Box::pin(async { Ok(BlockId::default()) })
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
        self.broadcast_count += 1;
        let code = self.error_code;
        let msg = self.error_message.clone();
        Box::pin(async move {
            Ok(SendResponse {
                error_code: code,
                error_message: msg,
            })
        })
    }
}

fn creds() -> CredentialInputs {
    CredentialInputs::new(None, false, Some("send-test-pass".into()), false)
}

#[tokio::test]
async fn dry_run_preview_and_bounded_expiry_and_fee_check() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    let w = create_wallet(
        tmp.path(),
        "sender",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();

    let opened = open_wallet(
        tmp.path(),
        Some("sender"),
        LockKind::Shared,
        &store,
        &creds(),
    )
    .unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "sender");
    let conn = open_encrypted_connection(&paths.db_path, opened.secrets.db_key()).unwrap();

    let input = SendPlanInput {
        wallet_name: "sender".into(),
        network: WalletNetwork::Main,
        recipient: w.default_address.clone(),
        amount: SendAmount::Exact(50_000_000),
        memo: Some("private inference top-up".into()),
        dry_run: true,
        policy_destination_override: None,
    };

    let preview = build_send_preview(
        &conn,
        &input,
        100_000_000,
        2_700_100,
        2_700_000,
        ZIP317_MIN_FEE_ZATOSHIS,
    )
    .unwrap();
    assert_eq!(preview.target_pool, "orchard");
    assert_eq!(preview.amount_zat, 50_000_000);
    assert_eq!(preview.fee_zat, ZIP317_MIN_FEE_ZATOSHIS);
    assert_eq!(preview.expiry_height, 2_700_140);
    assert!(preview.policy_passed);
    assert!(preview.dry_run);

    // At post-NU6.3 (Ironwood activation 3_428_143) mainnet height, shielded sends target Ironwood
    let ironwood_preview = build_send_preview(
        &conn,
        &input,
        100_000_000,
        3_500_000,
        3_499_900,
        ZIP317_MIN_FEE_ZATOSHIS,
    )
    .unwrap();
    assert_eq!(ironwood_preview.target_pool, "ironwood");

    // Inflated malicious tip height (4_000_000_000) is rejected before signing
    let bad_tip = build_send_preview(
        &conn,
        &input,
        100_000_000,
        4_000_000_000,
        2_700_000,
        ZIP317_MIN_FEE_ZATOSHIS,
    )
    .unwrap_err();
    assert_eq!(bad_tip.exit_code(), ExitCode::Network);

    // Pre-sign fee drift check rejects inflated fee
    assert!(verify_fee_unchanged(10_000, 10_000).is_ok());
    assert!(verify_fee_unchanged(10_000, 15_000).is_err());

    // Broadcasting records spend in rolling 24h ledger
    let mut mock = MockBroadcastClient {
        error_code: 0,
        error_message: String::new(),
        broadcast_count: 0,
    };
    let result = broadcast_and_record_spend(
        &mut mock,
        &conn,
        &preview,
        "aa".repeat(32),
        vec![1, 2, 3],
        &w.default_address,
        "send",
    )
    .await
    .unwrap();
    assert_eq!(mock.broadcast_count, 1);
    assert_eq!(result.amount_zat, 50_000_000);
    assert_eq!(
        rolling_24h_spend_zatoshis(&conn, chrono::Utc::now().timestamp()).unwrap(),
        50_000_000
    );
}

#[test]
fn rejects_memo_to_transparent_recipient_and_computes_exact_max_amount() {
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "memo-check",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_700_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();

    let opened = open_wallet(
        tmp.path(),
        Some("memo-check"),
        LockKind::Shared,
        &store,
        &creds(),
    )
    .unwrap();
    let taddr = get_transparent_address(&opened.db).unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "memo-check");
    let conn = open_encrypted_connection(&paths.db_path, opened.secrets.db_key()).unwrap();

    let bad_memo = SendPlanInput {
        wallet_name: "memo-check".into(),
        network: WalletNetwork::Main,
        recipient: taddr,
        amount: SendAmount::Exact(50_000),
        memo: Some("cannot send memo to transparent".into()),
        dry_run: true,
        policy_destination_override: None,
    };
    let err =
        build_send_preview(&conn, &bad_memo, 1_000_000, 2_700_050, 2_700_000, 10_000).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Usage);

    // Exact max amount subtracts fee cleanly and rejects dust
    let (max_amt, total) = resolve_send_amount(500_000, SendAmount::MaxAmount, 10_000).unwrap();
    assert_eq!(max_amt, 490_000);
    assert_eq!(total, 500_000);

    assert!(resolve_send_amount(10_000, SendAmount::MaxAmount, 10_000).is_err());
    assert!(resolve_send_amount(5_000, SendAmount::MaxAmount, 10_000).is_err());
}

#[test]
fn ephemeral_shielding_creates_separate_batches_per_ephemeral_address() {
    let utxos = vec![
        EphemeralUtxoItem {
            address: "t1ephem1".into(),
            txid: "tx1".into(),
            index: 0,
            value_zat: 50_000,
        },
        EphemeralUtxoItem {
            address: "t1ephem2".into(),
            txid: "tx2".into(),
            index: 0,
            value_zat: 80_000,
        },
        EphemeralUtxoItem {
            address: "t1dust".into(),
            txid: "tx3".into(),
            index: 0,
            value_zat: 5_000,
        },
    ];
    let batches = plan_ephemeral_shielding_batches(&utxos, 10_000);
    assert_eq!(
        batches.len(),
        2,
        "two spendable ephemeral addresses must produce two separate shielding txs"
    );
    assert_eq!(batches[0].0, "t1ephem1");
    assert_eq!(batches[0].2, 40_000);
    assert_eq!(batches[1].0, "t1ephem2");
    assert_eq!(batches[1].2, 70_000);
}

#[tokio::test]
async fn broadcast_sanitizes_hostile_server_error_message_and_history_reads_cleanly() {
    let mut mock = MockBroadcastClient {
        error_code: -26,
        error_message: "rejected \x1b[31mEVIL\x1b[0m \x1b]0;title\x07".into(),
        broadcast_count: 0,
    };
    let err = broadcast_raw_tx(&mut mock, vec![0x01]).await.unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);
    let msg = err.to_string();
    assert!(!msg.contains('\x1b'));
    assert!(!msg.contains("title"));
    assert!(msg.contains("EVIL"));

    // Empty wallet history returns cleanly and UTF-8 memo decoder strips 0xF6 empty marker
    let tmp = TempDir::new().unwrap();
    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "hist",
        WalletNetwork::Test,
        AuthMode::Vault,
        Some(2_000_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let opened = open_wallet(tmp.path(), Some("hist"), LockKind::Shared, &store, &creds()).unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "hist");
    let conn = open_encrypted_connection(&paths.db_path, opened.secrets.db_key()).unwrap();
    assert!(list_transactions(&conn, 10).unwrap().is_empty());

    assert_eq!(decode_utf8_memo(&[0xF6, 0, 0]), None);
    assert_eq!(decode_utf8_memo(b"hello\0\0\0"), Some("hello".into()));
}
