use std::sync::{Arc, Mutex};
use tonic::Status;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::*;
use zcash_protocol::consensus::BranchId;
use zecli::config::WalletNetwork;
use zecli::error::{ExitCode, Result, ZecliError};
use zecli::sync::enhance::verify_fetched_transaction;
use zecli::sync::lwd::{
    BoxFuture, LwdClient, connect_verified_lwd, map_grpc_error, verify_server_info,
};
use zecli::sync::scanner::{
    compute_bounded_expiry_height, download_blocks_bounded, fetch_subtree_roots_bounded,
    monotonic_resubmit_height, validate_wire_height,
};
use zecli::sync::transparent::fetch_isolated_ephemeral_utxos;

#[derive(Default)]
struct MockLwdClient {
    info: LightdInfo,
    tip_height: u64,
    extra_blocks: usize,
    payload_bytes_per_block: usize,
    subtree_roots_to_emit: usize,
    utxo_requests: Arc<Mutex<Vec<Vec<String>>>>,
}

impl LwdClient for MockLwdClient {
    fn get_lightd_info(&mut self) -> BoxFuture<'_, Result<LightdInfo>> {
        let info = self.info.clone();
        Box::pin(async move { Ok(info) })
    }

    fn get_latest_block(&mut self) -> BoxFuture<'_, Result<BlockId>> {
        let height = self.tip_height;
        Box::pin(async move {
            Ok(BlockId {
                height,
                hash: vec![0; 32],
            })
        })
    }

    fn get_tree_state(&mut self, _height: u64) -> BoxFuture<'_, Result<TreeState>> {
        Box::pin(async { Ok(TreeState::default()) })
    }

    fn get_transaction(&mut self, _txid_bytes: Vec<u8>) -> BoxFuture<'_, Result<RawTransaction>> {
        Box::pin(async { Err(ZecliError::Network("unconfigured mock tx".into())) })
    }

    fn get_block_range_stream(
        &mut self,
        range: BlockRange,
        _max_items: usize,
        _max_bytes: usize,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>>> {
        let start = range.start.map(|b| b.height).unwrap_or(1);
        let end = range.end.map(|b| b.height).unwrap_or(start);
        let extra = self.extra_blocks;
        let pad = self.payload_bytes_per_block;
        Box::pin(async move {
            let mut out = Vec::new();
            for h in start..=(end + extra as u64) {
                out.push(CompactBlock {
                    height: h,
                    hash: vec![1; pad.max(32)],
                    ..Default::default()
                });
            }
            Ok(out)
        })
    }

    fn get_subtree_roots_bounded(
        &mut self,
        _arg: GetSubtreeRootsArg,
        _max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>>> {
        let count = self.subtree_roots_to_emit;
        Box::pin(async move { Ok((0..count).map(|_| SubtreeRoot::default()).collect()) })
    }

    fn get_address_utxos_bounded(
        &mut self,
        arg: GetAddressUtxosArg,
        _max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<GetAddressUtxosReply>>> {
        self.utxo_requests.lock().unwrap().push(arg.addresses);
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn send_transaction(&mut self, _tx: RawTransaction) -> BoxFuture<'_, Result<SendResponse>> {
        Box::pin(async move { Err(ZecliError::Network("unconfigured mock broadcast".into())) })
    }
}

#[tokio::test]
async fn rejects_plaintext_http_on_mainnet_and_testnet() {
    let main_err = connect_verified_lwd("http://127.0.0.1:9067", WalletNetwork::Main, None)
        .await
        .err()
        .expect("must reject plaintext http on mainnet");
    assert_eq!(main_err.exit_code(), ExitCode::Usage);

    let test_err = connect_verified_lwd("http://127.0.0.1:9067", WalletNetwork::Test, None)
        .await
        .err()
        .expect("must reject plaintext http on testnet");
    assert_eq!(test_err.exit_code(), ExitCode::Usage);
}

#[test]
fn validates_chain_name_sapling_height_and_branch_id() {
    let good_main = LightdInfo {
        chain_name: "main".into(),
        sapling_activation_height: 419_200,
        consensus_branch_id: "c8e71055".into(),
        ..Default::default()
    };
    assert!(verify_server_info(&good_main, WalletNetwork::Main).is_ok());

    let wrong_chain = LightdInfo {
        chain_name: "test".into(),
        ..good_main.clone()
    };
    assert_eq!(
        verify_server_info(&wrong_chain, WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );

    let wrong_sapling = LightdInfo {
        sapling_activation_height: 123,
        ..good_main.clone()
    };
    assert_eq!(
        verify_server_info(&wrong_sapling, WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );

    let wrong_branch = LightdInfo {
        consensus_branch_id: "00000000".into(),
        ..good_main.clone()
    };
    assert_eq!(
        verify_server_info(&wrong_branch, WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );

    // ANSI-injected chain_name must fail raw equality check
    let ansi_chain = LightdInfo {
        chain_name: "\x1b[31mmain\x1b[0m".into(),
        ..good_main.clone()
    };
    assert_eq!(
        verify_server_info(&ansi_chain, WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );

    // Historical branch ID mismatched against reported NU6 block_height must fail
    let stale_branch = LightdInfo {
        block_height: 2_800_000,
        consensus_branch_id: "76b809bb".into(), // Sapling branch ID on NU6 height
        ..good_main
    };
    assert_eq!(
        verify_server_info(&stale_branch, WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );
}

#[test]
fn bounds_tip_height_expiry_and_prevents_regressed_tip_rebroadcast() {
    // Reject u64 heights above u32::MAX (no silent `as u32` truncation)
    assert!(validate_wire_height(u64::from(u32::MAX) + 1).is_err());

    // Reject malicious inflated tip height (4_000_000_000) above min_target
    let err = compute_bounded_expiry_height(4_000_000_000, 2_700_000).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);

    // Reject overflow near u32::MAX
    let err = compute_bounded_expiry_height(u64::from(u32::MAX - 5), u32::MAX - 10).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);

    // Valid height computes tip + 40
    let expiry = compute_bounded_expiry_height(2_700_050, 2_700_000).unwrap();
    assert_eq!(u32::from(expiry), 2_700_090);

    // Regressed tip height (1) never drops below current_tip before pending resubmission
    assert_eq!(monotonic_resubmit_height(2_700_000, 1).unwrap(), 2_700_000);
    assert_eq!(
        monotonic_resubmit_height(2_700_000, 2_700_005).unwrap(),
        2_700_005
    );
}

#[tokio::test]
async fn bounded_streams_abort_on_excess_blocks_excess_bytes_and_excess_subtree_roots() {
    // Excess block count rejected
    let mut excess_blocks = MockLwdClient {
        extra_blocks: 3,
        ..Default::default()
    };
    let err = download_blocks_bounded(&mut excess_blocks, 10, 12, 1024 * 1024)
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);

    // Excess byte budget rejected (3 blocks x 500 bytes > 1000 byte cap)
    let mut huge_blocks = MockLwdClient {
        payload_bytes_per_block: 500,
        ..Default::default()
    };
    let byte_err = download_blocks_bounded(&mut huge_blocks, 10, 12, 1000)
        .await
        .unwrap_err();
    assert_eq!(byte_err.exit_code(), ExitCode::Network);

    // Unbounded max_entries=0 rejected at client boundary
    let mut subtree_client = MockLwdClient {
        subtree_roots_to_emit: 10,
        ..Default::default()
    };
    let zero_err =
        fetch_subtree_roots_bounded(&mut subtree_client, ShieldedProtocol::Orchard, 0, 0)
            .await
            .unwrap_err();
    assert_eq!(zero_err.exit_code(), ExitCode::Usage);

    // Server emitting 10 roots when capped at 5 rejected
    let cap_err = fetch_subtree_roots_bounded(&mut subtree_client, ShieldedProtocol::Orchard, 0, 5)
        .await
        .unwrap_err();
    assert_eq!(cap_err.exit_code(), ExitCode::Network);
}

#[tokio::test]
async fn ephemeral_transparent_utxo_queries_are_strictly_isolated_per_address() {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let mut client = MockLwdClient {
        utxo_requests: recorded.clone(),
        ..Default::default()
    };

    let ephem = vec![
        "t1ephemA".to_string(),
        "t1ephemB".to_string(),
        "t1ephemC".to_string(),
    ];
    let res = fetch_isolated_ephemeral_utxos(&mut client, &ephem, 1)
        .await
        .unwrap();
    assert_eq!(res.len(), 3);

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 3, "must issue 3 separate requests, never batch");
    for (req_addrs, expected) in reqs.iter().zip(ephem.iter()) {
        assert_eq!(req_addrs, &vec![expected.clone()]);
    }
}

#[test]
fn grpc_error_sanitization_strips_ansi_and_osc_escape_sequences() {
    let hostile = Status::internal("bad node \x1b[31mBOOM\x1b[0m \x1b]0;hijack\x07");
    let err = map_grpc_error("sync failed", hostile);
    let msg = err.to_string();
    assert!(!msg.contains('\x1b'));
    assert!(!msg.contains('\x07'));
    assert!(!msg.contains("hijack"));
    assert!(msg.contains("BOOM"));
}

#[test]
fn fetched_transaction_rejects_corrupted_or_mismatched_bytes() {
    let fake_txid = zcash_protocol::TxId::from_bytes([7u8; 32]);
    let err = verify_fetched_transaction(&fake_txid, b"not-a-valid-tx", BranchId::Nu6).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);
}
