use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{body_string_contains, header, method};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::*;
use zcash_protocol::consensus::{BranchId, MAX_TX_EXPIRY_HEIGHT};
use zecli::config::{GlobalConfig, WalletNetwork, resolve_backend_mode};
use zecli::error::{ExitCode, Result, ZecliError};
use zecli::sync::backend::{
    BackendMode, FullNodeKind, IndexerKind, classify_lightd_info, enforce_backend_mode,
    network_upgrade_info, network_upgrade_schedule, parse_consensus_branch_id,
};
use zecli::sync::lwd::{
    BoxFuture, LwdClient, select_verified_backend_from_candidates, verify_server_info,
};
use zecli::sync::scanner::compute_bounded_expiry_height_for_network;
use zecli::sync::tor::NetworkTransport;
use zecli::sync::zebra::{ZebraRpcClient, read_rpc_cookie_file, validate_zebra_rpc_url};

#[derive(Default)]
struct MockBackendGrpcClient {
    info: LightdInfo,
    tip_height: u64,
}

impl LwdClient for MockBackendGrpcClient {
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
        _range: BlockRange,
        _max_items: usize,
        _max_bytes: usize,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn get_subtree_roots_bounded(
        &mut self,
        _arg: GetSubtreeRootsArg,
        _max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn get_address_utxos_bounded(
        &mut self,
        _arg: GetAddressUtxosArg,
        _max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<GetAddressUtxosReply>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn send_transaction(&mut self, _tx: RawTransaction) -> BoxFuture<'_, Result<SendResponse>> {
        Box::pin(async { Err(ZecliError::Network("unconfigured mock broadcast".into())) })
    }
}

#[test]
fn parses_zaino_and_zebra_branch_ids_with_optional_0x_prefix_and_rejects_spoofing() {
    let (nu6_a, canon_a) = parse_consensus_branch_id("c8e71055").unwrap();
    let (nu6_b, canon_b) = parse_consensus_branch_id("0xC8E71055").unwrap();
    assert_eq!(nu6_a, BranchId::Nu6);
    assert_eq!(nu6_b, BranchId::Nu6);
    assert_eq!(canon_a, "c8e71055");
    assert_eq!(canon_b, "c8e71055");

    // Reject whitespace, ANSI escapes, wrong length, zero, and unknown branch IDs
    for bad in [
        "",
        "00000000",
        "deadbeef",
        " c8e71055",
        "\x1b[31mc8e71055\x1b[0m",
        "c8e7105",
    ] {
        assert_eq!(
            parse_consensus_branch_id(bad).unwrap_err().exit_code(),
            ExitCode::Network,
            "expected '{bad}' to fail branch parsing"
        );
    }
}

#[test]
fn classifies_zaino_zebra_and_legacy_lightwalletd_and_enforces_backend_mode() {
    let zaino_info = LightdInfo {
        version: "zaino-0.2.1".into(),
        vendor: "ZingoLabs".into(),
        taddr_support: true,
        chain_name: "main".into(),
        sapling_activation_height: 419_200,
        consensus_branch_id: "0xC8E71055".into(),
        block_height: 2_800_000,
        estimated_height: 2_800_002,
        zcashd_build: "zebra-2.2.0".into(),
        zcashd_subversion: "/Zebra:2.2.0/".into(),
        lightwallet_protocol_version: "0.4.0".into(),
        pq_transparent_support: true,
        pq_compact_support: true,
        ..Default::default()
    };

    assert!(verify_server_info(&zaino_info, WalletNetwork::Main).is_ok());
    let zaino_desc = classify_lightd_info(
        "https://zaino.example:443",
        &zaino_info,
        WalletNetwork::Main,
        2_800_000,
    )
    .unwrap();
    assert_eq!(zaino_desc.indexer, IndexerKind::Zaino);
    assert_eq!(zaino_desc.full_node, FullNodeKind::Zebra);
    assert_eq!(zaino_desc.consensus_branch_id, "c8e71055");
    assert_eq!(zaino_desc.upgrade.active_upgrade, "NU6");
    assert!(!zaino_desc.syncing);
    assert!(zaino_desc.capabilities.compact_block_sync);
    assert!(zaino_desc.capabilities.pq_compact_support);
    assert!(enforce_backend_mode(BackendMode::Auto, &zaino_desc).is_ok());
    assert!(enforce_backend_mode(BackendMode::Zaino, &zaino_desc).is_ok());

    let legacy_info = LightdInfo {
        version: "v0.4.17".into(),
        vendor: "ECC LightWalletD".into(),
        taddr_support: true,
        chain_name: "main".into(),
        sapling_activation_height: 419_200,
        consensus_branch_id: "c8e71055".into(),
        block_height: 2_800_000,
        estimated_height: 2_800_500,
        zcashd_subversion: "/MagicBean:5.10.0/".into(),
        ..Default::default()
    };
    let legacy_desc = classify_lightd_info(
        "https://legacy.example:443",
        &legacy_info,
        WalletNetwork::Main,
        2_800_000,
    )
    .unwrap();
    assert_eq!(legacy_desc.indexer, IndexerKind::Lightwalletd);
    assert_eq!(legacy_desc.full_node, FullNodeKind::Zcashd);
    assert!(legacy_desc.syncing);
    assert!(enforce_backend_mode(BackendMode::Auto, &legacy_desc).is_ok());
    assert_eq!(
        enforce_backend_mode(BackendMode::Zaino, &legacy_desc)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );
    assert_eq!(
        enforce_backend_mode(BackendMode::Zebra, &legacy_desc)
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );
}

#[tokio::test]
async fn zaino_backend_mode_skips_legacy_lightwalletd_and_selects_verified_zaino_fallback() {
    let legacy_info = LightdInfo {
        version: "v0.4.17".into(),
        vendor: "ECC LightWalletD".into(),
        chain_name: "main".into(),
        sapling_activation_height: 419_200,
        consensus_branch_id: "c8e71055".into(),
        block_height: 2_800_050,
        zcashd_subversion: "/MagicBean:5.10.0/".into(),
        ..Default::default()
    };
    let zaino_info = LightdInfo {
        version: "zaino-0.2.1".into(),
        vendor: "ZingoLabs".into(),
        chain_name: "main".into(),
        sapling_activation_height: 419_200,
        consensus_branch_id: "c8e71055".into(),
        block_height: 2_800_050,
        zcashd_subversion: "/Zebra:2.2.0/".into(),
        ..Default::default()
    };

    let candidates = vec![
        "https://legacy-lwd.example:443".to_string(),
        "https://zaino-zebra.example:443".to_string(),
    ];
    let (_, _, meta) = select_verified_backend_from_candidates(
        &candidates,
        WalletNetwork::Main,
        2_800_000,
        "direct",
        BackendMode::Zaino,
        |url| {
            let legacy = legacy_info.clone();
            let zaino = zaino_info.clone();
            async move {
                match url.host_str().unwrap_or("") {
                    "legacy-lwd.example" => Ok(MockBackendGrpcClient {
                        info: legacy,
                        tip_height: 2_800_050,
                    }),
                    "zaino-zebra.example" => Ok(MockBackendGrpcClient {
                        info: zaino,
                        tip_height: 2_800_050,
                    }),
                    other => panic!("unexpected host {other}"),
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(meta.endpoint, "https://zaino-zebra.example/");
    assert!(meta.fallback_used);
    assert_eq!(meta.descriptor.indexer, IndexerKind::Zaino);
    assert_eq!(meta.descriptor.full_node, FullNodeKind::Zebra);

    // Passing --backend zebra to compact-block gRPC selector fails with ExitCode::Usage
    let zebra_err = select_verified_backend_from_candidates(
        &candidates,
        WalletNetwork::Main,
        0,
        "direct",
        BackendMode::Zebra,
        |_| async { Ok::<MockBackendGrpcClient, _>(MockBackendGrpcClient::default()) },
    )
    .await
    .err()
    .expect("direct zebra JSON-RPC does not serve compact-block gRPC");
    assert_eq!(zebra_err.exit_code(), ExitCode::Usage);
}

#[test]
fn network_upgrade_schedule_and_zip218_expiry_delta_track_nu6_through_nu8() {
    let schedule = network_upgrade_schedule(WalletNetwork::Main);
    assert!(schedule.iter().any(|e| e.name == "NU6.3"));
    assert!(schedule.iter().any(|e| e.name == "NU7"));
    assert!(schedule.iter().any(|e| e.name == "NU8"));

    // Mainnet NU6 (75s spacing -> 40 blocks default expiry)
    let nu6 = network_upgrade_info(WalletNetwork::Main, 2_800_000);
    assert_eq!(nu6.active_upgrade, "NU6");
    assert_eq!(nu6.default_tx_expiry_delta, 40);
    assert_eq!(nu6.next_upgrade.as_deref(), Some("NU6.1"));
    assert_eq!(
        u32::from(
            compute_bounded_expiry_height_for_network(2_800_000, 2_800_000, WalletNetwork::Main)
                .unwrap()
        ),
        2_800_040
    );

    // Mainnet NU6.3 / Ironwood (still 75s spacing -> 40 blocks)
    let nu6_3 = network_upgrade_info(WalletNetwork::Main, 3_428_143);
    assert_eq!(nu6_3.active_upgrade, "NU6.3");
    assert_eq!(nu6_3.default_tx_expiry_delta, 40);
    assert_eq!(nu6_3.next_upgrade.as_deref(), Some("NU7"));

    // Mainnet NU7 (25s spacing / ZIP 218 -> 120 blocks default expiry)
    let nu7 = network_upgrade_info(WalletNetwork::Main, 3_543_405);
    assert_eq!(nu7.active_upgrade, "NU7");
    assert_eq!(nu7.default_tx_expiry_delta, 120);
    assert_eq!(nu7.next_upgrade.as_deref(), Some("NU8"));
    assert_eq!(
        u32::from(
            compute_bounded_expiry_height_for_network(3_543_405, 3_543_405, WalletNetwork::Main)
                .unwrap()
        ),
        3_543_525
    );

    // Mainnet NU8 (25s spacing -> 120 blocks)
    let nu8 = network_upgrade_info(WalletNetwork::Main, 3_685_000);
    assert_eq!(nu8.active_upgrade, "NU8");
    assert_eq!(nu8.default_tx_expiry_delta, 120);
    assert_eq!(
        u32::from(
            compute_bounded_expiry_height_for_network(3_685_000, 3_685_000, WalletNetwork::Main)
                .unwrap()
        ),
        3_685_120
    );

    // ZIP-203 MAX_TX_EXPIRY_HEIGHT guard rejects heights exceeding 499_999_999
    let max_h = u32::from(MAX_TX_EXPIRY_HEIGHT);
    let err =
        compute_bounded_expiry_height_for_network(u64::from(max_h), max_h, WalletNetwork::Main)
            .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);
}

#[test]
fn validates_zebra_rpc_urls_and_backend_precedence() {
    assert!(validate_zebra_rpc_url("https://zebra.example:8232", WalletNetwork::Main).is_ok());
    assert!(validate_zebra_rpc_url("http://127.0.0.1:8232", WalletNetwork::Main).is_ok());
    assert!(validate_zebra_rpc_url("http://localhost:18232", WalletNetwork::Test).is_ok());
    assert!(validate_zebra_rpc_url("http://[::1]:8232", WalletNetwork::Main).is_ok());
    assert_eq!(
        validate_zebra_rpc_url("http://192.168.1.10:8232", WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Usage
    );
    assert_eq!(
        validate_zebra_rpc_url("http://zebra.example:8232", WalletNetwork::Main)
            .unwrap_err()
            .exit_code(),
        ExitCode::Usage
    );

    assert_eq!(resolve_backend_mode(None, None, None), BackendMode::Auto);
    assert_eq!(
        resolve_backend_mode(None, None, Some(BackendMode::Zaino)),
        BackendMode::Zaino
    );
    assert_eq!(
        resolve_backend_mode(
            None,
            Some(BackendMode::Lightwalletd),
            Some(BackendMode::Zaino)
        ),
        BackendMode::Lightwalletd
    );
    assert_eq!(
        resolve_backend_mode(
            Some(BackendMode::Zebra),
            Some(BackendMode::Lightwalletd),
            Some(BackendMode::Zaino)
        ),
        BackendMode::Zebra
    );
}

#[tokio::test]
async fn zebra_rpc_adapter_verifies_identity_treestate_broadcast_and_rejects_hostile_nodes() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(body_string_contains("\"getblockchaininfo\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": {
                "chain": "main",
                "blocks": 3_543_410,
                "estimatedheight": 3_543_410,
                "consensus": {
                    "chaintip": format!("{:08x}", u32::from(BranchId::Nu7))
                },
                "upgrades": {
                    "nu8": {
                        "name": "NU8",
                        "activationheight": 3_685_000,
                        "status": "pending"
                    }
                }
            },
            "error": null,
            "id": "zecli"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(body_string_contains("\"getinfo\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": {
                "subversion": "/Zebra:2.3.0/",
                "build": "2.3.0"
            },
            "error": null,
            "id": "zecli"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(body_string_contains("\"z_gettreestate\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": {
                "network": "main",
                "height": 3_543_410,
                "hash": "000000000000000000000000000000000000000000000000000000000000abcd",
                "time": 1_750_000_000,
                "sapling": { "commitments": { "finalState": "0102" } },
                "orchard": { "commitments": { "finalState": "0304" } }
            },
            "error": null,
            "id": "zecli"
        })))
        .mount(&server)
        .await;

    let expected_txid = "a".repeat(64);
    Mock::given(method("POST"))
        .and(body_string_contains("\"sendrawtransaction\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": expected_txid,
            "error": null,
            "id": "zecli"
        })))
        .mount(&server)
        .await;

    let client = ZebraRpcClient::with_transport(
        &server.uri(),
        WalletNetwork::Main,
        &NetworkTransport::Direct,
        None,
    )
    .unwrap();
    let desc = client
        .probe_verified(WalletNetwork::Main, 3_543_400)
        .await
        .unwrap();
    assert_eq!(desc.indexer, IndexerKind::ZebraRpc);
    assert_eq!(desc.full_node, FullNodeKind::Zebra);
    assert_eq!(desc.node_subversion, "/Zebra:2.3.0/");
    assert_eq!(desc.upgrade.active_upgrade, "NU7");
    assert_eq!(desc.upgrade.default_tx_expiry_delta, 120);
    assert_eq!(
        desc.capabilities.reported_next_upgrade.as_deref(),
        Some("NU8")
    );
    assert_eq!(
        desc.capabilities.reported_next_upgrade_height,
        Some(3_685_000)
    );

    // Monotonic tip regression must fail closed
    let regressed = client
        .probe_verified(WalletNetwork::Main, 3_543_500)
        .await
        .unwrap_err();
    assert_eq!(regressed.exit_code(), ExitCode::Network);

    let ts = client.get_tree_state(3_543_410).await.unwrap();
    assert_eq!(ts.sapling_tree, "0102");
    assert_eq!(ts.orchard_tree, "0304");

    let broadcast_txid = client.send_raw_transaction(b"\x01\x02\x03").await.unwrap();
    assert_eq!(broadcast_txid, expected_txid);

    // Verify CLI `backend probe --backend zebra --json` works end-to-end against mock Zebra RPC
    let tmp = TempDir::new().unwrap();
    let out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--json",
            "--backend",
            "zebra",
            "backend",
            "probe",
            "--network",
            "main",
            "--endpoint",
            &server.uri(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["data"]["indexer"], "zebra-rpc");
    assert_eq!(parsed["data"]["full_node"], "zebra");
    assert_eq!(parsed["data"]["upgrade"]["active_upgrade"], "NU7");
    assert_eq!(parsed["meta"]["backend_indexer"], "zebra-rpc");
    assert_eq!(parsed["meta"]["backend_node"], "zebra");
}

#[tokio::test]
async fn zebra_rpc_rejects_mismatched_branch_legacy_zcashd_and_sanitizes_errors() {
    let bad_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("\"getblockchaininfo\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": {
                "chain": "main",
                "blocks": 2_800_000,
                "consensus": {
                    "chaintip": "76b809bb" // Sapling branch on NU6 height
                }
            },
            "error": null,
            "id": "zecli"
        })))
        .mount(&bad_server)
        .await;

    let client = ZebraRpcClient::with_transport(
        &bad_server.uri(),
        WalletNetwork::Main,
        &NetworkTransport::Direct,
        None,
    )
    .unwrap();
    let err = client
        .probe_verified(WalletNetwork::Main, 0)
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Network);

    // Legacy zcashd node (/MagicBean:) must be rejected by --backend zebra
    let zcashd_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("\"getblockchaininfo\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": {
                "chain": "main",
                "blocks": 2_800_000,
                "consensus": { "chaintip": "c8e71055" }
            },
            "error": null,
            "id": "zecli"
        })))
        .mount(&zcashd_server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("\"getinfo\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "subversion": "/MagicBean:5.10.0/", "build": "v5.10.0" },
            "error": null,
            "id": "zecli"
        })))
        .mount(&zcashd_server)
        .await;

    let zcashd_client = ZebraRpcClient::with_transport(
        &zcashd_server.uri(),
        WalletNetwork::Main,
        &NetworkTransport::Direct,
        None,
    )
    .unwrap();
    assert_eq!(
        zcashd_client
            .probe_verified(WalletNetwork::Main, 0)
            .await
            .unwrap_err()
            .exit_code(),
        ExitCode::Network
    );

    // Cookie file auth + ANSI sanitization on RPC errors
    let auth_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(header("authorization", "Basic emVicmE6c2VjcmV0"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "result": null,
            "error": { "code": -25, "message": "bad tx \x1b[31mFAIL\x1b[0m \x1b]0;hijack\x07" },
            "id": "zecli"
        })))
        .mount(&auth_server)
        .await;

    let tmp = TempDir::new().unwrap();
    let cookie_path = tmp.path().join("zebra.cookie");
    std::fs::write(&cookie_path, "zebra:secret\n").unwrap();
    assert_eq!(
        read_rpc_cookie_file(&cookie_path).unwrap().as_str(),
        "zebra:secret"
    );

    let auth_client = ZebraRpcClient::with_transport(
        &auth_server.uri(),
        WalletNetwork::Main,
        &NetworkTransport::Direct,
        Some(&cookie_path),
    )
    .unwrap();
    let rpc_err = auth_client.send_raw_transaction(b"\x00").await.unwrap_err();
    assert_eq!(rpc_err.exit_code(), ExitCode::Network);
    let msg = rpc_err.to_string();
    assert!(!msg.contains('\x1b'));
    assert!(!msg.contains("hijack"));
    assert!(msg.contains("FAIL"));
}

#[test]
fn cli_config_backend_and_upgrades_round_trip_json() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().to_str().unwrap();

    let set_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "config",
            "backend",
            "set",
            "zaino",
        ])
        .output()
        .unwrap();
    assert_eq!(set_out.status.code(), Some(0));
    let set_json: Value = serde_json::from_slice(&set_out.stdout).unwrap();
    assert_eq!(set_json["ok"], true);
    assert_eq!(set_json["data"]["backend"], "zaino");

    let loaded = GlobalConfig::load(tmp.path()).unwrap();
    assert_eq!(loaded.backend_mode(), Some(BackendMode::Zaino));

    let show_out = Command::cargo_bin("zecli")
        .unwrap()
        .args(["--data-dir", dir, "--json", "config", "backend", "show"])
        .output()
        .unwrap();
    assert_eq!(show_out.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_json["data"]["global"], "zaino");

    let clear_out = Command::cargo_bin("zecli")
        .unwrap()
        .args(["--data-dir", dir, "--json", "config", "backend", "clear"])
        .output()
        .unwrap();
    assert_eq!(clear_out.status.code(), Some(0));

    let upgrades_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "backend",
            "upgrades",
            "--network",
            "main",
            "--height",
            "3543405",
        ])
        .output()
        .unwrap();
    assert_eq!(upgrades_out.status.code(), Some(0));
    let up_json: Value = serde_json::from_slice(&upgrades_out.stdout).unwrap();
    assert_eq!(up_json["ok"], true);
    assert_eq!(up_json["data"]["at_height"]["active_upgrade"], "NU7");
    assert_eq!(up_json["data"]["at_height"]["default_tx_expiry_delta"], 120);
}
