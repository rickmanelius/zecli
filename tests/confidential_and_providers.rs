use assert_cmd::Command;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use std::io::Cursor;
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zecli::config::{AuthMode, GlobalConfig, WalletNetwork};
use zecli::error::ExitCode;
use zecli::secret::headless::CredentialInputs;
use zecli::secret::keychain::MemoryCredentialStore;
use zecli::storage::WalletPaths;
use zecli::storage::db::open_encrypted_connection;
use zecli::storage::lock::LockKind;
use zecli::swap::confidential::{
    ConfidentialIntentsClient, resolve_confidential_session_credentials,
};
use zecli::swap::executor::{InboundSwapInput, execute_inbound_swap};
use zecli::swap::registry::{
    SwapProviderBuildOptions, SwapProviderKind, build_swap_provider, list_swap_providers,
    resolve_swap_provider_kind,
};
use zecli::sync::tor::NetworkTransport;
use zecli::wallet::address::derive_new_shielded_address;
use zecli::wallet::lifecycle::{create_wallet, open_wallet};

fn creds() -> CredentialInputs {
    CredentialInputs::new(None, false, Some("swap-v05-pass".into()), false)
}

#[test]
fn provider_registry_lists_providers_resolves_precedence_and_fails_closed_without_session() {
    let providers = list_swap_providers();
    assert_eq!(providers.len(), 2);
    assert!(
        providers
            .iter()
            .any(|p| p.id == "near-intents" && !p.requires_session_auth)
    );
    assert!(
        providers
            .iter()
            .any(|p| p.id == "near-confidential" && p.requires_session_auth)
    );

    assert_eq!(
        resolve_swap_provider_kind(None, None),
        SwapProviderKind::NearIntents
    );
    assert_eq!(
        resolve_swap_provider_kind(None, Some(SwapProviderKind::NearConfidential)),
        SwapProviderKind::NearConfidential
    );
    assert_eq!(
        resolve_swap_provider_kind(
            Some(SwapProviderKind::NearIntents),
            Some(SwapProviderKind::NearConfidential)
        ),
        SwapProviderKind::NearIntents
    );

    // Without credentials and without --fallback-to-1click, confidential mode fails closed with ExitCode::Auth
    let opts = SwapProviderBuildOptions {
        provider: SwapProviderKind::NearConfidential,
        fallback_to_1click: false,
        ..Default::default()
    };
    let err = build_swap_provider::<Cursor<&[u8]>>(&opts, &NetworkTransport::Direct, None)
        .err()
        .expect("must reject unauthenticated confidential provider");
    assert_eq!(err.exit_code(), ExitCode::Auth);

    // Plaintext remote HTTP confidential URL rejected with ExitCode::Usage
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("session.json");
    std::fs::write(
        &tok_path,
        r#"{"session_token":"tok_abc","session_id":"sess_42"}"#,
    )
    .unwrap();
    let bad_url_opts = SwapProviderBuildOptions {
        provider: SwapProviderKind::NearConfidential,
        confidential_url: Some("http://remote.example:8080".into()),
        session_token_file: Some(tok_path.clone()),
        ..Default::default()
    };
    let bad_err =
        build_swap_provider::<Cursor<&[u8]>>(&bad_url_opts, &NetworkTransport::Direct, None)
            .err()
            .expect("must reject remote plaintext confidential URL");
    assert_eq!(bad_err.exit_code(), ExitCode::Usage);

    // Credential parsing supports JSON file, plain line stdin, and rejects symlinks
    let mut stdin_mock = Cursor::new(b"stdin_secret_token\n".as_slice());
    let from_stdin = resolve_confidential_session_credentials(None, true, Some(&mut stdin_mock))
        .unwrap()
        .unwrap();
    assert_eq!(from_stdin.session_id(), None);
    assert!(format!("{from_stdin:?}").contains("[REDACTED]"));
    assert!(!format!("{from_stdin:?}").contains("stdin_secret_token"));

    let from_json =
        resolve_confidential_session_credentials::<Cursor<&[u8]>>(Some(&tok_path), false, None)
            .unwrap()
            .unwrap();
    assert_eq!(from_json.session_id(), Some("sess_42"));

    #[cfg(unix)]
    {
        let link = tmp.path().join("link.session");
        std::os::unix::fs::symlink(&tok_path, &link).unwrap();
        let sym_err =
            resolve_confidential_session_credentials::<Cursor<&[u8]>>(Some(&link), false, None)
                .unwrap_err();
        assert_eq!(sym_err.exit_code(), ExitCode::Usage);
    }
}

#[tokio::test]
async fn confidential_intents_session_flow_authenticates_quotes_and_rejects_expired_sessions() {
    let server = MockServer::start().await;
    let future_deadline = (Utc::now() + ChronoDuration::minutes(15)).to_rfc3339();

    Mock::given(method("GET"))
        .and(path("/v0/confidential/session"))
        .and(header("authorization", "Bearer conf_tok_123"))
        .and(header("x-confidential-mode", "private-shard"))
        .and(header("x-confidential-session-id", "shard-sess-7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "shard": "near-private-shard-1",
            "sessionId": "shard-sess-7",
            "expiresAt": future_deadline,
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v0/confidential/tokens"))
        .and(header("authorization", "Bearer conf_tok_123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "assetId": "nep141:zec.omft.near", "decimals": 8, "blockchain": "zec", "symbol": "ZEC" },
            { "assetId": "nep141:base-usdc.omft.near", "decimals": 6, "blockchain": "base", "symbol": "USDC" }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v0/confidential/quote"))
        .and(header("authorization", "Bearer conf_tok_123"))
        .and(body_string_contains(
            "\"executionMode\":\"CONFIDENTIAL_SHARD\"",
        ))
        .and(body_string_contains("\"sessionId\":\"shard-sess-7\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "quote": {
                "depositAddress": "0xConfDeposit111111111111111111111111111111",
                "amountIn": "25000000",
                "amountInFormatted": "25.000000",
                "amountOut": "50000000",
                "amountOutFormatted": "0.50000000",
                "deadline": future_deadline,
                "timeEstimate": 20
            }
        })))
        .mount(&server)
        .await;

    let tmp = TempDir::new().unwrap();
    let tok_file = tmp.path().join("conf.session");
    std::fs::write(
        &tok_file,
        r#"{"session_token":"conf_tok_123","session_id":"shard-sess-7"}"#,
    )
    .unwrap();

    // Verify session status endpoint
    let sess_creds =
        resolve_confidential_session_credentials::<Cursor<&[u8]>>(Some(&tok_file), false, None)
            .unwrap()
            .unwrap();
    let conf_client = ConfidentialIntentsClient::with_transport(
        Some(&server.uri()),
        &NetworkTransport::Direct,
        sess_creds,
    )
    .unwrap();
    let status = conf_client.verify_session().await.unwrap();
    assert!(status.active);
    assert_eq!(status.shard, "near-private-shard-1");
    assert_eq!(status.session_id.as_deref(), Some("shard-sess-7"));

    // Build through pluggable registry and execute inbound swap cleanly behind `dyn SwapProvider`
    let opts = SwapProviderBuildOptions {
        provider: SwapProviderKind::NearConfidential,
        confidential_url: Some(server.uri()),
        session_token_file: Some(tok_file.clone()),
        ..Default::default()
    };
    let provider =
        build_swap_provider::<Cursor<&[u8]>>(&opts, &NetworkTransport::Direct, None).unwrap();
    assert_eq!(provider.provider_name(), "near-intents-confidential");
    assert_eq!(
        provider.privacy_model(),
        "near-private-shard-confidential-session"
    );
    assert!(provider.session_authenticated());

    let store = MemoryCredentialStore::new();
    create_wallet(
        tmp.path(),
        "conf-wallet",
        WalletNetwork::Main,
        AuthMode::Vault,
        Some(2_800_000),
        None,
        &store,
        &creds(),
    )
    .unwrap();
    let mut opened = open_wallet(
        tmp.path(),
        Some("conf-wallet"),
        LockKind::Exclusive,
        &store,
        &creds(),
    )
    .unwrap();
    let recv_addr = derive_new_shielded_address(&mut opened.db).unwrap();
    let paths = WalletPaths::for_wallet(tmp.path(), "conf-wallet");
    let conn = open_encrypted_connection(&paths.db_path, opened.secrets.db_key()).unwrap();

    let res = execute_inbound_swap(
        provider.as_ref(),
        &conn,
        &InboundSwapInput {
            wallet_name: "conf-wallet".into(),
            network: WalletNetwork::Main,
            allow_non_mainnet_mock: provider.is_custom_mock_url(),
            from_asset: "base:USDC".into(),
            refund_address: "0xRefund000000000000000000000000000000000001".into(),
            amount_in: Some("25".into()),
            amount_zec: None,
            slippage_bps: 100,
            min_expiry_secs: 180,
            dry_run: true,
            wait: false,
            wait_timeout_secs: 0,
            poll_interval: Duration::from_millis(10),
            receiving_address: recv_addr,
        },
    )
    .await
    .unwrap();
    assert_eq!(res.provider, "near-intents-confidential");
    assert_eq!(res.privacy_model, "near-private-shard-confidential-session");
    assert_eq!(res.expected_amount_out_zatoshis, 50_000_000);

    // HTTP 401 on confidential endpoint maps deterministically to ExitCode::Auth
    let auth_fail_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/confidential/session"))
        .respond_with(
            ResponseTemplate::new(401).set_body_string("session expired \x1b[31m!\x1b[0m"),
        )
        .mount(&auth_fail_server)
        .await;
    let expired_creds =
        resolve_confidential_session_credentials::<Cursor<&[u8]>>(Some(&tok_file), false, None)
            .unwrap()
            .unwrap();
    let expired_client = ConfidentialIntentsClient::with_transport(
        Some(&auth_fail_server.uri()),
        &NetworkTransport::Direct,
        expired_creds,
    )
    .unwrap();
    let auth_err = expired_client.verify_session().await.unwrap_err();
    assert_eq!(auth_err.exit_code(), ExitCode::Auth);
    assert!(!auth_err.to_string().contains('\x1b'));
}

#[tokio::test]
async fn confidential_opt_in_fallback_uses_public_1click_only_when_explicitly_enabled() {
    let down_conf = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/confidential/tokens"))
        .respond_with(ResponseTemplate::new(503).set_body_string("private shard maintenance"))
        .mount(&down_conf)
        .await;

    let healthy_1click = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/tokens"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "assetId": "nep141:zec.omft.near", "decimals": 8, "blockchain": "zec", "symbol": "ZEC" }
        ])))
        .mount(&healthy_1click)
        .await;

    let tmp = TempDir::new().unwrap();
    let tok_file = tmp.path().join("tok.txt");
    std::fs::write(&tok_file, "tok_live\n").unwrap();

    // Default (fallback_to_1click = false): MUST fail closed without touching public 1Click
    let strict_opts = SwapProviderBuildOptions {
        provider: SwapProviderKind::NearConfidential,
        confidential_url: Some(down_conf.uri()),
        one_click_url: Some(healthy_1click.uri()),
        session_token_file: Some(tok_file.clone()),
        fallback_to_1click: false,
        ..Default::default()
    };
    let strict =
        build_swap_provider::<Cursor<&[u8]>>(&strict_opts, &NetworkTransport::Direct, None)
            .unwrap();
    assert_eq!(
        strict.list_tokens().await.unwrap_err().exit_code(),
        ExitCode::Network
    );

    // Explicit opt-in (fallback_to_1click = true): falls back cleanly to public 1Click on 503 outage
    let fb_opts = SwapProviderBuildOptions {
        provider: SwapProviderKind::NearConfidential,
        confidential_url: Some(down_conf.uri()),
        one_click_url: Some(healthy_1click.uri()),
        session_token_file: Some(tok_file),
        fallback_to_1click: true,
        ..Default::default()
    };
    let fb =
        build_swap_provider::<Cursor<&[u8]>>(&fb_opts, &NetworkTransport::Direct, None).unwrap();
    assert_eq!(
        fb.provider_name(),
        "near-intents-confidential+1click-fallback"
    );
    let tokens = fb.list_tokens().await.unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].symbol, "ZEC");
}

#[test]
fn cli_swap_providers_and_config_swap_round_trip_json() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().to_str().unwrap();

    let list_out = Command::cargo_bin("zecli")
        .unwrap()
        .args(["--data-dir", dir, "--json", "swap", "providers"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["ok"], true);
    assert_eq!(list_json["data"]["default_provider"], "near-intents");
    assert_eq!(list_json["data"]["providers"].as_array().unwrap().len(), 2);

    let set_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "config",
            "swap",
            "set",
            "near-confidential",
        ])
        .output()
        .unwrap();
    assert_eq!(set_out.status.code(), Some(0));
    let loaded = GlobalConfig::load(tmp.path()).unwrap();
    assert_eq!(
        loaded.swap_provider(),
        Some(SwapProviderKind::NearConfidential)
    );

    let show_out = Command::cargo_bin("zecli")
        .unwrap()
        .args(["--data-dir", dir, "--json", "config", "swap", "show"])
        .output()
        .unwrap();
    assert_eq!(show_out.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_json["data"]["global"], "near-confidential");

    let clear_out = Command::cargo_bin("zecli")
        .unwrap()
        .args(["--data-dir", dir, "--json", "config", "swap", "clear"])
        .output()
        .unwrap();
    assert_eq!(clear_out.status.code(), Some(0));
    assert_eq!(
        GlobalConfig::load(tmp.path()).unwrap().swap_provider(),
        None
    );
}
