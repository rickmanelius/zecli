use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;
use zecli::error::ExitCode;
use zecli::sync::tor::NetworkTransport;

#[test]
fn cli_rejects_combining_embedded_tor_with_external_proxy() {
    let output = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--json",
            "--tor",
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "balance",
        ])
        .write_stdin("")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(ExitCode::Usage.as_i32()));
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("valid JSON error");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "USAGE_ERROR");
}

#[cfg(not(feature = "embedded-tor"))]
#[tokio::test]
async fn default_build_fails_closed_when_embedded_tor_flag_is_requested() {
    let tmp = TempDir::new().unwrap();
    assert!(!NetworkTransport::embedded_tor_compiled());

    let err = NetworkTransport::from_cli(None, true, tmp.path())
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::Usage);
    assert!(err.to_string().contains("embedded-tor"));

    let output = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--json",
            "--tor",
            "balance",
        ])
        .write_stdin("")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(ExitCode::Usage.as_i32()));
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("valid JSON error");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "USAGE_ERROR");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("embedded-tor")
    );
}

#[cfg(feature = "embedded-tor")]
#[tokio::test]
async fn embedded_tor_transport_initializes_private_dirs_and_shares_circuit_manager_with_swap_client()
 {
    use zecli::swap::near_intents::NearIntentsClient;
    use zecli::sync::tor::TorTransport;

    let tmp = TempDir::new().unwrap();
    assert!(NetworkTransport::embedded_tor_compiled());

    let tor = TorTransport::create_unbootstrapped(tmp.path())
        .await
        .expect("unbootstrapped Arti TorTransport constructs cleanly");

    // Verify private Arti state/cache directories were created under data_dir/tor
    let tor_state = tmp.path().join("tor").join("state");
    let tor_cache = tmp.path().join("tor").join("cache");
    assert!(tor_state.is_dir());
    assert!(tor_cache.is_dir());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&tor_state, &tor_cache] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 on {}", dir.display());
        }
    }
    #[cfg(windows)]
    {
        use zecli::fs_security::verify_windows_owner_only_dacl;
        verify_windows_owner_only_dacl(&tor_state).unwrap();
        verify_windows_owner_only_dacl(&tor_cache).unwrap();
    }

    // Wrap single TorTransport into shared NetworkTransport used by both gRPC and Near Intents HTTP
    let shared = NetworkTransport::EmbeddedTor(tor);
    assert_eq!(shared.label(), "embedded-tor");

    let swap_client =
        NearIntentsClient::with_transport(Some("https://1click.chaindefuser.com"), &shared, None)
            .expect("NearIntentsClient accepts shared embedded Tor transport");
    assert!(swap_client.uses_embedded_tor());
}
