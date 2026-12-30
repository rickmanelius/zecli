use assert_cmd::Command;
use clap::Parser;
use serde_json::Value;
use zecli::cli::Cli;
use zecli::config::{WalletNetwork, validate_lwd_url, validate_proxy_url, validate_wallet_name};
use zecli::error::{ExitCode, ZecliError};
use zecli::output::{
    format_zatoshis, parse_zec_to_zatoshis, render_json_error, render_json_success,
};
use zecli::sanitize::sanitize_untrusted_text;

#[test]
fn parses_all_primary_subcommands_with_json_flag() {
    let valid_invocations: &[&[&str]] = &[
        &[
            "zecli",
            "--json",
            "wallet",
            "create",
            "petty",
            "--network",
            "main",
        ],
        &[
            "zecli",
            "--json",
            "wallet",
            "import",
            "petty",
            "--phrase-stdin",
        ],
        &[
            "zecli",
            "--json",
            "wallet",
            "import-ufvk",
            "auditor",
            "--ufvk-stdin",
        ],
        &[
            "zecli",
            "--json",
            "wallet",
            "import-ufvk",
            "auditor",
            "--ufvk-file",
            "/tmp/auditor.ufvk",
        ],
        &["zecli", "--json", "wallet", "list"],
        &["zecli", "--json", "wallet", "default", "petty"],
        &["zecli", "--json", "wallet", "rename", "petty", "agent-ops"],
        &["zecli", "--json", "wallet", "delete", "petty", "--yes"],
        &["zecli", "--json", "wallet", "recovery", "--reveal"],
        &["zecli", "--json", "sync", "--all"],
        &["zecli", "--json", "status"],
        &["zecli", "--json", "balance"],
        &["zecli", "--json", "address", "--new"],
        &["zecli", "--json", "address", "--parse", "t1abc"],
        &["zecli", "--json", "send", "u1dest", "0.05", "--dry-run"],
        &[
            "zecli",
            "--json",
            "send",
            "u1dest",
            "--max-amount",
            "--dry-run",
        ],
        &["zecli", "--json", "shield", "--dry-run"],
        &["zecli", "--json", "history", "--limit", "10"],
        &["zecli", "--json", "tx", "0000"],
        &["zecli", "--json", "policy", "show"],
        &[
            "zecli",
            "--json",
            "policy",
            "set",
            "--max-tx-zec",
            "0.25",
            "--max-24h-zec",
            "0.50",
        ],
        &["zecli", "--json", "policy", "clear"],
        &["zecli", "--json", "config", "lwd", "show"],
        &[
            "zecli",
            "--json",
            "config",
            "lwd",
            "set",
            "--network",
            "main",
            "https://zec.rocks:443",
            "https://na.zec.rocks:443",
        ],
        &[
            "zecli",
            "--json",
            "config",
            "lwd",
            "clear",
            "--network",
            "main",
        ],
        &["zecli", "--json", "config", "backend", "show"],
        &["zecli", "--json", "config", "backend", "set", "zaino"],
        &["zecli", "--json", "config", "backend", "clear"],
        &["zecli", "--json", "config", "swap", "show"],
        &[
            "zecli",
            "--json",
            "config",
            "swap",
            "set",
            "near-confidential",
        ],
        &["zecli", "--json", "config", "swap", "clear"],
        &["zecli", "--json", "swap", "providers"],
        &[
            "zecli",
            "--json",
            "swap",
            "session-status",
            "--session-token-file",
            "/tmp/conf.session",
        ],
        &[
            "zecli",
            "--json",
            "swap",
            "tokens",
            "--provider",
            "near-confidential",
            "--session-token-file",
            "/tmp/conf.session",
            "--fallback-to-1click",
        ],
        &[
            "zecli",
            "--json",
            "--backend",
            "zaino",
            "backend",
            "probe",
            "--network",
            "main",
            "--endpoint",
            "https://zaino.example:443",
        ],
        &[
            "zecli",
            "--json",
            "--backend",
            "zebra",
            "backend",
            "probe",
            "--network",
            "main",
            "--endpoint",
            "http://127.0.0.1:8232",
        ],
        &[
            "zecli",
            "--json",
            "backend",
            "upgrades",
            "--network",
            "main",
            "--height",
            "3543405",
        ],
        &[
            "zecli",
            "--json",
            "envelope",
            "create",
            "child-1",
            "--parent",
            "treasury",
            "--max-tx-zec",
            "0.10",
            "--dry-run",
        ],
        &[
            "zecli", "--json", "envelope", "list", "--parent", "treasury",
        ],
        &[
            "zecli",
            "--json",
            "envelope",
            "sweep",
            "child-1",
            "--dry-run",
        ],
        &["zecli", "--json", "envelope", "retire", "child-1", "--yes"],
        &[
            "zecli",
            "--json",
            "pczt",
            "create",
            "u1dest",
            "0.05",
            "--out",
            "/tmp/tx.pczt",
            "--signer-out",
            "/tmp/signer.pczt",
            "--signer-view",
            "compact",
        ],
        &["zecli", "--json", "pczt", "inspect", "/tmp/tx.pczt"],
        &[
            "zecli",
            "--json",
            "pczt",
            "prove",
            "/tmp/tx.pczt",
            "--out",
            "/tmp/proved.pczt",
        ],
        &[
            "zecli",
            "--json",
            "pczt",
            "sign",
            "/tmp/signer.pczt",
            "--out",
            "/tmp/signed.pczt",
            "--prove",
        ],
        &[
            "zecli",
            "--json",
            "pczt",
            "combine",
            "/tmp/proved.pczt",
            "/tmp/signed.pczt",
            "--out",
            "/tmp/final.pczt",
        ],
        &[
            "zecli",
            "--json",
            "pczt",
            "broadcast",
            "/tmp/final.pczt",
            "--dry-run",
        ],
        &[
            "zecli",
            "--json",
            "--lwd",
            "https://zec.rocks:443",
            "--lwd-fallback",
            "https://na.zec.rocks:443",
            "--tor",
            "sync",
        ],
        &[
            "zecli", "--json", "swap", "tokens", "--chain", "base", "--symbol", "USDC",
        ],
        &[
            "zecli",
            "--json",
            "swap",
            "quote",
            "--to-asset",
            "base:USDC",
            "--to",
            "0xabc",
            "--amount-out",
            "10",
        ],
        &[
            "zecli",
            "--json",
            "swap",
            "quote",
            "--from-asset",
            "base:USDC",
            "--refund-to",
            "0xabc",
            "--amount-in",
            "25",
        ],
        &[
            "zecli",
            "--json",
            "swap",
            "receive",
            "--from-asset",
            "base:USDC",
            "--refund-to",
            "0xabc",
            "--amount-in",
            "25",
            "--dry-run",
        ],
        &[
            "zecli",
            "--json",
            "swap",
            "send",
            "--to-asset",
            "base:USDC",
            "--to",
            "0xabc",
            "--amount-out",
            "10",
            "--max-zec",
            "0.5",
            "--dry-run",
        ],
        &["zecli", "--json", "swap", "status", "t1deposit"],
    ];

    for args in valid_invocations {
        let parsed = Cli::try_parse_from(args.iter().copied());
        assert!(
            parsed.is_ok(),
            "expected args {:?} to parse cleanly, got {:?}",
            args,
            parsed.err()
        );
    }
}

#[test]
fn rejects_literal_password_flag_with_exit_code_2_and_valid_json() {
    let mut cmd = Command::cargo_bin("zecli").expect("binary builds");
    let output = cmd
        .args(["--json", "--password", "supersecret", "balance"])
        .write_stdin("")
        .output()
        .expect("runs binary");

    assert_eq!(output.status.code(), Some(ExitCode::Usage.as_i32()));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed: Value = serde_json::from_str(stdout.trim()).expect("stdout must be valid JSON");
    assert_eq!(parsed["schema_version"], "1");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "USAGE_ERROR");
    assert_eq!(parsed["error"]["exit_code"], 2);
}

#[test]
fn maps_error_variants_to_deterministic_exit_codes_and_json_envelopes() {
    let cases = [
        (
            ZecliError::Usage("bad arg".into()),
            ExitCode::Usage,
            "USAGE_ERROR",
        ),
        (
            ZecliError::Auth("wrong key".into()),
            ExitCode::Auth,
            "AUTH_ERROR",
        ),
        (
            ZecliError::Policy {
                rule: "max_tx_zec".into(),
                limit: "0.25000000".into(),
                attempted: "0.30000000".into(),
            },
            ExitCode::Policy,
            "POLICY_REJECTED",
        ),
        (
            ZecliError::Network("timeout".into()),
            ExitCode::Network,
            "NETWORK_ERROR",
        ),
        (
            ZecliError::Lock("busy".into()),
            ExitCode::Lock,
            "LOCK_CONTENTION",
        ),
    ];

    for (err, expected_exit, expected_code) in cases {
        assert_eq!(err.exit_code(), expected_exit);
        let raw = render_json_error(&err);
        let v: Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(v["schema_version"], "1");
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], expected_code);
        assert_eq!(v["error"]["exit_code"], expected_exit.as_i32());
    }

    let ok_raw = render_json_success(serde_json::json!({"balance_zat": 100}));
    let ok_v: Value = serde_json::from_str(&ok_raw).expect("valid success json");
    assert_eq!(ok_v["schema_version"], "1");
    assert_eq!(ok_v["ok"], true);
    assert_eq!(ok_v["data"]["balance_zat"], 100);
}

#[test]
fn sanitizes_ansi_csi_osc_and_control_sequences() {
    let hostile = "server failed: \x1b[31mRED\x1b[0m \x1b]0;pwned title\x07 \x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\ \x00\x08\u{202E}ok\nline2";
    let clean = sanitize_untrusted_text(hostile);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\x07'));
    assert!(!clean.contains('\x00'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains("pwned title"));
    assert!(clean.contains("RED"));
    assert!(clean.contains("click"));
    assert!(clean.contains("ok line2"));

    // Regression: ESC followed by multi-byte UTF-8 must never panic on char boundary slice
    let utf8_esc = "prefix \x1b\u{00e9} \x1b\u{1F600} suffix";
    let clean_utf8 = sanitize_untrusted_text(utf8_esc);
    assert!(!clean_utf8.contains('\x1b'));
    assert!(clean_utf8.contains("prefix"));
    assert!(clean_utf8.contains("suffix"));
}

#[test]
fn parses_and_formats_exact_integer_zatoshis() {
    assert_eq!(format_zatoshis(0), "0.00000000");
    assert_eq!(format_zatoshis(1), "0.00000001");
    assert_eq!(format_zatoshis(100_000_000), "1.00000000");
    assert_eq!(format_zatoshis(123_456_789), "1.23456789");

    assert_eq!(parse_zec_to_zatoshis("0").unwrap(), 0);
    assert_eq!(parse_zec_to_zatoshis("1").unwrap(), 100_000_000);
    assert_eq!(parse_zec_to_zatoshis("0.00000001").unwrap(), 1);
    assert_eq!(parse_zec_to_zatoshis("0.25").unwrap(), 25_000_000);
    assert_eq!(parse_zec_to_zatoshis("12.34567890").unwrap(), 1_234_567_890);

    assert!(parse_zec_to_zatoshis("").is_err());
    assert!(parse_zec_to_zatoshis("-0.1").is_err());
    assert!(parse_zec_to_zatoshis("+0.1").is_err());
    assert!(parse_zec_to_zatoshis("0.000000001").is_err());
    assert!(parse_zec_to_zatoshis("1.2.3").is_err());
    assert!(parse_zec_to_zatoshis("999999999999999999999").is_err());
}

#[test]
fn validates_lwd_proxy_and_wallet_name_rules() {
    assert!(validate_lwd_url("https://zec.rocks:443", WalletNetwork::Main).is_ok());
    assert!(validate_lwd_url("http://zec.rocks:443", WalletNetwork::Main).is_err());
    assert!(validate_lwd_url("http://127.0.0.1:9067", WalletNetwork::Main).is_err());
    assert!(validate_lwd_url("http://127.0.0.1:9067", WalletNetwork::Test).is_err());
    assert!(validate_lwd_url("http://127.0.0.1:9067", WalletNetwork::Regtest).is_ok());
    assert!(validate_lwd_url("http://localhost:9067", WalletNetwork::Regtest).is_ok());
    assert!(validate_lwd_url("http://192.168.1.5:9067", WalletNetwork::Regtest).is_err());

    assert!(validate_proxy_url("socks5h://127.0.0.1:9050").is_ok());
    assert!(validate_proxy_url("socks5://127.0.0.1:9050").is_err());
    assert!(validate_proxy_url("http://127.0.0.1:8080").is_err());

    assert!(validate_wallet_name("petty-cash_1").is_ok());
    assert!(validate_wallet_name("../escape").is_err());
    assert!(validate_wallet_name("-leading-dash").is_err());
    assert!(validate_wallet_name("").is_err());
}

#[test]
fn non_tty_json_invocation_never_hangs_and_emits_pure_single_document_json() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut cmd = Command::cargo_bin("zecli").expect("binary builds");
    let output = cmd
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--json",
            "balance",
        ])
        .write_stdin("")
        .output()
        .expect("runs binary");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(
        !stdout.contains('\x1b'),
        "stdout must never contain ANSI codes"
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout under --json must be a single JSON document"
    );
    let parsed: Value = serde_json::from_str(lines[0]).expect("valid JSON");
    assert_eq!(parsed["schema_version"], "1");
}

#[test]
fn readme_and_agents_md_state_petty_cash_100_dollar_warning() {
    let readme = std::fs::read_to_string("README.md").expect("README.md exists");
    let agents = std::fs::read_to_string("AGENTS.md").expect("AGENTS.md exists");
    assert!(readme.contains("$100") && readme.to_lowercase().contains("petty-cash"));
    assert!(agents.contains("$100") && agents.to_lowercase().contains("petty-cash"));
}

#[test]
fn cli_config_lwd_set_show_clear_round_trips_json() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().to_str().unwrap();

    let set_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "config",
            "lwd",
            "set",
            "--network",
            "main",
            "https://zec.rocks:443",
            "https://na.zec.rocks:443",
        ])
        .output()
        .unwrap();
    assert_eq!(set_out.status.code(), Some(0));
    let set_json: Value = serde_json::from_slice(&set_out.stdout).unwrap();
    assert_eq!(set_json["ok"], true);
    assert_eq!(set_json["data"]["scope"], "global");
    assert_eq!(set_json["data"]["endpoints"].as_array().unwrap().len(), 2);

    let show_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "config",
            "lwd",
            "show",
            "--network",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(show_out.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_json["ok"], true);
    assert_eq!(show_json["data"]["global"]["main"][0], "https://zec.rocks/");
    assert_eq!(
        show_json["data"]["global"]["main"][1],
        "https://na.zec.rocks/"
    );

    let clear_out = Command::cargo_bin("zecli")
        .unwrap()
        .args([
            "--data-dir",
            dir,
            "--json",
            "config",
            "lwd",
            "clear",
            "--network",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(clear_out.status.code(), Some(0));
    let clear_json: Value = serde_json::from_slice(&clear_out.stdout).unwrap();
    assert_eq!(clear_json["ok"], true);
    assert_eq!(clear_json["data"]["cleared"], true);
}
