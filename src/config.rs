use crate::error::{Result, ZecliError};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use url::Url;

pub const DEFAULT_MAINNET_LWD: &str = "https://zec.rocks:443";
pub const DEFAULT_TESTNET_LWD: &str = "https://testnet.zec.rocks:443";
pub const DEFAULT_NEAR_INTENTS_URL: &str = "https://1click.chaindefuser.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum WalletNetwork {
    Main,
    Test,
    Regtest,
}

impl WalletNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            WalletNetwork::Main => "main",
            WalletNetwork::Test => "test",
            WalletNetwork::Regtest => "regtest",
        }
    }

    pub fn unit_symbol(self) -> &'static str {
        match self {
            WalletNetwork::Main => "ZEC",
            WalletNetwork::Test | WalletNetwork::Regtest => "TAZ",
        }
    }

    pub fn default_lwd_url(self) -> Option<&'static str> {
        match self {
            WalletNetwork::Main => Some(DEFAULT_MAINNET_LWD),
            WalletNetwork::Test => Some(DEFAULT_TESTNET_LWD),
            WalletNetwork::Regtest => None,
        }
    }

    pub fn expected_chain_name(self) -> &'static str {
        match self {
            WalletNetwork::Main => "main",
            WalletNetwork::Test => "test",
            WalletNetwork::Regtest => "regtest",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    Keychain,
    Vault,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Keychain => "keychain",
            AuthMode::Vault => "vault",
        }
    }
}

/// Resolve the default cross-platform data directory for zecli.
pub fn resolve_data_dir(override_dir: Option<&PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = override_dir {
        return Ok(dir.clone());
    }
    if let Ok(env_dir) = std::env::var("ZECLI_DATA_DIR")
        && !env_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(env_dir));
    }
    let base = dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .ok_or_else(|| {
            ZecliError::Storage(
                "could not resolve platform data directory; pass --data-dir or set ZECLI_DATA_DIR"
                    .into(),
            )
        })?;
    Ok(base.join("zecli"))
}

/// Enforce TLS on mainnet and testnet; restrict plaintext http:// strictly to regtest loopback.
pub fn validate_lwd_url(raw: &str, network: WalletNetwork) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|e| ZecliError::Usage(format!("invalid lightwalletd URL '{raw}': {e}")))?;
    match url.scheme() {
        "https" => {
            if url.host_str().is_none() {
                return Err(ZecliError::Usage(format!(
                    "lightwalletd URL '{raw}' is missing a host"
                )));
            }
            Ok(url)
        }
        "http" => {
            if network != WalletNetwork::Regtest {
                return Err(ZecliError::Usage(format!(
                    "plaintext http:// lightwalletd endpoints are forbidden on {}; use https://",
                    network.as_str()
                )));
            }
            let host = url.host_str().unwrap_or("");
            if !is_loopback_host(host) {
                return Err(ZecliError::Usage(format!(
                    "plaintext http:// on regtest is restricted to loopback hosts (localhost, 127.0.0.1, ::1), got '{host}'"
                )));
            }
            Ok(url)
        }
        other => Err(ZecliError::Usage(format!(
            "unsupported lightwalletd URL scheme '{other}'; expected https://"
        ))),
    }
}

/// Validate an optional SOCKS5h/Tor proxy URL (strictly requiring socks5h:// to prevent local DNS leaks).
pub fn validate_proxy_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|e| ZecliError::Usage(format!("invalid proxy URL '{raw}': {e}")))?;
    match url.scheme() {
        "socks5h" => {
            if url.host_str().is_none() || url.port().is_none() {
                return Err(ZecliError::Usage(format!(
                    "proxy URL '{raw}' must include host and port (example: socks5h://127.0.0.1:9050)"
                )));
            }
            Ok(url)
        }
        "socks5" => Err(ZecliError::Usage(format!(
            "use socks5h:// instead of socks5:// for '{raw}' so DNS resolves through the proxy without leaking locally"
        ))),
        other => Err(ZecliError::Usage(format!(
            "unsupported proxy scheme '{other}'; expected socks5h://"
        ))),
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    matches!(stripped, "localhost" | "127.0.0.1" | "::1")
}

pub fn validate_wallet_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(ZecliError::Usage(
            "wallet name must be 1 to 64 characters long".into(),
        ));
    }
    if name.starts_with('.') || name.starts_with('-') {
        return Err(ZecliError::Usage(
            "wallet name cannot start with '.' or '-'".into(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ZecliError::Usage(
            "wallet name may contain only ASCII letters, digits, '-' and '_'".into(),
        ));
    }
    Ok(())
}
