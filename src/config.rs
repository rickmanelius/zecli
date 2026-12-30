use crate::error::{Result, ZecliError};
use crate::fs_security::{ensure_private_dir, reject_if_symlink, write_private_file_atomic};
use crate::storage::lock::{LockKind, WalletLock};
use crate::swap::registry::SwapProviderKind;
use crate::sync::backend::BackendMode;
use crate::sync::zebra::{DEFAULT_LOCAL_ZEBRA_MAINNET_RPC, DEFAULT_LOCAL_ZEBRA_TESTNET_RPC};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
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

    pub fn default_zebra_rpc_url(self) -> Option<&'static str> {
        match self {
            WalletNetwork::Main => Some(DEFAULT_LOCAL_ZEBRA_MAINNET_RPC),
            WalletNetwork::Test => Some(DEFAULT_LOCAL_ZEBRA_TESTNET_RPC),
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

/// Validate and deduplicate an ordered list of lightwalletd endpoints for a network.
pub fn validate_lwd_endpoint_list<S: AsRef<str>>(
    endpoints: &[S],
    network: WalletNetwork,
) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(endpoints.len());
    for raw in endpoints {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            continue;
        }
        let validated = validate_lwd_url(trimmed, network)?.to_string();
        if !normalized.iter().any(|existing| existing == &validated) {
            normalized.push(validated);
        }
    }
    Ok(normalized)
}

/// Resolve the ordered lightwalletd endpoint list according to strict explicit precedence:
/// 1. Explicit CLI `--lwd` / `--lwd-fallback` flags (if any supplied)
/// 2. Per-wallet configured endpoints (`lwd_url` + `lwd_fallbacks`)
/// 3. Global `<data_dir>/config.json` endpoints for `network`
/// 4. Built-in default endpoint for `network`
pub fn resolve_lwd_endpoints(
    cli_lwd: Option<&str>,
    cli_fallbacks: &[String],
    wallet_endpoints: &[String],
    global_endpoints: &[String],
    network: WalletNetwork,
) -> Result<Vec<String>> {
    let mut raw: Vec<String> = Vec::new();
    if let Some(primary) = cli_lwd {
        raw.push(primary.to_string());
    }
    raw.extend(cli_fallbacks.iter().cloned());

    if raw.is_empty() && !wallet_endpoints.is_empty() {
        raw.extend(wallet_endpoints.iter().cloned());
    }
    if raw.is_empty() && !global_endpoints.is_empty() {
        raw.extend(global_endpoints.iter().cloned());
    }
    if raw.is_empty() {
        let default = network.default_lwd_url().ok_or_else(|| {
            ZecliError::Usage(format!(
                "no default lightwalletd URL for {}; pass --lwd <url> or configure endpoints with `zecli config lwd set`",
                network.as_str()
            ))
        })?;
        raw.push(default.to_string());
    }

    let validated = validate_lwd_endpoint_list(&raw, network)?;
    if validated.is_empty() {
        return Err(ZecliError::Usage(format!(
            "no valid lightwalletd endpoints configured for {}",
            network.as_str()
        )));
    }
    Ok(validated)
}

/// Resolve effective backend mode with explicit precedence:
/// 1. CLI `--backend` / `ZECLI_BACKEND`
/// 2. Per-wallet configured backend
/// 3. Global `<data_dir>/config.json` backend
/// 4. Default `BackendMode::Auto`
pub fn resolve_backend_mode(
    cli_backend: Option<BackendMode>,
    wallet_backend: Option<BackendMode>,
    global_backend: Option<BackendMode>,
) -> BackendMode {
    cli_backend
        .or(wallet_backend)
        .or(global_backend)
        .unwrap_or(BackendMode::Auto)
}

/// Non-secret global zecli configuration stored in `<data_dir>/config.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalConfig {
    pub version: u8,
    #[serde(default)]
    pub lwd_endpoints: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_provider: Option<SwapProviderKind>,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            version: 1,
            lwd_endpoints: BTreeMap::new(),
            backend: None,
            swap_provider: None,
        }
    }
}

impl GlobalConfig {
    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }

    fn lock_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json.lock")
    }

    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = Self::config_path(data_dir);
        reject_if_symlink(&path)?;
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read(&path).map_err(|e| {
            ZecliError::Storage(format!(
                "failed to read global config '{}': {e}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|e| ZecliError::Storage(format!("corrupted global config: {e}")))
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        ensure_private_dir(data_dir)?;
        let path = Self::config_path(data_dir);
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| ZecliError::Storage(format!("failed to serialize global config: {e}")))?;
        write_private_file_atomic(&path, &bytes)
    }

    pub fn with_exclusive_lock<F, T>(data_dir: &Path, f: F) -> Result<T>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        ensure_private_dir(data_dir)?;
        let _lock = WalletLock::acquire(
            &Self::lock_path(data_dir),
            LockKind::Exclusive,
            Duration::from_secs(5),
        )?;
        let mut cfg = Self::load(data_dir)?;
        let result = f(&mut cfg)?;
        cfg.save(data_dir)?;
        Ok(result)
    }

    pub fn endpoints_for(&self, network: WalletNetwork) -> Vec<String> {
        self.lwd_endpoints
            .get(network.as_str())
            .cloned()
            .unwrap_or_default()
    }

    pub fn set_endpoints<S: AsRef<str>>(
        &mut self,
        network: WalletNetwork,
        endpoints: &[S],
    ) -> Result<Vec<String>> {
        let validated = validate_lwd_endpoint_list(endpoints, network)?;
        if validated.is_empty() {
            return Err(ZecliError::Usage(
                "provide at least one valid lightwalletd endpoint URL".into(),
            ));
        }
        self.lwd_endpoints
            .insert(network.as_str().to_string(), validated.clone());
        Ok(validated)
    }

    pub fn clear_endpoints(&mut self, network: WalletNetwork) {
        self.lwd_endpoints.remove(network.as_str());
    }

    pub fn backend_mode(&self) -> Option<BackendMode> {
        self.backend
    }

    pub fn set_backend(&mut self, mode: BackendMode) {
        self.backend = Some(mode);
    }

    pub fn clear_backend(&mut self) {
        self.backend = None;
    }

    pub fn swap_provider(&self) -> Option<SwapProviderKind> {
        self.swap_provider
    }

    pub fn set_swap_provider(&mut self, provider: SwapProviderKind) {
        self.swap_provider = Some(provider);
    }

    pub fn clear_swap_provider(&mut self) {
        self.swap_provider = None;
    }
}
