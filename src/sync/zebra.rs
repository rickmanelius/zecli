use crate::config::{WalletNetwork, is_loopback_host, validate_proxy_url};
use crate::error::{Result, ZecliError};
use crate::fs_security::reject_if_symlink;
use crate::sanitize::sanitize_untrusted_text;
use crate::storage::db::NetworkParams;
use crate::sync::backend::{
    BackendCapabilities, BackendDescriptor, BackendMode, FullNodeKind, IndexerKind,
    enforce_backend_mode, network_upgrade_info, parse_consensus_branch_id,
};
use crate::sync::enhance::verify_fetched_transaction;
use crate::sync::scanner::validate_wire_height;
use crate::sync::tor::{NetworkTransport, TorTransport};
use base64::Engine;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use url::Url;
use zcash_client_backend::proto::service::TreeState;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::TxId;
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zeroize::Zeroizing;

pub const DEFAULT_LOCAL_ZEBRA_MAINNET_RPC: &str = "http://127.0.0.1:8232";
pub const DEFAULT_LOCAL_ZEBRA_TESTNET_RPC: &str = "http://127.0.0.1:18232";
pub const ENV_ZEBRA_RPC_COOKIE_FILE: &str = "ZECLI_ZEBRA_RPC_COOKIE_FILE";

/// Validate a Zebra JSON-RPC URL: `https://` is accepted for any host; plaintext `http://` is
/// strictly restricted to loopback (`localhost`, `127.0.0.1`, `::1`) so local self-hosted `zebrad`
/// nodes work without exposing remote plaintext traffic.
pub fn validate_zebra_rpc_url(raw: &str, _network: WalletNetwork) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|e| ZecliError::Usage(format!("invalid Zebra RPC URL '{raw}': {e}")))?;
    match url.scheme() {
        "https" => {
            if url.host_str().is_none() {
                return Err(ZecliError::Usage(format!(
                    "Zebra RPC URL '{raw}' is missing a host"
                )));
            }
            Ok(url)
        }
        "http" => {
            let host = url.host_str().unwrap_or("");
            if !is_loopback_host(host) {
                return Err(ZecliError::Usage(format!(
                    "plaintext http:// Zebra RPC is restricted to loopback hosts (localhost, 127.0.0.1, ::1), got '{host}'; use https:// for remote endpoints"
                )));
            }
            Ok(url)
        }
        other => Err(ZecliError::Usage(format!(
            "unsupported Zebra RPC URL scheme '{other}'; expected https:// or loopback http://"
        ))),
    }
}

/// Read an optional Zebra RPC cookie file (`user:password`) while rejecting symlinks.
pub fn read_rpc_cookie_file(path: &Path) -> Result<Zeroizing<String>> {
    reject_if_symlink(path)?;
    let raw = std::fs::read_to_string(path).map_err(|e| {
        ZecliError::Auth(format!(
            "failed to read Zebra RPC cookie file '{}': {e}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.contains(':') {
        return Err(ZecliError::Auth(format!(
            "Zebra RPC cookie file '{}' must contain a non-empty 'user:password' line",
            path.display()
        )));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[derive(Clone)]
pub struct ZebraRpcClient {
    url: Url,
    http: Option<reqwest::Client>,
    tor: Option<TorTransport>,
    basic_auth_header: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ZebraRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZebraRpcClient")
            .field("url", &self.url.as_str())
            .field("uses_embedded_tor", &self.tor.is_some())
            .field("has_auth", &self.basic_auth_header.is_some())
            .finish()
    }
}

#[derive(Debug, Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: &'static str,
    method: &'a str,
    params: Value,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
struct ZebraConsensusInfo {
    chaintip: String,
    #[serde(default)]
    #[allow(dead_code)]
    nextblock: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ZebraUpgradeEntry {
    name: String,
    #[serde(default)]
    activationheight: u64,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Deserialize)]
struct ZebraBlockchainInfo {
    chain: String,
    blocks: u64,
    #[serde(default)]
    estimatedheight: u64,
    consensus: ZebraConsensusInfo,
    #[serde(default)]
    upgrades: BTreeMap<String, ZebraUpgradeEntry>,
}

#[derive(Debug, Deserialize)]
struct ZebraGetInfo {
    #[serde(default)]
    subversion: String,
    #[serde(default)]
    build: String,
}

#[derive(Debug, Deserialize)]
struct ZebraTreeStateTrees {
    #[serde(default)]
    sapling: Option<ZebraTreeCommitment>,
    #[serde(default)]
    orchard: Option<ZebraTreeCommitment>,
    #[serde(default)]
    ironwood: Option<ZebraTreeCommitment>,
}

#[derive(Debug, Deserialize)]
struct ZebraTreeCommitment {
    #[serde(default)]
    commitments: ZebraTreeFinalState,
}

#[derive(Debug, Default, Deserialize)]
struct ZebraTreeFinalState {
    #[serde(rename = "finalState", default)]
    final_state: String,
}

#[derive(Debug, Deserialize)]
struct ZebraTreeStateResponse {
    #[serde(default)]
    network: String,
    height: u64,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    time: u32,
    #[serde(default)]
    sapling: Option<ZebraTreeCommitment>,
    #[serde(default)]
    orchard: Option<ZebraTreeCommitment>,
    #[serde(default)]
    ironwood: Option<ZebraTreeCommitment>,
    #[serde(default)]
    trees: Option<ZebraTreeStateTrees>,
}

impl ZebraRpcClient {
    pub fn with_transport(
        raw_url: &str,
        network: WalletNetwork,
        transport: &NetworkTransport,
        cookie_file: Option<&Path>,
    ) -> Result<Self> {
        let url = validate_zebra_rpc_url(raw_url, network)?;
        let resolved_cookie = match cookie_file {
            Some(p) => Some(read_rpc_cookie_file(p)?),
            None => match std::env::var(ENV_ZEBRA_RPC_COOKIE_FILE) {
                Ok(val) if !val.trim().is_empty() => Some(read_rpc_cookie_file(Path::new(&val))?),
                _ => None,
            },
        };
        let basic_auth_header = resolved_cookie.map(|cred| {
            let encoded = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
            Zeroizing::new(format!("Basic {encoded}"))
        });

        match transport {
            NetworkTransport::EmbeddedTor(tor) => Ok(Self {
                url,
                http: None,
                tor: Some(tor.clone()),
                basic_auth_header,
            }),
            NetworkTransport::Direct | NetworkTransport::Socks5h(_) => {
                let mut builder = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(45))
                    .https_only(url.scheme() == "https");

                if let NetworkTransport::Socks5h(proxy_raw) = transport {
                    let proxy_url = validate_proxy_url(proxy_raw)?;
                    let reqwest_proxy = reqwest::Proxy::all(proxy_url.as_str()).map_err(|e| {
                        ZecliError::Network(format!("failed to configure Zebra RPC proxy: {e}"))
                    })?;
                    builder = builder.proxy(reqwest_proxy);
                }

                let http = builder.build().map_err(|e| {
                    ZecliError::Network(format!("failed to build Zebra RPC HTTP client: {e}"))
                })?;
                Ok(Self {
                    url,
                    http: Some(http),
                    tor: None,
                    basic_auth_header,
                })
            }
        }
    }

    pub fn endpoint(&self) -> &str {
        self.url.as_str()
    }

    fn build_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(ref auth) = self.basic_auth_header {
            let val = HeaderValue::from_str(auth.as_str()).map_err(|_| {
                ZecliError::Auth("invalid characters in Zebra RPC Authorization header".into())
            })?;
            headers.insert(AUTHORIZATION, val);
        }
        Ok(headers)
    }

    async fn call_rpc<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T> {
        let req_payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id: "zecli",
            method,
            params,
        };
        let body_bytes = serde_json::to_vec(&req_payload).map_err(|e| {
            ZecliError::Network(format!("failed to serialize Zebra RPC '{method}': {e}"))
        })?;
        let headers = self.build_headers()?;

        let (status, text) = if let Some(ref tor) = self.tor {
            tor.http_request("POST", &self.url, &headers, Some(body_bytes))
                .await?
        } else {
            let http = self
                .http
                .as_ref()
                .ok_or_else(|| ZecliError::Network("Zebra RPC HTTP client unavailable".into()))?;
            let resp = http
                .post(self.url.clone())
                .headers(headers)
                .body(body_bytes)
                .send()
                .await
                .map_err(|e| {
                    ZecliError::Network(format!(
                        "Zebra RPC '{method}' request failed: {}",
                        sanitize_untrusted_text(&e.to_string())
                    ))
                })?;
            let code = resp.status().as_u16();
            let text = resp.text().await.map_err(|e| {
                ZecliError::Network(format!(
                    "failed to read Zebra RPC '{method}' response: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })?;
            (code, text)
        };

        if status == 401 || status == 403 {
            return Err(ZecliError::Auth(format!(
                "Zebra RPC authentication failed (HTTP {status}); check --rpc-cookie-file or {ENV_ZEBRA_RPC_COOKIE_FILE}"
            )));
        }

        // JSON-RPC 2.0 servers (including Zebra) may return HTTP 500 with a structured JSON-RPC error object.
        if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse<T>>(&text) {
            if let Some(rpc_err) = parsed.error {
                return Err(ZecliError::Network(format!(
                    "Zebra RPC '{method}' error ({}): {}",
                    rpc_err.code,
                    sanitize_untrusted_text(&rpc_err.message)
                )));
            }
            if let Some(result) = parsed.result {
                return Ok(result);
            }
        }

        if !(200..300).contains(&status) {
            return Err(ZecliError::Network(format!(
                "Zebra RPC '{method}' returned HTTP {status}: {}",
                sanitize_untrusted_text(&text)
            )));
        }

        Err(ZecliError::Network(format!(
            "Zebra RPC '{method}' returned unexpected payload: {}",
            sanitize_untrusted_text(&text)
        )))
    }

    /// Probe a Zebra JSON-RPC endpoint and enforce full chain identity, consensus branch ID,
    /// monotonic tip height, and Zebra full-node verification.
    pub async fn probe_verified(
        &self,
        network: WalletNetwork,
        min_tip_height: u32,
    ) -> Result<BackendDescriptor> {
        let info: ZebraBlockchainInfo = self.call_rpc("getblockchaininfo", json!([])).await?;

        // Compare raw chain name before sanitizing so escape-injected strings cannot spoof chain identity.
        let expected_chain = network.expected_chain_name();
        if info.chain != expected_chain {
            return Err(ZecliError::Network(format!(
                "Zebra RPC chain mismatch: expected '{expected_chain}', node reported '{}'",
                sanitize_untrusted_text(&info.chain)
            )));
        }

        let tip_height = validate_wire_height(info.blocks)?;
        if tip_height < min_tip_height {
            return Err(ZecliError::Network(format!(
                "Zebra RPC reported regressed block height {tip_height} below local monotonic height {min_tip_height}"
            )));
        }

        let (reported_branch, canonical_branch) =
            parse_consensus_branch_id(&info.consensus.chaintip)?;
        if tip_height > 0 && network != WalletNetwork::Regtest {
            let params = NetworkParams::from(network);
            let expected_branch = BranchId::for_height(&params, BlockHeight::from_u32(tip_height));
            if reported_branch != expected_branch {
                return Err(ZecliError::Network(format!(
                    "Zebra RPC consensus branch mismatch at height {tip_height}: expected {expected_branch:?}, node reported {reported_branch:?}"
                )));
            }
        }

        let estimated_height = if info.estimatedheight > 0 {
            Some(validate_wire_height(info.estimatedheight)?)
        } else {
            None
        };
        let syncing = estimated_height.is_some_and(|est| est > tip_height.saturating_add(10));

        // Optional `getinfo` for node subversion & build metadata (gracefully skipped if restricted).
        let (node_subversion, server_version, full_node) =
            match self.call_rpc::<ZebraGetInfo>("getinfo", json!([])).await {
                Ok(gi) => {
                    let sub = sanitize_untrusted_text(&gi.subversion);
                    let build = sanitize_untrusted_text(&gi.build);
                    let lower_sub = sub.to_ascii_lowercase();
                    let lower_build = build.to_ascii_lowercase();
                    let node = if lower_sub.contains("zebra") || lower_build.contains("zebra") {
                        FullNodeKind::Zebra
                    } else if lower_sub.contains("magicbean") {
                        FullNodeKind::Zcashd
                    } else {
                        FullNodeKind::Unknown
                    };
                    (sub, build, node)
                }
                Err(_) => (String::new(), String::new(), FullNodeKind::Zebra),
            };

        let next_pending = info
            .upgrades
            .values()
            .filter(|u| u.status.eq_ignore_ascii_case("pending") && u.activationheight > 0)
            .min_by_key(|u| u.activationheight);

        let desc = BackendDescriptor {
            endpoint: self.url.to_string(),
            indexer: IndexerKind::ZebraRpc,
            full_node,
            server_version,
            vendor: "ZcashFoundation Zebra".to_string(),
            node_subversion,
            chain_name: expected_chain.to_string(),
            consensus_branch_id: canonical_branch,
            block_height: tip_height,
            estimated_height,
            syncing,
            upgrade: network_upgrade_info(network, tip_height),
            capabilities: BackendCapabilities {
                compact_block_sync: false,
                direct_tx_broadcast: true,
                transparent_utxo_index: false,
                pq_transparent_support: false,
                pq_compact_support: false,
                lightwallet_protocol_version: None,
                reported_next_upgrade: next_pending.map(|u| sanitize_untrusted_text(&u.name)),
                reported_next_upgrade_height: next_pending.map(|u| u.activationheight),
            },
        };

        enforce_backend_mode(BackendMode::Zebra, &desc)?;
        Ok(desc)
    }

    pub async fn get_block_count(&self) -> Result<u32> {
        let raw: u64 = self.call_rpc("getblockcount", json!([])).await?;
        validate_wire_height(raw)
    }

    pub async fn get_tree_state(&self, height: u32) -> Result<TreeState> {
        let resp: ZebraTreeStateResponse = self
            .call_rpc("z_gettreestate", json!([height.to_string()]))
            .await?;
        let resp_height = validate_wire_height(resp.height)?;
        if resp_height != height {
            return Err(ZecliError::Network(format!(
                "Zebra z_gettreestate returned height {resp_height}, expected {height}"
            )));
        }

        let sapling_tree = resp
            .sapling
            .map(|c| c.commitments.final_state)
            .or_else(|| {
                resp.trees
                    .as_ref()
                    .and_then(|t| t.sapling.as_ref())
                    .map(|c| c.commitments.final_state.clone())
            })
            .unwrap_or_default();
        let orchard_tree = resp
            .orchard
            .map(|c| c.commitments.final_state)
            .or_else(|| {
                resp.trees
                    .as_ref()
                    .and_then(|t| t.orchard.as_ref())
                    .map(|c| c.commitments.final_state.clone())
            })
            .unwrap_or_default();
        let ironwood_tree = resp
            .ironwood
            .map(|c| c.commitments.final_state)
            .or_else(|| {
                resp.trees
                    .as_ref()
                    .and_then(|t| t.ironwood.as_ref())
                    .map(|c| c.commitments.final_state.clone())
            })
            .unwrap_or_default();

        Ok(TreeState {
            network: sanitize_untrusted_text(&resp.network),
            height: u64::from(resp_height),
            hash: sanitize_untrusted_text(&resp.hash),
            time: resp.time,
            sapling_tree: sanitize_untrusted_text(&sapling_tree),
            orchard_tree: sanitize_untrusted_text(&orchard_tree),
            ironwood_tree: sanitize_untrusted_text(&ironwood_tree),
        })
    }

    /// Fetch a raw transaction by display txid and verify its parsed txid matches `expected_txid`.
    pub async fn get_raw_transaction(
        &self,
        expected_txid: &TxId,
        branch_id: BranchId,
    ) -> Result<Transaction> {
        let raw_hex: String = self
            .call_rpc("getrawtransaction", json!([expected_txid.to_string(), 0]))
            .await?;
        let raw_bytes = hex::decode(raw_hex.trim()).map_err(|e| {
            ZecliError::Network(format!(
                "Zebra getrawtransaction returned invalid hex: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })?;
        verify_fetched_transaction(expected_txid, &raw_bytes, branch_id)
    }

    /// Broadcast a raw signed Zcash transaction directly through Zebra's `sendrawtransaction` RPC.
    pub async fn send_raw_transaction(&self, raw_tx_bytes: &[u8]) -> Result<String> {
        let hex_tx = hex::encode(raw_tx_bytes);
        let txid: String = self.call_rpc("sendrawtransaction", json!([hex_tx])).await?;
        let clean = sanitize_untrusted_text(txid.trim());
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ZecliError::Network(format!(
                "Zebra sendrawtransaction returned invalid txid '{clean}'"
            )));
        }
        Ok(clean.to_ascii_lowercase())
    }
}
