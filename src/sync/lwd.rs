use crate::config::{WalletNetwork, validate_lwd_url};
use crate::error::{Result, ZecliError};
use crate::sanitize::sanitize_untrusted_text;
use crate::storage::db::NetworkParams;
use crate::sync::backend::{
    BackendDescriptor, BackendMode, classify_lightd_info, enforce_backend_mode,
    parse_consensus_branch_id,
};
use crate::sync::proxy::connect_channel_with_transport;
use crate::sync::scanner::validate_wire_height;
use crate::sync::tor::NetworkTransport;
use serde::Serialize;
use std::future::Future;
use std::pin::Pin;
use tonic::transport::Channel;
use url::Url;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient;
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, ChainSpec, Empty, GetAddressUtxosArg, GetAddressUtxosReply,
    GetSubtreeRootsArg, LightdInfo, RawTransaction, SendResponse, SubtreeRoot, TreeState, TxFilter,
};
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow transport abstraction over lightwalletd RPCs so every security check (bounded streams,
/// isolated ephemeral queries, tip bounds, sanitized errors) is enforced on BOTH live and mock runs.
pub trait LwdClient: Send {
    fn get_lightd_info(&mut self) -> BoxFuture<'_, Result<LightdInfo>>;
    fn get_latest_block(&mut self) -> BoxFuture<'_, Result<BlockId>>;
    fn get_tree_state(&mut self, height: u64) -> BoxFuture<'_, Result<TreeState>>;
    fn get_transaction(&mut self, txid_bytes: Vec<u8>) -> BoxFuture<'_, Result<RawTransaction>>;
    fn get_block_range_stream(
        &mut self,
        range: BlockRange,
        max_items: usize,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>>>;
    fn get_subtree_roots_bounded(
        &mut self,
        arg: GetSubtreeRootsArg,
        max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>>>;
    fn get_address_utxos_bounded(
        &mut self,
        arg: GetAddressUtxosArg,
        max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<GetAddressUtxosReply>>>;
    fn send_transaction(&mut self, tx: RawTransaction) -> BoxFuture<'_, Result<SendResponse>>;
}

pub struct GrpcLwdClient {
    inner: CompactTxStreamerClient<Channel>,
}

impl GrpcLwdClient {
    pub fn new(channel: Channel) -> Self {
        Self {
            inner: CompactTxStreamerClient::new(channel),
        }
    }
}

impl LwdClient for GrpcLwdClient {
    fn get_lightd_info(&mut self) -> BoxFuture<'_, Result<LightdInfo>> {
        Box::pin(async move {
            self.inner
                .get_lightd_info(Empty {})
                .await
                .map(|r| r.into_inner())
                .map_err(|s| map_grpc_error("GetLightdInfo failed", s))
        })
    }

    fn get_latest_block(&mut self) -> BoxFuture<'_, Result<BlockId>> {
        Box::pin(async move {
            self.inner
                .get_latest_block(ChainSpec {})
                .await
                .map(|r| r.into_inner())
                .map_err(|s| map_grpc_error("GetLatestBlock failed", s))
        })
    }

    fn get_tree_state(&mut self, height: u64) -> BoxFuture<'_, Result<TreeState>> {
        Box::pin(async move {
            self.inner
                .get_tree_state(BlockId {
                    height,
                    hash: Vec::new(),
                })
                .await
                .map(|r| r.into_inner())
                .map_err(|s| map_grpc_error("GetTreeState failed", s))
        })
    }

    fn get_transaction(&mut self, txid_bytes: Vec<u8>) -> BoxFuture<'_, Result<RawTransaction>> {
        Box::pin(async move {
            self.inner
                .get_transaction(TxFilter {
                    block: None,
                    index: 0,
                    hash: txid_bytes,
                })
                .await
                .map(|r| r.into_inner())
                .map_err(|s| map_grpc_error("GetTransaction failed", s))
        })
    }

    fn get_block_range_stream(
        &mut self,
        range: BlockRange,
        max_items: usize,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>>> {
        Box::pin(async move {
            use prost::Message;
            let mut stream = self
                .inner
                .get_block_range(range)
                .await
                .map_err(|s| map_grpc_error("GetBlockRange failed", s))?
                .into_inner();
            let mut blocks = Vec::with_capacity(max_items.min(1024));
            let mut total_bytes: usize = 0;
            while let Some(block) = stream
                .message()
                .await
                .map_err(|s| map_grpc_error("block stream error", s))?
            {
                if blocks.len() >= max_items {
                    return Err(ZecliError::Network(format!(
                        "lightwalletd streamed more blocks than requested (cap {max_items})"
                    )));
                }
                total_bytes = total_bytes
                    .checked_add(block.encoded_len())
                    .ok_or_else(|| ZecliError::Network("block batch byte size overflow".into()))?;
                if total_bytes > max_bytes {
                    return Err(ZecliError::Network(format!(
                        "lightwalletd compact block batch exceeded byte cap ({max_bytes} bytes)"
                    )));
                }
                blocks.push(block);
            }
            Ok(blocks)
        })
    }

    fn get_subtree_roots_bounded(
        &mut self,
        arg: GetSubtreeRootsArg,
        max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>>> {
        Box::pin(async move {
            let mut stream = self
                .inner
                .get_subtree_roots(arg)
                .await
                .map_err(|s| map_grpc_error("GetSubtreeRoots failed", s))?
                .into_inner();
            let mut roots = Vec::new();
            while let Some(root) = stream
                .message()
                .await
                .map_err(|s| map_grpc_error("subtree root stream error", s))?
            {
                if roots.len() >= max_items {
                    return Err(ZecliError::Network(format!(
                        "lightwalletd exceeded bounded subtree root cap ({max_items})"
                    )));
                }
                roots.push(root);
            }
            Ok(roots)
        })
    }

    fn get_address_utxos_bounded(
        &mut self,
        arg: GetAddressUtxosArg,
        max_items: usize,
    ) -> BoxFuture<'_, Result<Vec<GetAddressUtxosReply>>> {
        Box::pin(async move {
            let mut stream = self
                .inner
                .get_address_utxos_stream(arg)
                .await
                .map_err(|s| map_grpc_error("GetAddressUtxosStream failed", s))?
                .into_inner();
            let mut utxos = Vec::new();
            while let Some(reply) = stream
                .message()
                .await
                .map_err(|s| map_grpc_error("UTXO stream error", s))?
            {
                if utxos.len() >= max_items {
                    return Err(ZecliError::Network(format!(
                        "lightwalletd exceeded UTXO cap ({max_items}) for address"
                    )));
                }
                utxos.push(reply);
            }
            Ok(utxos)
        })
    }

    fn send_transaction(&mut self, tx: RawTransaction) -> BoxFuture<'_, Result<SendResponse>> {
        Box::pin(async move {
            self.inner
                .send_transaction(tx)
                .await
                .map(|r| r.into_inner())
                .map_err(|s| map_grpc_error("SendTransaction failed", s))
        })
    }
}

/// Cross-check raw lightwalletd server identity against the wallet's bound network.
pub fn verify_server_info(info: &LightdInfo, network: WalletNetwork) -> Result<()> {
    let expected_chain = network.expected_chain_name();
    // Compare raw value without sanitizing first so escape-injected strings cannot spoof chain_name.
    if info.chain_name != expected_chain {
        return Err(ZecliError::Network(format!(
            "lightwalletd chain_name mismatch: expected '{expected_chain}', server reported '{}'",
            sanitize_untrusted_text(&info.chain_name)
        )));
    }

    let params = NetworkParams::from(network);
    if let Some(expected_sapling) = params.activation_height(NetworkUpgrade::Sapling) {
        let expected_u64 = u64::from(u32::from(expected_sapling));
        if info.sapling_activation_height != expected_u64 {
            return Err(ZecliError::Network(format!(
                "lightwalletd sapling_activation_height mismatch: expected {expected_u64}, server reported {}",
                info.sapling_activation_height
            )));
        }
    }

    let (reported_branch, _) = parse_consensus_branch_id(&info.consensus_branch_id)?;

    if info.block_height > 0 && network != WalletNetwork::Regtest {
        let h = u32::try_from(info.block_height).map_err(|_| {
            ZecliError::Network(format!(
                "lightwalletd reported out-of-range block_height {}",
                info.block_height
            ))
        })?;
        let expected_branch = BranchId::for_height(&params, BlockHeight::from_u32(h));
        if reported_branch != expected_branch {
            return Err(ZecliError::Network(format!(
                "lightwalletd consensus_branch_id mismatch at height {h}: expected {expected_branch:?}, server reported {reported_branch:?}"
            )));
        }
    }

    Ok(())
}

/// Sanitize gRPC Status error messages so malicious servers cannot inject ANSI/OSC escape codes.
pub fn map_grpc_error(context: &str, status: tonic::Status) -> ZecliError {
    let clean_msg = sanitize_untrusted_text(status.message());
    ZecliError::Network(format!("{context}: {} ({})", clean_msg, status.code()))
}

/// Metadata identifying which verified Zcash compact-block endpoint handled a request.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ConnectedLwdMeta {
    pub endpoint: String,
    pub attempted_endpoints: Vec<String>,
    pub fallback_used: bool,
    pub transport: &'static str,
    pub descriptor: BackendDescriptor,
}

/// Verify both full server identity (chain_name, sapling_activation_height, consensus_branch_id)
/// and monotonic tip height against `min_tip_height` before accepting a primary or fallback server.
pub fn verify_fallback_server(
    info: &LightdInfo,
    reported_tip: u64,
    network: WalletNetwork,
    min_tip_height: u32,
) -> Result<u32> {
    verify_server_info(info, network)?;
    let tip_u32 = validate_wire_height(reported_tip)?;
    if tip_u32 < min_tip_height {
        return Err(ZecliError::Network(format!(
            "lightwalletd reported regressed tip height {tip_u32} below local monotonic height {min_tip_height}"
        )));
    }
    if info.block_height > 0 {
        let info_h = validate_wire_height(info.block_height)?;
        if info_h < min_tip_height {
            return Err(ZecliError::Network(format!(
                "lightwalletd GetLightdInfo block_height {info_h} regressed below local monotonic height {min_tip_height}"
            )));
        }
    }
    Ok(tip_u32)
}

/// Try each user-configured compact-block gRPC endpoint in explicit order until one connects and
/// passes full identity, monotonic tip, and `backend_mode` verification. Never switches servers
/// silently mid-operation.
pub async fn select_verified_backend_from_candidates<C, F, Fut>(
    endpoints: &[String],
    network: WalletNetwork,
    min_tip_height: u32,
    transport_label: &'static str,
    backend_mode: BackendMode,
    mut connect_one: F,
) -> Result<(C, LightdInfo, ConnectedLwdMeta)>
where
    C: LwdClient,
    F: FnMut(Url) -> Fut,
    Fut: Future<Output = Result<C>>,
{
    if !backend_mode.supports_compact_block_sync() {
        return Err(ZecliError::Usage(
            "direct --backend zebra uses Zebra JSON-RPC and does not serve CompactTxStreamer gRPC compact blocks; point --backend zaino at a Zaino indexer backed by Zebra, or run `zecli backend probe --backend zebra`".into(),
        ));
    }

    if endpoints.is_empty() {
        return Err(ZecliError::Usage(format!(
            "no lightwalletd/Zaino endpoints configured for {}",
            network.as_str()
        )));
    }

    // Validate every endpoint URL upfront so misconfiguration (such as plaintext http:// on mainnet)
    // always fails deterministically with ExitCode::Usage.
    let mut validated = Vec::with_capacity(endpoints.len());
    for raw in endpoints {
        validated.push(validate_lwd_url(raw, network)?);
    }

    let mut attempted = Vec::with_capacity(validated.len());
    let mut failures = Vec::new();

    for (idx, url) in validated.into_iter().enumerate() {
        let endpoint_str = url.to_string();
        attempted.push(endpoint_str.clone());

        let mut client = match connect_one(url).await {
            Ok(c) => c,
            Err(e) => {
                failures.push(format!(
                    "{endpoint_str}: {}",
                    sanitize_untrusted_text(&e.to_string())
                ));
                continue;
            }
        };

        let info = match client.get_lightd_info().await {
            Ok(i) => i,
            Err(e) => {
                failures.push(format!(
                    "{endpoint_str}: {}",
                    sanitize_untrusted_text(&e.to_string())
                ));
                continue;
            }
        };

        let latest = match client.get_latest_block().await {
            Ok(b) => b,
            Err(e) => {
                failures.push(format!(
                    "{endpoint_str}: {}",
                    sanitize_untrusted_text(&e.to_string())
                ));
                continue;
            }
        };

        let tip_u32 = match verify_fallback_server(&info, latest.height, network, min_tip_height) {
            Ok(h) => h,
            Err(e) => {
                failures.push(format!(
                    "{endpoint_str}: {}",
                    sanitize_untrusted_text(&e.to_string())
                ));
                continue;
            }
        };

        let descriptor = match classify_lightd_info(&endpoint_str, &info, network, tip_u32) {
            Ok(d) => d,
            Err(e) => {
                failures.push(format!(
                    "{endpoint_str}: {}",
                    sanitize_untrusted_text(&e.to_string())
                ));
                continue;
            }
        };

        if let Err(e) = enforce_backend_mode(backend_mode, &descriptor) {
            failures.push(format!(
                "{endpoint_str}: {}",
                sanitize_untrusted_text(&e.to_string())
            ));
            continue;
        }

        let meta = ConnectedLwdMeta {
            endpoint: endpoint_str,
            attempted_endpoints: attempted,
            fallback_used: idx > 0,
            transport: transport_label,
            descriptor,
        };
        return Ok((client, info, meta));
    }

    Err(ZecliError::Network(format!(
        "all {} configured endpoint(s) failed under backend mode '{}': {}",
        endpoints.len(),
        backend_mode.as_str(),
        failures.join("; ")
    )))
}

/// Try each user-configured lightwalletd/Zaino endpoint in explicit order under `BackendMode::Auto`.
pub async fn select_verified_lwd_from_candidates<C, F, Fut>(
    endpoints: &[String],
    network: WalletNetwork,
    min_tip_height: u32,
    transport_label: &'static str,
    connect_one: F,
) -> Result<(C, LightdInfo, ConnectedLwdMeta)>
where
    C: LwdClient,
    F: FnMut(Url) -> Fut,
    Fut: Future<Output = Result<C>>,
{
    select_verified_backend_from_candidates(
        endpoints,
        network,
        min_tip_height,
        transport_label,
        BackendMode::Auto,
        connect_one,
    )
    .await
}

/// Connect to an explicit ordered list of lightwalletd/Zaino endpoints over `transport`, enforcing
/// full server identity, monotonic tip, and `backend_mode` checks before accepting any endpoint.
pub async fn connect_verified_backend_with_fallback(
    endpoints: &[String],
    network: WalletNetwork,
    min_tip_height: u32,
    transport: &NetworkTransport,
    backend_mode: BackendMode,
) -> Result<(GrpcLwdClient, LightdInfo, ConnectedLwdMeta)> {
    select_verified_backend_from_candidates(
        endpoints,
        network,
        min_tip_height,
        transport.label(),
        backend_mode,
        |url| async move {
            let channel = connect_channel_with_transport(&url, transport).await?;
            Ok(GrpcLwdClient::new(channel))
        },
    )
    .await
}

/// Connect to an explicit ordered list of lightwalletd/Zaino endpoints over `transport` under
/// `BackendMode::Auto`, requiring full server identity and monotonic tip checks.
pub async fn connect_verified_lwd_with_fallback(
    endpoints: &[String],
    network: WalletNetwork,
    min_tip_height: u32,
    transport: &NetworkTransport,
) -> Result<(GrpcLwdClient, LightdInfo, ConnectedLwdMeta)> {
    connect_verified_backend_with_fallback(
        endpoints,
        network,
        min_tip_height,
        transport,
        BackendMode::Auto,
    )
    .await
}

/// Connect to a single lightwalletd server, enforcing TLS and verifying server network identity.
pub async fn connect_verified_lwd(
    url_raw: &str,
    network: WalletNetwork,
    proxy: Option<&str>,
) -> Result<(GrpcLwdClient, LightdInfo)> {
    let transport = match proxy {
        Some(p) => NetworkTransport::Socks5h(p.to_string()),
        None => NetworkTransport::Direct,
    };
    let endpoints = vec![url_raw.to_string()];
    let (client, info, _meta) =
        connect_verified_lwd_with_fallback(&endpoints, network, 0, &transport).await?;
    Ok((client, info))
}
