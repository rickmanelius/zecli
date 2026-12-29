use crate::config::{WalletNetwork, validate_lwd_url};
use crate::error::{Result, ZecliError};
use crate::sanitize::sanitize_untrusted_text;
use crate::storage::db::NetworkParams;
use crate::sync::proxy::connect_channel;
use std::future::Future;
use std::pin::Pin;
use tonic::transport::Channel;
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

    if info.consensus_branch_id.len() != 8
        || !info
            .consensus_branch_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(ZecliError::Network(format!(
            "lightwalletd reported invalid consensus_branch_id '{}'",
            sanitize_untrusted_text(&info.consensus_branch_id)
        )));
    }
    let branch_val = u32::from_str_radix(&info.consensus_branch_id, 16).map_err(|_| {
        ZecliError::Network("lightwalletd reported non-hex consensus_branch_id".into())
    })?;
    if branch_val == 0 {
        return Err(ZecliError::Network(
            "lightwalletd reported zero consensus_branch_id".into(),
        ));
    }
    let reported_branch = BranchId::try_from(branch_val).map_err(|_| {
        ZecliError::Network(format!(
            "lightwalletd reported unknown consensus_branch_id '{}'",
            sanitize_untrusted_text(&info.consensus_branch_id)
        ))
    })?;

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

/// Connect to a lightwalletd server, enforcing TLS and verifying server network identity.
pub async fn connect_verified_lwd(
    url_raw: &str,
    network: WalletNetwork,
    proxy: Option<&str>,
) -> Result<(GrpcLwdClient, LightdInfo)> {
    let url = validate_lwd_url(url_raw, network)?;
    let channel = connect_channel(&url, proxy).await?;
    let mut client = GrpcLwdClient::new(channel);
    let info = client.get_lightd_info().await?;
    verify_server_info(&info, network)?;
    Ok((client, info))
}
