pub mod backend;
pub mod enhance;
pub mod lwd;
pub mod proxy;
pub mod scanner;
pub mod tor;
pub mod transparent;
pub mod zebra;

use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::output::format_zatoshis;
use crate::sanitize::sanitize_untrusted_text;
use crate::storage::db::{NetworkParams, ZecliWalletDb};
use crate::sync::backend::BackendMode;
use crate::sync::enhance::verify_fetched_transaction;
use crate::sync::lwd::{
    ConnectedLwdMeta, LwdClient, connect_verified_backend_with_fallback, connect_verified_lwd,
};
use crate::sync::scanner::{
    MAX_BLOCK_BATCH_BYTES, MAX_SUBTREE_ROOTS, download_blocks_bounded, fetch_subtree_roots_bounded,
    monotonic_resubmit_height, validate_wire_height,
};
use crate::sync::tor::NetworkTransport;
use crate::sync::transparent::{fetch_isolated_ephemeral_utxos, verify_utxo_against_tx};
use crate::wallet::address::primary_account_id;
use orchard::tree::MerkleHashOrchard;
use serde::Serialize;
use zcash_client_backend::data_api::chain::{
    BlockSource, CommitmentTreeRoot, error::Error as ChainError, scan_cached_blocks,
};
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_backend::data_api::{WalletCommitmentTrees, WalletRead, WalletWrite};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::ShieldedProtocol;
use zcash_client_backend::wallet::WalletTransparentOutput;
use zcash_keys::encoding::AddressCodec;
use zcash_primitives::merkle_tree::HashSer;
use zcash_protocol::TxId;
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::Zatoshis;
use zcash_script::script;
use zcash_transparent::address::Script;
use zcash_transparent::bundle::{OutPoint, TxOut};

const SYNC_BATCH_BLOCKS: u32 = 1_000;

/// Single-batch in-memory BlockSource dropped after each batch so multi-batch mainnet syncs
/// never accumulate unbounded compact blocks past MAX_BLOCK_BATCH_BYTES.
struct SingleBatchBlockSource {
    blocks: Vec<CompactBlock>,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct BatchSourceError(String);

impl BlockSource for SingleBatchBlockSource {
    type Error = BatchSourceError;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> std::result::Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> std::result::Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        let iter = self
            .blocks
            .iter()
            .filter(|b| from_height.is_none_or(|start| u64::from(u32::from(start)) <= b.height))
            .cloned();
        let taken: Vec<CompactBlock> = match limit {
            Some(n) => iter.take(n).collect(),
            None => iter.collect(),
        };
        for blk in taken {
            with_block(blk)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletBalanceSummary {
    pub wallet: String,
    pub network: WalletNetwork,
    pub unit: &'static str,
    pub ironwood_spendable_zat: u64,
    pub orchard_spendable_zat: u64,
    pub spendable_zat: u64,
    pub pending_zat: u64,
    pub transparent_zat: u64,
    pub total_zat: u64,
    pub spendable: String,
    pub pending: String,
    pub transparent: String,
    pub total: String,
    pub synced_height: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletSyncStatus {
    pub wallet: String,
    pub network: WalletNetwork,
    pub birthday_height: u32,
    pub synced_height: Option<u32>,
    pub chain_tip_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lwd_endpoint: Option<String>,
}

/// Read current Ironwood + Orchard spendable, pending, transparent, and total balances from the encrypted WalletDb.
pub fn read_wallet_balance(
    wallet_name: &str,
    network: WalletNetwork,
    wdb: &ZecliWalletDb,
) -> Result<WalletBalanceSummary> {
    let acct_id = primary_account_id(wdb)?;
    let summary = wdb
        .get_wallet_summary(ConfirmationsPolicy::default())
        .map_err(|e| ZecliError::Storage(format!("failed to read wallet summary: {e}")))?;

    let (
        ironwood_spendable_zat,
        orchard_spendable_zat,
        pending_zat,
        transparent_zat,
        synced_height,
    ) = match summary {
        Some(s) => {
            let bal = s.account_balances().get(&acct_id);
            let ironwood_spendable = bal
                .map(|b| u64::from(b.ironwood_balance().spendable_value()))
                .unwrap_or(0);
            let orchard_spendable = bal
                .map(|b| u64::from(b.orchard_balance().spendable_value()))
                .unwrap_or(0);
            let pending = bal
                .map(|b| {
                    u64::from(b.ironwood_balance().change_pending_confirmation())
                        + u64::from(b.ironwood_balance().value_pending_spendability())
                        + u64::from(b.orchard_balance().change_pending_confirmation())
                        + u64::from(b.orchard_balance().value_pending_spendability())
                        + u64::from(b.sapling_balance().total())
                })
                .unwrap_or(0);
            let transparent = bal
                .map(|b| u64::from(b.unshielded_balance().total()))
                .unwrap_or(0);
            (
                ironwood_spendable,
                orchard_spendable,
                pending,
                transparent,
                Some(u32::from(s.fully_scanned_height())),
            )
        }
        None => (0, 0, 0, 0, None),
    };

    let spendable_zat = ironwood_spendable_zat.saturating_add(orchard_spendable_zat);
    let total_zat = spendable_zat
        .saturating_add(pending_zat)
        .saturating_add(transparent_zat);

    Ok(WalletBalanceSummary {
        wallet: wallet_name.to_string(),
        network,
        unit: network.unit_symbol(),
        ironwood_spendable_zat,
        orchard_spendable_zat,
        spendable_zat,
        pending_zat,
        transparent_zat,
        total_zat,
        spendable: format_zatoshis(spendable_zat),
        pending: format_zatoshis(pending_zat),
        transparent: format_zatoshis(transparent_zat),
        total: format_zatoshis(total_zat),
        synced_height,
    })
}

/// Read current sync status from the encrypted WalletDb using `fully_scanned_height()`.
pub fn read_wallet_status(
    wallet_name: &str,
    network: WalletNetwork,
    birthday_height: u32,
    wdb: &ZecliWalletDb,
) -> Result<WalletSyncStatus> {
    let tip = wdb
        .chain_height()
        .map_err(|e| ZecliError::Storage(format!("failed to read chain height: {e}")))?
        .map(u32::from);
    let summary = wdb
        .get_wallet_summary(ConfirmationsPolicy::default())
        .map_err(|e| ZecliError::Storage(format!("failed to read wallet status: {e}")))?;
    let synced_height = summary.map(|s| u32::from(s.fully_scanned_height()));

    Ok(WalletSyncStatus {
        wallet: wallet_name.to_string(),
        network,
        birthday_height,
        synced_height,
        chain_tip_height: tip,
        lwd_endpoint: None,
    })
}

/// Connect to a verified lightwalletd endpoint and run our hardened LwdClient sync pipeline.
pub async fn sync_wallet_from_lwd(
    wallet_name: &str,
    network: WalletNetwork,
    birthday_height: u32,
    lwd_url: &str,
    proxy: Option<&str>,
    wdb: &mut ZecliWalletDb,
) -> Result<WalletSyncStatus> {
    let (mut client, _info) = connect_verified_lwd(lwd_url, network, proxy).await?;
    let mut status =
        sync_wallet_with_client(wallet_name, network, birthday_height, &mut client, wdb).await?;
    status.lwd_endpoint = Some(lwd_url.to_string());
    Ok(status)
}

/// Connect to an ordered list of user-configured lightwalletd/Zaino endpoints with full identity,
/// monotonic tip, and `backend_mode` verification, then sync through the single verified server.
pub async fn sync_wallet_from_backend_endpoints(
    wallet_name: &str,
    network: WalletNetwork,
    birthday_height: u32,
    endpoints: &[String],
    transport: &NetworkTransport,
    backend_mode: BackendMode,
    wdb: &mut ZecliWalletDb,
) -> Result<(WalletSyncStatus, ConnectedLwdMeta)> {
    let current_tip = wdb
        .chain_height()
        .map_err(|e| ZecliError::Storage(format!("failed to read local chain height: {e}")))?
        .map(u32::from)
        .unwrap_or(0);
    let (mut client, _info, meta) = connect_verified_backend_with_fallback(
        endpoints,
        network,
        current_tip,
        transport,
        backend_mode,
    )
    .await?;
    let mut status =
        sync_wallet_with_client(wallet_name, network, birthday_height, &mut client, wdb).await?;
    status.lwd_endpoint = Some(meta.endpoint.clone());
    Ok((status, meta))
}

/// Connect to an ordered list of user-configured lightwalletd endpoints with full identity and
/// monotonic tip verification, then sync through the single verified server (no mid-sync switching).
pub async fn sync_wallet_from_lwd_endpoints(
    wallet_name: &str,
    network: WalletNetwork,
    birthday_height: u32,
    endpoints: &[String],
    transport: &NetworkTransport,
    wdb: &mut ZecliWalletDb,
) -> Result<(WalletSyncStatus, ConnectedLwdMeta)> {
    sync_wallet_from_backend_endpoints(
        wallet_name,
        network,
        birthday_height,
        endpoints,
        transport,
        BackendMode::Auto,
        wdb,
    )
    .await
}

/// Hardened sync loop driven strictly through `LwdClient`:
/// - Bounded subtree root fetches (never `max_entries == 0`)
/// - Bounded per-batch compact block downloads dropped after every scan batch (zero 32 MiB accumulation)
/// - Checked block heights and monotonic tip progression (no `u32::MAX` infinite loop)
/// - Isolated single-address ephemeral transparent UTXO queries with txid + vout verification.
pub async fn sync_wallet_with_client(
    wallet_name: &str,
    network: WalletNetwork,
    birthday_height: u32,
    client: &mut dyn LwdClient,
    wdb: &mut ZecliWalletDb,
) -> Result<WalletSyncStatus> {
    let params = NetworkParams::from(network);
    let current_tip = wdb
        .chain_height()
        .map_err(|e| ZecliError::Storage(format!("failed to read local chain height: {e}")))?
        .map(u32::from)
        .unwrap_or(0);

    let latest = client.get_latest_block().await?;
    let tip_height = monotonic_resubmit_height(current_tip, latest.height)?;

    // 1. Bounded Ironwood, Orchard, and Sapling subtree root sync (never max_entries == 0).
    let ironwood_roots_raw =
        fetch_subtree_roots_bounded(client, ShieldedProtocol::Ironwood, 0, MAX_SUBTREE_ROOTS)
            .await
            .unwrap_or_default();
    if !ironwood_roots_raw.is_empty() {
        let mut parsed_roots = Vec::with_capacity(ironwood_roots_raw.len());
        for r in ironwood_roots_raw {
            let h = validate_wire_height(r.completing_block_height)?;
            let node = MerkleHashOrchard::read(&r.root_hash[..]).map_err(|e| {
                ZecliError::Network(format!("invalid Ironwood subtree root hash: {e}"))
            })?;
            parsed_roots.push(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(h),
                node,
            ));
        }
        wdb.put_ironwood_subtree_roots(0, &parsed_roots)
            .map_err(|e| {
                ZecliError::Storage(format!("failed to store Ironwood subtree roots: {e}"))
            })?;
    }

    let orchard_roots_raw =
        fetch_subtree_roots_bounded(client, ShieldedProtocol::Orchard, 0, MAX_SUBTREE_ROOTS)
            .await?;
    if !orchard_roots_raw.is_empty() {
        let mut parsed_roots = Vec::with_capacity(orchard_roots_raw.len());
        for r in orchard_roots_raw {
            let h = validate_wire_height(r.completing_block_height)?;
            let node = MerkleHashOrchard::read(&r.root_hash[..]).map_err(|e| {
                ZecliError::Network(format!("invalid Orchard subtree root hash: {e}"))
            })?;
            parsed_roots.push(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(h),
                node,
            ));
        }
        wdb.put_orchard_subtree_roots(0, &parsed_roots)
            .map_err(|e| {
                ZecliError::Storage(format!("failed to store Orchard subtree roots: {e}"))
            })?;
    }

    let sapling_roots_raw =
        fetch_subtree_roots_bounded(client, ShieldedProtocol::Sapling, 0, MAX_SUBTREE_ROOTS)
            .await?;
    if !sapling_roots_raw.is_empty() {
        let mut parsed_roots = Vec::with_capacity(sapling_roots_raw.len());
        for r in sapling_roots_raw {
            let h = validate_wire_height(r.completing_block_height)?;
            let node = sapling_crypto::Node::read(&r.root_hash[..]).map_err(|e| {
                ZecliError::Network(format!("invalid Sapling subtree root hash: {e}"))
            })?;
            parsed_roots.push(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(h),
                node,
            ));
        }
        wdb.put_sapling_subtree_roots(0, &parsed_roots)
            .map_err(|e| {
                ZecliError::Storage(format!("failed to store Sapling subtree roots: {e}"))
            })?;
    }

    // 2. Advance chain tip and scan suggested ranges in bounded batches (dropping each batch immediately).
    wdb.update_chain_tip(BlockHeight::from_u32(tip_height))
        .map_err(|e| ZecliError::Storage(format!("failed to update chain tip: {e}")))?;

    let scan_ranges = wdb
        .suggest_scan_ranges()
        .map_err(|e| ZecliError::Storage(format!("failed to compute scan ranges: {e}")))?;

    for range in scan_ranges {
        let range_start = u32::from(range.block_range().start);
        let range_end_excl = u32::from(range.block_range().end);
        if range_end_excl <= range_start {
            continue;
        }
        let range_end_incl = range_end_excl - 1;
        let mut cursor = range_start;
        while cursor <= range_end_incl {
            let batch_end = cursor
                .saturating_add(SYNC_BATCH_BLOCKS - 1)
                .min(range_end_incl);
            let prior_height = u64::from(cursor.saturating_sub(1));
            let tree_state = client.get_tree_state(prior_height).await?;
            let chain_state = tree_state.to_chain_state().map_err(|e| {
                ZecliError::Network(format!(
                    "invalid TreeState at height {prior_height}: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })?;

            let blocks =
                download_blocks_bounded(client, cursor, batch_end, MAX_BLOCK_BATCH_BYTES).await?;
            let batch_len = blocks.len();
            let source = SingleBatchBlockSource { blocks };
            scan_cached_blocks(
                &params,
                &source,
                wdb,
                BlockHeight::from_u32(cursor),
                &chain_state,
                batch_len,
            )
            .map_err(|e| {
                ZecliError::Storage(format!(
                    "failed to scan compact block batch [{cursor}..={batch_end}]: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })?;

            // Safe loop termination even at u32::MAX (prevents saturating_add infinite loop).
            match batch_end.checked_add(1) {
                Some(next) => cursor = next,
                None => break,
            }
        }
    }

    // 3. Isolated single-address transparent UTXO refresh with txid + vout verification.
    let acct_id = primary_account_id(wdb)?;
    let receivers = wdb
        .get_transparent_receivers(acct_id, true, true)
        .map_err(|e| ZecliError::Storage(format!("failed to list transparent receivers: {e}")))?;
    let encoded_addrs: Vec<String> = receivers
        .keys()
        .filter_map(|tr| tr.legacy().map(|taddr| taddr.encode(&params)))
        .collect();

    if !encoded_addrs.is_empty() {
        let isolated =
            fetch_isolated_ephemeral_utxos(client, &encoded_addrs, u64::from(birthday_height))
                .await?;
        for (_addr, utxos) in isolated {
            for utxo in utxos {
                let utxo_h = validate_wire_height(utxo.height)?;
                let txid_arr: [u8; 32] = utxo.txid.as_slice().try_into().map_err(|_| {
                    ZecliError::Network("UTXO reply contained invalid txid length".into())
                })?;
                let expected_txid = TxId::from_bytes(txid_arr);
                let raw_tx = client.get_transaction(utxo.txid.clone()).await?;
                let branch_id = BranchId::for_height(&params, BlockHeight::from_u32(utxo_h));
                let verified_tx =
                    verify_fetched_transaction(&expected_txid, &raw_tx.data, branch_id)?;
                verify_utxo_against_tx(&utxo, &verified_tx)?;

                let value = Zatoshis::from_nonnegative_i64(utxo.value_zat).map_err(|_| {
                    ZecliError::Network("UTXO value out of valid zatoshi range".into())
                })?;
                let script_code = script::Code(utxo.script.clone());
                let txout = TxOut::new(value, Script(script_code));
                let outpoint = OutPoint::new(txid_arr, u32::try_from(utxo.index).unwrap_or(0));
                if let Some(output) = WalletTransparentOutput::from_parts(
                    outpoint,
                    txout,
                    Some(BlockHeight::from_u32(utxo_h)),
                    Some(acct_id),
                    None,
                    None,
                ) {
                    wdb.put_received_transparent_utxo(&output).map_err(|e| {
                        ZecliError::Storage(format!(
                            "failed to store verified transparent UTXO: {e}"
                        ))
                    })?;
                }
            }
        }
    }

    read_wallet_status(wallet_name, network, birthday_height, wdb)
}
