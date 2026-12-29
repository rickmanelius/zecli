use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::storage::db::NetworkParams;
use crate::sync::lwd::LwdClient;
use prost::Message;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, GetSubtreeRootsArg, ShieldedProtocol, SubtreeRoot,
};
use zcash_protocol::consensus::{
    BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT, default_tx_expiry_delta,
};

/// Default expiry offset above tip height (40 blocks ~50 minutes).
pub const SEND_EXPIRY_OFFSET_BLOCKS: u32 = 40;
/// Maximum allowed forward jump between local anchor/min_target and reported tip when computing send expiry.
pub const MAX_EXPIRY_TIP_SKEW_BLOCKS: u32 = 10_000;
/// Maximum cumulative byte budget for a single compact-block download batch.
pub const MAX_BLOCK_BATCH_BYTES: usize = 32 * 1024 * 1024;
/// Maximum subtree roots accepted in a single bounded request.
pub const MAX_SUBTREE_ROOTS: u32 = 4_096;

/// Safely validate a wire u64 block height into u32 without truncating `as u32` casts.
pub fn validate_wire_height(raw: u64) -> Result<u32> {
    u32::try_from(raw).map_err(|_| {
        ZecliError::Network(format!(
            "lightwalletd returned out-of-range block height {raw} (exceeds u32::MAX)"
        ))
    })
}

/// Compute a bounded send expiry height using checked arithmetic and strict skew bounds so a malicious
/// server cannot push expiry billions of blocks into the future or wrap near u32::MAX.
pub fn compute_bounded_expiry_height(reported_tip: u64, min_target: u32) -> Result<BlockHeight> {
    compute_bounded_expiry_height_with_delta(reported_tip, min_target, SEND_EXPIRY_OFFSET_BLOCKS)
}

/// Compute a network-upgrade-aware bounded send expiry height: automatically switches from
/// Blossom's 40-block (~50 min) delta to NU7/NU8's 120-block (~50 min at 25s spacing, ZIP 218)
/// delta according to `zcash_protocol::consensus::default_tx_expiry_delta`, and enforces ZIP-203's
/// `MAX_TX_EXPIRY_HEIGHT`.
pub fn compute_bounded_expiry_height_for_network(
    reported_tip: u64,
    min_target: u32,
    network: WalletNetwork,
) -> Result<BlockHeight> {
    let tip_u32 = validate_wire_height(reported_tip)?;
    let base = tip_u32.max(min_target);
    let params = NetworkParams::from(network);
    let branch = BranchId::for_height(&params, BlockHeight::from_u32(base));
    let delta = default_tx_expiry_delta(branch);
    let expiry = compute_bounded_expiry_height_with_delta(reported_tip, min_target, delta)?;
    if expiry > MAX_TX_EXPIRY_HEIGHT {
        return Err(ZecliError::Network(format!(
            "computed transaction expiry height {} exceeds ZIP-203 MAX_TX_EXPIRY_HEIGHT ({})",
            u32::from(expiry),
            u32::from(MAX_TX_EXPIRY_HEIGHT)
        )));
    }
    Ok(expiry)
}

fn compute_bounded_expiry_height_with_delta(
    reported_tip: u64,
    min_target: u32,
    delta: u32,
) -> Result<BlockHeight> {
    let tip_u32 = validate_wire_height(reported_tip)?;
    let max_allowed_tip = min_target.saturating_add(MAX_EXPIRY_TIP_SKEW_BLOCKS);
    if tip_u32 > max_allowed_tip {
        return Err(ZecliError::Network(format!(
            "lightwalletd reported anomalous tip height {tip_u32} exceeding bounded skew above {min_target} (max allowed {max_allowed_tip})"
        )));
    }
    let base = tip_u32.max(min_target);
    let expiry = base.checked_add(delta).ok_or_else(|| {
        ZecliError::Network(format!(
            "transaction expiry height overflow near u32::MAX (base {base})"
        ))
    })?;
    Ok(BlockHeight::from_u32(expiry))
}

/// Enforce monotonic tip height before pending transaction resubmission so a server reporting a
/// regressed height (such as 1) cannot trigger rebroadcast of expired unmined transactions.
pub fn monotonic_resubmit_height(current_tip: u32, fresh_tip: u64) -> Result<u32> {
    let fresh_u32 = validate_wire_height(fresh_tip)?;
    Ok(fresh_u32.max(current_tip))
}

/// Download a compact block range with strict expected-count, sequential-height, and total-byte caps
/// to prevent OOM attacks from malicious lightwalletd servers.
pub async fn download_blocks_bounded(
    client: &mut dyn LwdClient,
    start: u32,
    end: u32,
    max_bytes: usize,
) -> Result<Vec<CompactBlock>> {
    if end < start {
        return Err(ZecliError::Usage(format!(
            "invalid block range: end ({end}) < start ({start})"
        )));
    }
    let expected_count = (u64::from(end) - u64::from(start))
        .checked_add(1)
        .and_then(|c| usize::try_from(c).ok())
        .ok_or_else(|| ZecliError::Usage("block range count overflow".into()))?;

    let range = BlockRange {
        start: Some(BlockId {
            height: u64::from(start),
            hash: Vec::new(),
        }),
        end: Some(BlockId {
            height: u64::from(end),
            hash: Vec::new(),
        }),
        pool_types: Vec::new(),
    };

    let blocks = client
        .get_block_range_stream(range, expected_count, max_bytes)
        .await?;

    if blocks.len() != expected_count {
        return Err(ZecliError::Network(format!(
            "lightwalletd returned {} blocks, expected exactly {expected_count}",
            blocks.len()
        )));
    }

    let mut total_bytes: usize = 0;
    for (offset, block) in blocks.iter().enumerate() {
        let expected_h = u64::from(start) + (offset as u64);
        let actual_h = validate_wire_height(block.height)?;
        if u64::from(actual_h) != expected_h {
            return Err(ZecliError::Network(format!(
                "lightwalletd returned unexpected block height {actual_h}, expected {expected_h}"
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
    }

    Ok(blocks)
}

/// Fetch commitment tree subtree roots with a strict non-zero max_entries bound.
pub async fn fetch_subtree_roots_bounded(
    client: &mut dyn LwdClient,
    protocol: ShieldedProtocol,
    start_index: u32,
    max_entries: u32,
) -> Result<Vec<SubtreeRoot>> {
    if max_entries == 0 {
        return Err(ZecliError::Usage(
            "fetch_subtree_roots_bounded refuses unbounded max_entries == 0".into(),
        ));
    }
    let capped = max_entries.min(MAX_SUBTREE_ROOTS);
    let req = GetSubtreeRootsArg {
        start_index,
        shielded_protocol: protocol as i32,
        max_entries: capped,
    };

    let roots = client
        .get_subtree_roots_bounded(req, capped as usize)
        .await?;
    if roots.len() > capped as usize {
        return Err(ZecliError::Network(format!(
            "lightwalletd exceeded bounded subtree root cap ({capped})"
        )));
    }
    Ok(roots)
}
