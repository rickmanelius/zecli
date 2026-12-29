use crate::error::{Result, ZecliError};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::TxId;
use zcash_protocol::consensus::BranchId;

/// Parse a raw transaction returned by lightwalletd and assert its txid matches the requested txid.
pub fn verify_fetched_transaction(
    expected_txid: &TxId,
    raw_bytes: &[u8],
    branch_id: BranchId,
) -> Result<Transaction> {
    let tx = Transaction::read(raw_bytes, branch_id).map_err(|e| {
        ZecliError::Network(format!(
            "failed to parse transaction from lightwalletd: {e}"
        ))
    })?;
    if tx.txid() != *expected_txid {
        return Err(ZecliError::Network(format!(
            "lightwalletd returned mismatched txid: expected {}, got {}",
            expected_txid,
            tx.txid()
        )));
    }
    Ok(tx)
}
