use crate::error::{Result, ZecliError};
use crate::sync::lwd::LwdClient;
use zcash_client_backend::proto::service::{GetAddressUtxosArg, GetAddressUtxosReply};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::TxId;

pub const MAX_UTXOS_PER_ADDRESS: usize = 10_000;

/// Validate streamed UTXO metadata against the fetched transaction's actual transparent output.
pub fn verify_utxo_against_tx(utxo: &GetAddressUtxosReply, tx: &Transaction) -> Result<()> {
    let txid_bytes: [u8; 32] =
        utxo.txid.as_slice().try_into().map_err(|_| {
            ZecliError::Network("UTXO reply contained invalid txid byte length".into())
        })?;
    let reply_txid = TxId::from_bytes(txid_bytes);
    if reply_txid != tx.txid() {
        return Err(ZecliError::Network(format!(
            "UTXO txid mismatch: reply {}, fetched tx {}",
            reply_txid,
            tx.txid()
        )));
    }

    let bundle = tx.transparent_bundle().ok_or_else(|| {
        ZecliError::Network("UTXO references transaction with no transparent bundle".into())
    })?;
    let idx = usize::try_from(utxo.index)
        .map_err(|_| ZecliError::Network(format!("UTXO output index {} is invalid", utxo.index)))?;
    let vout = bundle.vout().get(idx).ok_or_else(|| {
        ZecliError::Network(format!(
            "UTXO output index {idx} out of bounds for transaction with {} outputs",
            bundle.vout().len()
        ))
    })?;

    let expected_zat = i64::try_from(u64::from(vout.value()))
        .map_err(|_| ZecliError::Network("transaction vout value exceeds i64".into()))?;
    if utxo.value_zat != expected_zat {
        return Err(ZecliError::Network(format!(
            "UTXO value mismatch at vout[{idx}]: server reported {}, tx contains {expected_zat}",
            utxo.value_zat
        )));
    }

    if utxo.script.as_slice() != vout.script_pubkey().0.0.as_slice() {
        return Err(ZecliError::Network(format!(
            "UTXO scriptPubKey mismatch at vout[{idx}]"
        )));
    }

    Ok(())
}

/// Query ephemeral transparent addresses strictly ONE ADDRESS PER REQUEST so distinct ephemeral
/// addresses are never linked together at lightwalletd.
pub async fn fetch_isolated_ephemeral_utxos(
    client: &mut dyn LwdClient,
    ephemeral_addresses: &[String],
    start_height: u64,
) -> Result<Vec<(String, Vec<GetAddressUtxosReply>)>> {
    let mut results = Vec::with_capacity(ephemeral_addresses.len());
    for addr in ephemeral_addresses {
        let req = GetAddressUtxosArg {
            addresses: vec![addr.clone()],
            start_height,
            max_entries: MAX_UTXOS_PER_ADDRESS as u32,
        };
        let utxos = client
            .get_address_utxos_bounded(req, MAX_UTXOS_PER_ADDRESS)
            .await?;
        results.push((addr.clone(), utxos));
    }
    Ok(results)
}
