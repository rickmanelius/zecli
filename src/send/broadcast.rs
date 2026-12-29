use crate::error::{Result, ZecliError};
use crate::policy::ledger::record_spend;
use crate::sanitize::sanitize_untrusted_text;
use crate::send::builder::{SendPreview, verify_fee_unchanged};
use crate::storage::db::{OsCsprng, ZecliWalletDb};
use crate::sync::lwd::LwdClient;
use crate::wallet::address::primary_account_id;
use bip0039::{English, Mnemonic};
use chrono::Utc;
use rusqlite::Connection;
use sapling_crypto::bundle::GrothProofBytes;
use sapling_crypto::prover::{OutputProver, SpendProver};
use serde::Serialize;
use zcash_address::ZcashAddress;
use zcash_client_backend::data_api::WalletRead;
use zcash_client_backend::data_api::wallet::input_selection::{GreedyInputSelector, SpendPolicy};
use zcash_client_backend::data_api::wallet::{
    ConfirmationsPolicy, SpendingKeys, create_proposed_transactions, propose_transfer,
};
use zcash_client_backend::fees::{
    DustOutputPolicy, StandardFeeRule, standard::SingleOutputChangeStrategy,
};
use zcash_client_backend::proto::service::RawTransaction;
use zcash_client_backend::wallet::OvkPolicy;
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
pub struct BroadcastResult {
    pub txid: String,
    pub amount_zat: u64,
    pub amount_zec: String,
    pub fee_zat: u64,
    pub fee_zec: String,
    pub expiry_height: u32,
    pub recipient: String,
}

/// Orchard-only Sapling prover placeholder: SpendPolicy::shielded_pools([ShieldedPool::Orchard])
/// guarantees Sapling proofs are never invoked while keeping zero 50MB Sapling param downloads.
struct OrchardOnlySaplingProver;

impl SpendProver for OrchardOnlySaplingProver {
    type Proof = GrothProofBytes;

    fn prepare_circuit(
        _: sapling_crypto::ProofGenerationKey,
        _: sapling_crypto::Diversifier,
        _: sapling_crypto::Rseed,
        _: sapling_crypto::value::NoteValue,
        _: jubjub::Fr,
        _: sapling_crypto::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling_crypto::MerklePath,
    ) -> Option<sapling_crypto::circuit::Spend> {
        None
    }

    fn create_proof<R: rand::Rng>(
        &self,
        _: sapling_crypto::circuit::Spend,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("Sapling spend proving is disabled under Orchard-only SpendPolicy")
    }

    fn encode_proof(proof: Self::Proof) -> GrothProofBytes {
        proof
    }
}

impl OutputProver for OrchardOnlySaplingProver {
    type Proof = GrothProofBytes;

    fn prepare_circuit(
        _: &sapling_crypto::keys::EphemeralSecretKey,
        _: sapling_crypto::PaymentAddress,
        _: jubjub::Fr,
        _: sapling_crypto::value::NoteValue,
        _: sapling_crypto::value::ValueCommitTrapdoor,
    ) -> sapling_crypto::circuit::Output {
        unreachable!("Sapling output proving is disabled under Orchard-only SpendPolicy")
    }

    fn create_proof<R: rand::Rng>(
        &self,
        _: sapling_crypto::circuit::Output,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("Sapling output proving is disabled under Orchard-only SpendPolicy")
    }

    fn encode_proof(proof: Self::Proof) -> GrothProofBytes {
        proof
    }
}

/// Propose, verify fee, prove, and sign an Orchard shielded transaction directly via librustzcash,
/// returning `(display_txid, raw_tx_bytes)` ready for broadcast.
pub fn build_and_sign_orchard_transaction(
    wdb: &mut ZecliWalletDb,
    mnemonic_phrase: &str,
    recipient: &str,
    amount_zatoshis: u64,
    memo: Option<&str>,
    expiry_height: u32,
    preview_fee_zat: u64,
) -> Result<(String, Vec<u8>)> {
    let acct_id = primary_account_id(wdb)?;
    let params = *wdb.params();

    let recipient_addr = ZcashAddress::try_from_encoded(recipient.trim())
        .map_err(|e| ZecliError::Usage(format!("invalid recipient address '{recipient}': {e}")))?;
    let amount = Zatoshis::from_u64(amount_zatoshis)
        .map_err(|e| ZecliError::Usage(format!("invalid zatoshi amount {amount_zatoshis}: {e}")))?;
    let memo_bytes = match memo {
        Some(m) => Some(
            MemoBytes::from_bytes(m.as_bytes())
                .map_err(|e| ZecliError::Usage(format!("invalid memo bytes: {e}")))?,
        ),
        None => None,
    };

    let payment = Payment::new(recipient_addr, Some(amount), memo_bytes, None, None, vec![])
        .map_err(|e| ZecliError::Usage(format!("failed to construct ZIP-321 payment: {e}")))?;
    let request = TransactionRequest::new(vec![payment])
        .map_err(|e| ZecliError::Usage(format!("failed to construct transaction request: {e}")))?;

    let preferred_change_pool = if zcash_protocol::consensus::Parameters::is_nu_active(
        &params,
        zcash_protocol::consensus::NetworkUpgrade::Nu6_3,
        BlockHeight::from_u32(expiry_height),
    ) {
        ShieldedPool::Ironwood
    } else {
        ShieldedPool::Orchard
    };
    let change_strategy = SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        preferred_change_pool,
        DustOutputPolicy::default(),
    );
    let input_selector = GreedyInputSelector::new();
    let spend_policy = SpendPolicy::shielded_pools([ShieldedPool::Ironwood, ShieldedPool::Orchard]);

    let proposal = propose_transfer::<_, _, _, _, std::convert::Infallible>(
        wdb,
        &params,
        acct_id,
        &input_selector,
        &change_strategy,
        request,
        ConfirmationsPolicy::default(),
        &spend_policy,
        zcash_client_backend::proposal::MaxTransactionSize::ZIP_273_DEFAULT,
        None,
        None,
    )
    .map_err(|e| ZecliError::Usage(format!("failed to propose Orchard transfer: {e}")))?;

    // Enforce strict fee-change verification before signing.
    let actual_fee: u64 = proposal
        .steps()
        .iter()
        .map(|s| u64::from(s.balance().fee_required()))
        .fold(0u64, u64::saturating_add);
    verify_fee_unchanged(preview_fee_zat, actual_fee)?;

    let mnemonic = Mnemonic::<English>::from_phrase(mnemonic_phrase)
        .map_err(|e| ZecliError::Auth(format!("invalid vault mnemonic: {e}")))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let usk = UnifiedSpendingKey::from_seed(&params, seed.as_slice(), zip32::AccountId::ZERO)
        .map_err(|e| ZecliError::Auth(format!("failed to derive UnifiedSpendingKey: {e}")))?;
    let spending_keys = SpendingKeys::from_unified_spending_key(usk);

    let mut rng = OsCsprng;
    let prover = OrchardOnlySaplingProver;
    let txids = create_proposed_transactions::<
        _,
        _,
        std::convert::Infallible,
        _,
        std::convert::Infallible,
        _,
    >(
        wdb,
        &params,
        &SystemClock,
        &mut rng,
        &prover,
        &prover,
        &spending_keys,
        OvkPolicy::Sender,
        &proposal,
        Some(BlockHeight::from_u32(expiry_height)),
    )
    .map_err(|e| {
        ZecliError::Storage(format!("failed to prove and sign Orchard transaction: {e}"))
    })?;

    if txids.len() != 1 {
        return Err(ZecliError::Usage(format!(
            "multi-step proposals ({} transactions) are not supported in single-tx send",
            txids.len()
        )));
    }

    let txid = *txids.first();
    let tx = wdb
        .get_transaction(txid)
        .map_err(|e| ZecliError::Storage(format!("failed to reload signed transaction: {e}")))?
        .ok_or_else(|| ZecliError::Storage("signed transaction missing from wallet DB".into()))?;

    let mut raw_bytes = Vec::new();
    tx.write(&mut raw_bytes)
        .map_err(|e| ZecliError::Storage(format!("failed to serialize signed transaction: {e}")))?;

    Ok((txid.to_string(), raw_bytes))
}

/// Propose, prove, and sign isolated transparent-to-Orchard shielding transactions (one per transparent
/// address so ephemeral transparent addresses are never linked on-chain).
pub fn build_and_sign_shielding_transactions(
    wdb: &mut ZecliWalletDb,
    mnemonic_phrase: &str,
    expiry_height: u32,
) -> Result<Vec<(String, Vec<u8>)>> {
    use zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector;
    use zcash_client_backend::data_api::wallet::propose_shielding;

    let acct_id = primary_account_id(wdb)?;
    let params = *wdb.params();
    let receivers = wdb
        .get_transparent_receivers(acct_id, true, true)
        .map_err(|e| ZecliError::Storage(format!("failed to list transparent receivers: {e}")))?;

    let mnemonic = Mnemonic::<English>::from_phrase(mnemonic_phrase)
        .map_err(|e| ZecliError::Auth(format!("invalid vault mnemonic: {e}")))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let usk = UnifiedSpendingKey::from_seed(&params, seed.as_slice(), zip32::AccountId::ZERO)
        .map_err(|e| ZecliError::Auth(format!("failed to derive UnifiedSpendingKey: {e}")))?;
    let spending_keys = SpendingKeys::from_unified_spending_key(usk);

    let preferred_change_pool = if zcash_protocol::consensus::Parameters::is_nu_active(
        &params,
        zcash_protocol::consensus::NetworkUpgrade::Nu6_3,
        BlockHeight::from_u32(expiry_height),
    ) {
        ShieldedPool::Ironwood
    } else {
        ShieldedPool::Orchard
    };
    let change_strategy = SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        preferred_change_pool,
        DustOutputPolicy::default(),
    );
    let input_selector = GreedyInputSelector::new();
    let threshold = Zatoshis::const_from_u64(10_001);
    let mut rng = OsCsprng;
    let prover = OrchardOnlySaplingProver;

    let mut signed = Vec::new();
    // Shield each transparent receiver in its own separate proposal so distinct ephemeral addresses never link.
    for taddr in receivers.keys() {
        let proposal = match propose_shielding::<_, _, _, _, std::convert::Infallible>(
            wdb,
            &params,
            &input_selector,
            &change_strategy,
            threshold,
            &[*taddr],
            acct_id,
            ConfirmationsPolicy::default(),
            zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs,
            zcash_client_backend::proposal::MaxTransactionSize::ZIP_273_DEFAULT,
            None,
        ) {
            Ok(p) => p,
            Err(_) => continue,
        };

        let txids = create_proposed_transactions::<
            _,
            _,
            std::convert::Infallible,
            _,
            std::convert::Infallible,
            _,
        >(
            wdb,
            &params,
            &SystemClock,
            &mut rng,
            &prover,
            &prover,
            &spending_keys,
            OvkPolicy::Sender,
            &proposal,
            Some(BlockHeight::from_u32(expiry_height)),
        )
        .map_err(|e| ZecliError::Storage(format!("failed to sign shielding transaction: {e}")))?;

        for txid in txids {
            let tx = wdb
                .get_transaction(txid)
                .map_err(|e| ZecliError::Storage(format!("failed to reload shielding tx: {e}")))?
                .ok_or_else(|| ZecliError::Storage("signed shielding tx missing from DB".into()))?;
            let mut raw = Vec::new();
            tx.write(&mut raw).map_err(|e| {
                ZecliError::Storage(format!("failed to serialize shielding tx: {e}"))
            })?;
            signed.push((txid.to_string(), raw));
        }
    }

    if signed.is_empty() {
        return Err(ZecliError::Usage(
            "no confirmed transparent UTXOs above shielding threshold available".into(),
        ));
    }
    Ok(signed)
}

/// Broadcast a raw signed Zcash transaction through a verified lightwalletd client,
/// sanitizing any server error_message before printing.
pub async fn broadcast_raw_tx(client: &mut dyn LwdClient, raw_tx_bytes: Vec<u8>) -> Result<()> {
    let resp = client
        .send_transaction(RawTransaction {
            data: raw_tx_bytes,
            height: 0,
        })
        .await?;

    if resp.error_code != 0 {
        let clean_err = sanitize_untrusted_text(&resp.error_message);
        return Err(ZecliError::Network(format!(
            "lightwalletd rejected transaction broadcast (code {}): {}",
            resp.error_code, clean_err
        )));
    }
    Ok(())
}

/// Broadcast a signed transaction and record the committed spend in the encrypted rolling 24h ledger.
pub async fn broadcast_and_record_spend(
    client: &mut dyn LwdClient,
    conn: &Connection,
    preview: &SendPreview,
    txid: String,
    raw_tx_bytes: Vec<u8>,
    ledger_destination: &str,
    spend_kind: &str,
) -> Result<BroadcastResult> {
    broadcast_raw_tx(client, raw_tx_bytes).await?;
    record_spend(
        conn,
        &txid,
        preview.amount_zat,
        ledger_destination,
        spend_kind,
        Utc::now().timestamp(),
    )?;

    Ok(BroadcastResult {
        txid,
        amount_zat: preview.amount_zat,
        amount_zec: preview.amount_zec.clone(),
        fee_zat: preview.fee_zat,
        fee_zec: preview.fee_zec.clone(),
        expiry_height: preview.expiry_height,
        recipient: preview.recipient.clone(),
    })
}
