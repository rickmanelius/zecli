use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::fs_security::{reject_if_symlink, write_private_file_atomic};
use crate::output::format_zatoshis;
use crate::policy::ledger::rolling_24h_spend_zatoshis;
use crate::policy::rules::{evaluate_policy, load_policy};
use crate::sanitize::sanitize_untrusted_text;
use crate::send::builder::verify_fee_unchanged;
use crate::storage::db::{NetworkParams, OsCsprng, ZecliWalletDb};
use crate::sync::backend::{branch_id_name, format_branch_id};
use crate::wallet::address::primary_account_id;
use bip0039::{English, Mnemonic};
use chrono::Utc;
use clap::ValueEnum;
use pczt::Pczt;
use pczt::roles::combiner::Combiner;
use pczt::roles::prover::Prover;
use pczt::roles::signer::{Error as SignerError, Signer};
use pczt::roles::spend_finalizer::SpendFinalizer;
use pczt::roles::tx_extractor::TransactionExtractor;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zcash_address::ZcashAddress;
use zcash_client_backend::data_api::WalletRead;
use zcash_client_backend::data_api::wallet::input_selection::{GreedyInputSelector, SpendPolicy};
use zcash_client_backend::data_api::wallet::{
    ConfirmationsPolicy, SignerView, create_pczt_from_proposal,
    extract_and_store_transaction_from_pczt, propose_transfer, redact_pczt_for_signer,
};
use zcash_client_backend::fees::{
    DustOutputPolicy, StandardFeeRule, standard::SingleOutputChangeStrategy,
};
use zcash_client_backend::wallet::OvkPolicy;
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_client_sqlite::util::SystemClock;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_primitives::transaction::builder::BundlePadding;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zeroize::Zeroizing;

/// Upper bound for reading an untrusted `.pczt` file from disk (16 MiB).
pub const MAX_PCZT_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Redaction view for exporting a PCZT to an air-gapped or hardware signer (ZIP-374).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum PcztSignerViewMode {
    /// Retain full metadata while stripping witnesses, dummy keys, and wallet-private tags.
    Full,
    /// Minimal compact payload for constrained hardware signers (strips proofs and V6 anchors).
    Compact,
}

impl From<PcztSignerViewMode> for SignerView {
    fn from(mode: PcztSignerViewMode) -> Self {
        match mode {
            PcztSignerViewMode::Full => SignerView::Full,
            PcztSignerViewMode::Compact => SignerView::Compact,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PcztRecipientOutput {
    pub pool: String,
    pub address: String,
    pub value_zat: u64,
    pub value_zec: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PcztInspection {
    pub fingerprint_blake2b: String,
    pub byte_len: usize,
    pub tx_version: u32,
    pub consensus_branch_id: String,
    pub active_upgrade: String,
    pub expiry_height: u32,
    pub coin_type: u32,
    pub transparent_inputs: usize,
    pub transparent_outputs: usize,
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
    pub orchard_actions: usize,
    pub ironwood_actions: usize,
    pub orchard_signed_actions: usize,
    pub ironwood_signed_actions: usize,
    pub orchard_proof_present: bool,
    pub ironwood_proof_present: bool,
    pub requires_orchard_proof: bool,
    pub requires_ironwood_proof: bool,
    pub requires_sapling_proofs: bool,
    pub ready_to_extract: bool,
    pub outputs: Vec<PcztRecipientOutput>,
    pub total_external_output_zat: u64,
    pub total_external_output_zec: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcztCreateResult {
    pub wallet: String,
    pub network: WalletNetwork,
    pub output_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_view_path: Option<String>,
    pub fee_zat: u64,
    pub fee_zec: String,
    pub inspection: PcztInspection,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcztSignResult {
    pub wallet: String,
    pub signer_kind: String,
    pub output_path: String,
    pub proved: bool,
    pub policy_checked: bool,
    pub inspection: PcztInspection,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcztBroadcastResult {
    pub txid: String,
    pub raw_tx_bytes: usize,
    pub dry_run: bool,
    pub broadcasted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_in_wallet: Option<String>,
    pub inspection: PcztInspection,
}

/// Abstract signer boundary for ZIP-374 PCZTs so local vault signers, isolated signer processes,
/// and future hardware wallets plug into the exact same verification and signing pipeline.
pub trait PcztSigner {
    fn signer_kind(&self) -> &'static str;
    fn sign_pczt(&self, pczt: Pczt, network: WalletNetwork) -> Result<Pczt>;
}

/// Local vault-backed PCZT signer holding the mnemonic strictly in zeroized memory.
pub struct LocalVaultPcztSigner {
    mnemonic_phrase: Zeroizing<String>,
}

impl std::fmt::Debug for LocalVaultPcztSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVaultPcztSigner")
            .field("mnemonic_phrase", &"[REDACTED]")
            .finish()
    }
}

impl LocalVaultPcztSigner {
    pub fn new(mnemonic_phrase: impl Into<String>) -> Self {
        Self {
            mnemonic_phrase: Zeroizing::new(mnemonic_phrase.into()),
        }
    }
}

impl PcztSigner for LocalVaultPcztSigner {
    fn signer_kind(&self) -> &'static str {
        "local-vault"
    }

    fn sign_pczt(&self, pczt: Pczt, network: WalletNetwork) -> Result<Pczt> {
        let params = NetworkParams::from(network);
        let mnemonic = Mnemonic::<English>::from_phrase(self.mnemonic_phrase.as_str())
            .map_err(|e| ZecliError::Auth(format!("invalid vault mnemonic: {e}")))?;
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let usk = UnifiedSpendingKey::from_seed(&params, seed.as_slice(), zip32::AccountId::ZERO)
            .map_err(|e| {
            ZecliError::Auth(format!("failed to derive UnifiedSpendingKey: {e}"))
        })?;
        let orchard_sk = usk.orchard().ok_or_else(|| {
            ZecliError::Auth("wallet spending key does not contain an Orchard spending key".into())
        })?;
        let ask = orchard::keys::SpendAuthorizingKey::from(orchard_sk);

        let orchard_count = pczt.orchard().actions().len();
        let ironwood_count = pczt.ironwood().actions().len();

        let mut signer = Signer::new(pczt, params.network_type()).map_err(|e| {
            ZecliError::Usage(format!(
                "failed to initialize ZIP-374 Signer role: {}",
                sanitize_untrusted_text(&format!("{e:?}"))
            ))
        })?;

        for idx in 0..orchard_count {
            match signer.sign_orchard(OsCsprng, idx, &ask) {
                Ok(()) => {}
                // Dummy spends (already signed with no alpha) or foreign-key actions are skipped.
                Err(SignerError::OrchardSign(
                    orchard::pczt::SignerError::WrongSpendAuthorizingKey
                    | orchard::pczt::SignerError::MissingSpendAuthRandomizer,
                )) => {}
                Err(e) => {
                    return Err(ZecliError::Auth(format!(
                        "failed to sign Orchard action {idx}: {}",
                        sanitize_untrusted_text(&format!("{e:?}"))
                    )));
                }
            }
        }

        for idx in 0..ironwood_count {
            match signer.sign_ironwood(OsCsprng, idx, &ask) {
                Ok(()) => {}
                Err(SignerError::IronwoodSign(
                    orchard::pczt::SignerError::WrongSpendAuthorizingKey
                    | orchard::pczt::SignerError::MissingSpendAuthRandomizer,
                )) => {}
                Err(e) => {
                    return Err(ZecliError::Auth(format!(
                        "failed to sign Ironwood action {idx}: {}",
                        sanitize_untrusted_text(&format!("{e:?}"))
                    )));
                }
            }
        }

        Ok(signer.finish())
    }
}

/// Compute a deterministic BLAKE2b-256 fingerprint over serialized ZIP-374 PCZT bytes.
pub fn fingerprint_pczt_bytes(bytes: &[u8]) -> String {
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"zecli_pczt_v1___")
        .hash(bytes);
    hex::encode(hash.as_bytes())
}

/// Serialize a PCZT to canonical ZIP-374 wire bytes.
pub fn serialize_pczt(pczt: Pczt) -> Result<Vec<u8>> {
    pczt.serialize().map_err(|e| {
        ZecliError::Storage(format!(
            "failed to serialize PCZT: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })
}

/// Parse and structurally validate ZIP-374 PCZT wire bytes.
pub fn parse_pczt(bytes: &[u8]) -> Result<Pczt> {
    if bytes.is_empty() {
        return Err(ZecliError::Usage("PCZT input is empty".into()));
    }
    if bytes.len() > MAX_PCZT_FILE_BYTES {
        return Err(ZecliError::Usage(format!(
            "PCZT input ({} bytes) exceeds maximum allowed size ({MAX_PCZT_FILE_BYTES} bytes)",
            bytes.len()
        )));
    }
    let pczt = Pczt::parse(bytes).map_err(|e| {
        ZecliError::Usage(format!(
            "invalid ZIP-374 PCZT binary: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })?;
    let prover = Prover::new(pczt).map_err(|e| {
        ZecliError::Usage(format!(
            "PCZT failed structural validation: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })?;
    Ok(prover.finish())
}

/// Read and validate a `.pczt` file safely (rejecting symlinks and oversized payloads).
pub fn read_pczt_file(path: &Path) -> Result<(Pczt, Vec<u8>)> {
    reject_if_symlink(path)?;
    let meta = std::fs::metadata(path).map_err(|e| {
        ZecliError::Usage(format!(
            "failed to inspect PCZT file '{}': {e}",
            path.display()
        ))
    })?;
    if meta.len() > MAX_PCZT_FILE_BYTES as u64 {
        return Err(ZecliError::Usage(format!(
            "PCZT file '{}' ({} bytes) exceeds maximum allowed size ({MAX_PCZT_FILE_BYTES} bytes)",
            path.display(),
            meta.len()
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        ZecliError::Usage(format!(
            "failed to read PCZT file '{}': {e}",
            path.display()
        ))
    })?;
    let pczt = parse_pczt(&bytes)?;
    Ok((pczt, bytes))
}

/// Atomically write a `.pczt` file with owner-only filesystem permissions (rejecting symlinks).
pub fn write_pczt_file(path: &Path, pczt: Pczt) -> Result<(Vec<u8>, PcztInspection)> {
    let bytes = serialize_pczt(pczt)?;
    write_private_file_atomic(path, &bytes)?;
    let parsed = parse_pczt(&bytes)?;
    let inspection = inspect_pczt(&parsed, &bytes)?;
    Ok((bytes, inspection))
}

/// Produce a structured, sanitized inspection summary for any valid ZIP-374 PCZT.
pub fn inspect_pczt(pczt: &Pczt, raw_bytes: &[u8]) -> Result<PcztInspection> {
    let global = pczt.global();
    let branch_val = *global.consensus_branch_id();
    let (branch_hex, active_upgrade) = match BranchId::try_from(branch_val) {
        Ok(b) => (format_branch_id(b), branch_id_name(b).to_string()),
        Err(_) => (format!("{branch_val:08x}"), "unknown".to_string()),
    };

    let prover = Prover::new(pczt.clone()).map_err(|e| {
        ZecliError::Usage(format!(
            "PCZT failed invariant check: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })?;
    let requires_orchard_proof = prover.requires_orchard_proof();
    let requires_ironwood_proof = prover.requires_ironwood_proof();
    let requires_sapling_proofs = prover.requires_sapling_proofs();

    let orchard_actions = pczt.orchard().actions().len();
    let ironwood_actions = pczt.ironwood().actions().len();
    let orchard_signed_actions = pczt
        .orchard()
        .actions()
        .iter()
        .filter(|a| a.spend().spend_auth_sig().is_some())
        .count();
    let ironwood_signed_actions = pczt
        .ironwood()
        .actions()
        .iter()
        .filter(|a| a.spend().spend_auth_sig().is_some())
        .count();

    let orchard_proof_present = orchard_actions > 0 && !requires_orchard_proof;
    let ironwood_proof_present = ironwood_actions > 0 && !requires_ironwood_proof;

    let mut outputs = Vec::new();
    let mut total_external_output_zat: u64 = 0;

    for out in pczt.transparent().outputs() {
        let addr = out
            .user_address()
            .as_deref()
            .map(sanitize_untrusted_text)
            .unwrap_or_else(|| "<transparent-script>".to_string());
        let val = *out.value();
        total_external_output_zat = total_external_output_zat.saturating_add(val);
        outputs.push(PcztRecipientOutput {
            pool: "transparent".to_string(),
            address: addr,
            value_zat: val,
            value_zec: format_zatoshis(val),
        });
    }

    for action in pczt.orchard().actions() {
        if let Some(addr) = action.output().user_address().as_deref() {
            let val = action.output().value().unwrap_or(0);
            total_external_output_zat = total_external_output_zat.saturating_add(val);
            outputs.push(PcztRecipientOutput {
                pool: "orchard".to_string(),
                address: sanitize_untrusted_text(addr),
                value_zat: val,
                value_zec: format_zatoshis(val),
            });
        }
    }

    for action in pczt.ironwood().actions() {
        if let Some(addr) = action.output().user_address().as_deref() {
            let val = action.output().value().unwrap_or(0);
            total_external_output_zat = total_external_output_zat.saturating_add(val);
            outputs.push(PcztRecipientOutput {
                pool: "ironwood".to_string(),
                address: sanitize_untrusted_text(addr),
                value_zat: val,
                value_zec: format_zatoshis(val),
            });
        }
    }

    let all_orchard_signed = orchard_signed_actions == orchard_actions;
    let all_ironwood_signed = ironwood_signed_actions == ironwood_actions;
    let ready_to_extract = !requires_orchard_proof
        && !requires_ironwood_proof
        && !requires_sapling_proofs
        && all_orchard_signed
        && all_ironwood_signed;

    Ok(PcztInspection {
        fingerprint_blake2b: fingerprint_pczt_bytes(raw_bytes),
        byte_len: raw_bytes.len(),
        tx_version: *global.tx_version(),
        consensus_branch_id: branch_hex,
        active_upgrade,
        expiry_height: *global.expiry_height(),
        coin_type: *global.coin_type(),
        transparent_inputs: pczt.transparent().inputs().len(),
        transparent_outputs: pczt.transparent().outputs().len(),
        sapling_spends: pczt.sapling().spends().len(),
        sapling_outputs: pczt.sapling().outputs().len(),
        orchard_actions,
        ironwood_actions,
        orchard_signed_actions,
        ironwood_signed_actions,
        orchard_proof_present,
        ironwood_proof_present,
        requires_orchard_proof,
        requires_ironwood_proof,
        requires_sapling_proofs,
        ready_to_extract,
        outputs,
        total_external_output_zat,
        total_external_output_zec: format_zatoshis(total_external_output_zat),
    })
}

/// Phase 1 (Planner role): Construct an unsigned ZIP-374 PCZT from any wallet (including
/// watch-only UFVK wallets with zero spending keys).
#[allow(clippy::too_many_arguments)]
pub fn create_orchard_pczt(
    wdb: &mut ZecliWalletDb,
    recipient: &str,
    amount_zatoshis: u64,
    memo: Option<&str>,
    expiry_height: u32,
    expected_fee_zat: Option<u64>,
) -> Result<(Pczt, u64)> {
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

    let preferred_change_pool = if Parameters::is_nu_active(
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
    .map_err(|e| ZecliError::Usage(format!("failed to propose PCZT transfer: {e}")))?;

    let actual_fee: u64 = proposal
        .steps()
        .iter()
        .map(|s| u64::from(s.balance().fee_required()))
        .fold(0u64, u64::saturating_add);
    if let Some(preview_fee) = expected_fee_zat {
        verify_fee_unchanged(preview_fee, actual_fee)?;
    }

    let mut rng = OsCsprng;
    let pczt = create_pczt_from_proposal::<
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
        acct_id,
        OvkPolicy::Sender,
        &proposal,
        Some(BlockHeight::from_u32(expiry_height)),
        BundlePadding::DEFAULT,
    )
    .map_err(|e| ZecliError::Storage(format!("failed to build ZIP-374 PCZT: {e}")))?;

    Ok((pczt, actual_fee))
}

/// Produce a redacted PCZT view safe to hand to an external or hardware signer.
pub fn redact_for_external_signer(pczt: &Pczt, mode: PcztSignerViewMode) -> Pczt {
    redact_pczt_for_signer(pczt, SignerView::from(mode))
}

/// Enforce the signer wallet's soft spending guardrails against every explicit external recipient
/// inside a PCZT BEFORE touching spend authorizing keys.
pub fn enforce_signer_policy(conn: &Connection, inspection: &PcztInspection) -> Result<()> {
    let policy = load_policy(conn)?;
    if policy.is_empty() {
        return Ok(());
    }
    let recent_24h = rolling_24h_spend_zatoshis(conn, Utc::now().timestamp())?;
    if inspection.outputs.is_empty() {
        return Err(ZecliError::Policy {
            rule: "unverifiable_pczt_outputs".into(),
            limit: "explicit external recipient outputs required under active policy".into(),
            attempted: "0 inspectable outputs".into(),
        });
    }
    for out in &inspection.outputs {
        evaluate_policy(&policy, recent_24h, out.value_zat, &out.address)?;
    }
    // Also check aggregate external spend against per-tx and 24h limits when multiple outputs exist.
    if inspection.outputs.len() > 1 {
        let first_addr = inspection.outputs[0].address.as_str();
        evaluate_policy(
            &policy,
            recent_24h,
            inspection.total_external_output_zat,
            first_addr,
        )?;
    }
    Ok(())
}

/// Phase 3a (Prover role): Generate Halo2 Orchard and/or Ironwood proofs without spending keys.
pub fn prove_pczt(pczt: Pczt) -> Result<Pczt> {
    let branch_val = *pczt.global().consensus_branch_id();
    let circuit_version = match BranchId::try_from(branch_val) {
        Ok(BranchId::Nu6_3 | BranchId::Nu7 | BranchId::Nu8) => {
            orchard::circuit::OrchardCircuitVersion::PostNu6_3
        }
        _ => orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2,
    };

    let mut prover = Prover::new(pczt).map_err(|e| {
        ZecliError::Usage(format!(
            "PCZT failed Prover validation: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })?;
    if prover.requires_sapling_proofs() {
        return Err(ZecliError::Usage(
            "Sapling PCZT proving is disabled (zecli operates in Orchard/Ironwood shielded mode)"
                .into(),
        ));
    }

    let needs_orchard = prover.requires_orchard_proof();
    let needs_ironwood = prover.requires_ironwood_proof();
    if needs_orchard || needs_ironwood {
        if needs_orchard {
            let pk = orchard::circuit::ProvingKey::build(circuit_version);
            prover = prover.create_orchard_proof(OsCsprng, &pk).map_err(|e| {
                ZecliError::Storage(format!(
                    "failed to create Orchard PCZT proof: {}",
                    sanitize_untrusted_text(&format!("{e:?}"))
                ))
            })?;
        }
        if needs_ironwood {
            let pk = orchard::circuit::ProvingKey::build(
                orchard::circuit::OrchardCircuitVersion::PostNu6_3,
            );
            prover = prover.create_ironwood_proof(OsCsprng, &pk).map_err(|e| {
                ZecliError::Storage(format!(
                    "failed to create Ironwood PCZT proof: {}",
                    sanitize_untrusted_text(&format!("{e:?}"))
                ))
            })?;
        }
    }

    Ok(prover.finish())
}

/// Phase 3b (Combiner role): Merge multiple PCZTs representing the same transaction (for example,
/// a proved PCZT from a watch-only planner + a signed PCZT from an air-gapped/hardware signer).
pub fn combine_pczts(pczts: Vec<Pczt>) -> Result<Pczt> {
    if pczts.len() < 2 {
        return Err(ZecliError::Usage(
            "combining PCZTs requires at least two input `.pczt` files".into(),
        ));
    }
    Combiner::new(pczts).combine().map_err(|e| {
        ZecliError::Usage(format!(
            "failed to combine PCZTs: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })
}

/// Phase 4 (Transaction Extractor role): Finalize spends, verify proofs & signatures, and extract
/// a consensus-valid serialized Zcash transaction without requiring any wallet database.
pub fn extract_pczt_transaction(pczt: Pczt) -> Result<(String, Vec<u8>)> {
    let finalized = SpendFinalizer::new(pczt).finalize_spends().map_err(|e| {
        ZecliError::Usage(format!(
            "PCZT spend finalization failed: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })?;

    let tx = TransactionExtractor::new(finalized)
        .extract(OsCsprng)
        .map_err(|e| {
            ZecliError::Usage(format!(
                "PCZT transaction extraction failed (missing proofs or signatures): {}",
                sanitize_untrusted_text(&format!("{e:?}"))
            ))
        })?;

    let txid = tx.txid().to_string();
    let mut raw_bytes = Vec::new();
    tx.write(&mut raw_bytes)
        .map_err(|e| ZecliError::Storage(format!("failed to serialize extracted tx: {e}")))?;
    Ok((txid, raw_bytes))
}

/// Phase 4 (Wallet-integrated Extractor): Extract a fully proved & signed PCZT, persist the sent
/// transaction into the encrypted `WalletDb` (works on watch-only UFVK wallets too!), and return
/// `(txid, raw_tx_bytes)`.
pub fn extract_and_store_pczt_transaction(
    wdb: &mut ZecliWalletDb,
    pczt: Pczt,
) -> Result<(String, Vec<u8>)> {
    let mut rng = OsCsprng;
    let txid = extract_and_store_transaction_from_pczt::<_, ()>(
        wdb,
        &SystemClock,
        &mut rng,
        pczt,
        None,
        None,
    )
    .map_err(|e| {
        ZecliError::Usage(format!(
            "failed to extract and store transaction from PCZT: {}",
            sanitize_untrusted_text(&format!("{e:?}"))
        ))
    })?;

    let tx = wdb
        .get_transaction(txid)
        .map_err(|e| ZecliError::Storage(format!("failed to reload extracted tx: {e}")))?
        .ok_or_else(|| ZecliError::Storage("extracted tx missing from wallet DB".into()))?;
    let mut raw_bytes = Vec::new();
    tx.write(&mut raw_bytes)
        .map_err(|e| ZecliError::Storage(format!("failed to serialize extracted tx: {e}")))?;
    Ok((txid.to_string(), raw_bytes))
}
