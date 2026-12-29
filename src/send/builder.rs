use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::output::format_zatoshis;
use crate::policy::ledger::rolling_24h_spend_zatoshis;
use crate::policy::rules::{evaluate_policy, load_policy};
use crate::sync::scanner::compute_bounded_expiry_height_for_network;
use crate::wallet::address::{ParsedAddress, parse_address};
use chrono::Utc;
use rusqlite::Connection;
use serde::Serialize;
use std::collections::BTreeMap;

/// ZIP-317 marginal fee per logical action (5,000 zatoshis) with grace-window minimum of 2 actions (10,000 zatoshis).
pub const ZIP317_MIN_FEE_ZATOSHIS: u64 = 10_000;
pub const MAX_MEMO_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAmount {
    Exact(u64),
    MaxAmount,
}

#[derive(Debug, Clone)]
pub struct SendPlanInput {
    pub wallet_name: String,
    pub network: WalletNetwork,
    pub recipient: String,
    pub amount: SendAmount,
    pub memo: Option<String>,
    pub dry_run: bool,
    /// Optional logical destination used for policy allowlist checks (e.g. `base:USDC:0x...` for swaps).
    pub policy_destination_override: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SendPreview {
    pub wallet: String,
    pub network: WalletNetwork,
    pub recipient: String,
    pub recipient_kind: String,
    pub target_pool: String,
    pub amount_zat: u64,
    pub amount_zec: String,
    pub fee_zat: u64,
    pub fee_zec: String,
    pub total_debit_zat: u64,
    pub total_debit_zec: String,
    pub expiry_height: u32,
    pub policy_passed: bool,
    pub dry_run: bool,
}

/// Validate recipient address network, v0.1 Orchard-only spend/output support, memo eligibility, and byte budget.
pub fn validate_recipient_and_memo(
    recipient: &str,
    wallet_network: WalletNetwork,
    memo: Option<&str>,
) -> Result<ParsedAddress> {
    let parsed = parse_address(recipient)?;
    if parsed.network != wallet_network.as_str() {
        return Err(ZecliError::Usage(format!(
            "recipient address network '{}' does not match wallet network '{}'",
            parsed.network,
            wallet_network.as_str()
        )));
    }
    // v0.1 uses Orchard-only Halo2 proving (zero 50MB Sapling param downloads) and single-step broadcasts.
    // Reject Sprout, Sapling-only (without Orchard receiver), and 2-step TEX recipients cleanly upfront.
    let has_orchard = parsed.receivers.iter().any(|r| r == "orchard");
    let is_transparent = matches!(
        parsed.kind.as_str(),
        "transparent_p2pkh" | "transparent_p2sh"
    );
    if !has_orchard && !is_transparent {
        return Err(ZecliError::Usage(format!(
            "recipient kind '{}' is not supported in zecli v0.1; supply an Orchard unified address or transparent address",
            parsed.kind
        )));
    }
    if let Some(m) = memo {
        if !parsed.supports_memo {
            return Err(ZecliError::Usage(format!(
                "memos cannot be attached to {} recipients (shielded receiver required)",
                parsed.kind
            )));
        }
        if m.len() > MAX_MEMO_BYTES {
            return Err(ZecliError::Usage(format!(
                "memo length {} bytes exceeds Zcash maximum of {MAX_MEMO_BYTES} bytes",
                m.len()
            )));
        }
    }
    Ok(parsed)
}

/// Compute exact spend amount and total debit using integer-only checked zatoshi math.
pub fn resolve_send_amount(
    spendable_zat: u64,
    requested: SendAmount,
    fee_zat: u64,
) -> Result<(u64, u64)> {
    match requested {
        SendAmount::MaxAmount => {
            let max_send = spendable_zat.checked_sub(fee_zat).ok_or_else(|| {
                ZecliError::Usage(format!(
                    "insufficient spendable balance ({} ZEC) to cover network fee ({} ZEC)",
                    format_zatoshis(spendable_zat),
                    format_zatoshis(fee_zat)
                ))
            })?;
            if max_send == 0 {
                return Err(ZecliError::Usage(format!(
                    "spendable balance ({} ZEC) equals network fee; nothing left to send",
                    format_zatoshis(spendable_zat)
                )));
            }
            Ok((max_send, spendable_zat))
        }
        SendAmount::Exact(amt) => {
            if amt == 0 {
                return Err(ZecliError::Usage(
                    "send amount must be greater than zero".into(),
                ));
            }
            let total = amt.checked_add(fee_zat).ok_or_else(|| {
                ZecliError::Usage("send amount plus fee overflows u64 zatoshis".into())
            })?;
            if total > spendable_zat {
                return Err(ZecliError::Usage(format!(
                    "insufficient spendable balance: need {} ZEC ({} + {} fee), have {} ZEC",
                    format_zatoshis(total),
                    format_zatoshis(amt),
                    format_zatoshis(fee_zat),
                    format_zatoshis(spendable_zat)
                )));
            }
            Ok((amt, total))
        }
    }
}

/// Enforce fee-change verification before signing so unexpected fee inflation aborts cleanly.
pub fn verify_fee_unchanged(preview_fee_zat: u64, actual_fee_zat: u64) -> Result<()> {
    if actual_fee_zat > preview_fee_zat {
        return Err(ZecliError::Usage(format!(
            "transaction fee changed before signing: previewed {} zatoshis, built {} zatoshis",
            preview_fee_zat, actual_fee_zat
        )));
    }
    Ok(())
}

/// Build and validate a full SendPreview (checks address/network, memo, bounded expiry height,
/// exact zatoshi balance math, and soft wallet spending policies) without locking notes or broadcasting.
pub fn build_send_preview(
    conn: &Connection,
    input: &SendPlanInput,
    spendable_zat: u64,
    reported_tip: u64,
    min_target_height: u32,
    estimated_fee_zat: u64,
) -> Result<SendPreview> {
    let parsed =
        validate_recipient_and_memo(&input.recipient, input.network, input.memo.as_deref())?;
    let expiry =
        compute_bounded_expiry_height_for_network(reported_tip, min_target_height, input.network)?;
    let (amount_zat, total_debit_zat) =
        resolve_send_amount(spendable_zat, input.amount, estimated_fee_zat)?;

    let policy = load_policy(conn)?;
    let recent_24h = rolling_24h_spend_zatoshis(conn, Utc::now().timestamp())?;
    let policy_dest = input
        .policy_destination_override
        .as_deref()
        .unwrap_or(&input.recipient);
    evaluate_policy(&policy, recent_24h, amount_zat, policy_dest)?;

    let params = crate::storage::db::NetworkParams::from(input.network);
    let ironwood_active = zcash_protocol::consensus::Parameters::is_nu_active(
        &params,
        zcash_protocol::consensus::NetworkUpgrade::Nu6_3,
        expiry,
    );
    let target_pool = if parsed.receivers.iter().any(|r| r == "orchard") {
        if ironwood_active {
            "ironwood"
        } else {
            "orchard"
        }
    } else if parsed.receivers.iter().any(|r| r == "sapling") {
        "sapling"
    } else {
        "transparent"
    };

    Ok(SendPreview {
        wallet: input.wallet_name.clone(),
        network: input.network,
        recipient: input.recipient.clone(),
        recipient_kind: parsed.kind,
        target_pool: target_pool.to_string(),
        amount_zat,
        amount_zec: format_zatoshis(amount_zat),
        fee_zat: estimated_fee_zat,
        fee_zec: format_zatoshis(estimated_fee_zat),
        total_debit_zat,
        total_debit_zec: format_zatoshis(total_debit_zat),
        expiry_height: u32::from(expiry),
        policy_passed: true,
        dry_run: input.dry_run,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralUtxoItem {
    pub address: String,
    pub txid: String,
    pub index: u32,
    pub value_zat: u64,
}

/// Partition ephemeral transparent UTXOs strictly one shielding transaction per distinct ephemeral address
/// so separate ephemeral addresses are never linked on-chain.
pub fn plan_ephemeral_shielding_batches(
    utxos: &[EphemeralUtxoItem],
    fee_zat: u64,
) -> Vec<(String, Vec<EphemeralUtxoItem>, u64)> {
    let mut grouped: BTreeMap<String, Vec<EphemeralUtxoItem>> = BTreeMap::new();
    for u in utxos {
        grouped
            .entry(u.address.clone())
            .or_default()
            .push(u.clone());
    }

    grouped
        .into_iter()
        .filter_map(|(addr, items)| {
            let sum: u64 = items
                .iter()
                .map(|i| i.value_zat)
                .fold(0u64, u64::saturating_add);
            if sum > fee_zat {
                Some((addr, items, sum - fee_zat))
            } else {
                None
            }
        })
        .collect()
}
