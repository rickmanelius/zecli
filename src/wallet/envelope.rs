use crate::config::{AuthMode, WalletNetwork, validate_wallet_name};
use crate::error::{Result, ZecliError};
use crate::output::format_zatoshis;
use crate::policy::rules::{WalletPolicy, save_policy};
use crate::sanitize::sanitize_untrusted_text;
use crate::secret::headless::CredentialInputs;
use crate::secret::keychain::CredentialStore;
use crate::send::broadcast::BroadcastResult;
use crate::send::builder::{SendPreview, ZIP317_MIN_FEE_ZATOSHIS};
use crate::storage::db::open_encrypted_connection;
use crate::storage::index::WalletIndex;
use crate::storage::lock::LockKind;
use crate::sync::read_wallet_balance;
use crate::sync::scanner::compute_bounded_expiry_height_for_network;
use crate::wallet::lifecycle::{
    CreatedWalletSummary, create_wallet_with_options, delete_wallet, open_wallet,
};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const ENV_CHILD_PASSWORD: &str = "ZECLI_CHILD_PASSWORD";

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeSummary {
    pub name: String,
    pub parent_wallet: String,
    pub network: WalletNetwork,
    pub auth_mode: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeCreateResult {
    pub child_wallet: String,
    pub parent_wallet: String,
    pub network: WalletNetwork,
    pub auth_mode: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub dry_run: bool,
    pub policy: WalletPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<CreatedWalletSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub funding_preview: Option<SendPreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub funding_tx: Option<BroadcastResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeSweepPreview {
    pub child_wallet: String,
    pub parent_wallet: String,
    pub parent_address: String,
    pub network: WalletNetwork,
    pub spendable_zat: u64,
    pub sweep_amount_zat: u64,
    pub sweep_amount_zec: String,
    pub fee_zat: u64,
    pub fee_zec: String,
    pub expiry_height: u32,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeSweepResult {
    pub child_wallet: String,
    pub parent_wallet: String,
    pub parent_address: String,
    pub network: WalletNetwork,
    pub txid: String,
    pub amount_zat: u64,
    pub amount_zec: String,
    pub fee_zat: u64,
    pub fee_zec: String,
    pub expiry_height: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeRetireResult {
    pub child_wallet: String,
    pub parent_wallet: String,
    pub swept: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sweep_txid: Option<String>,
    pub deleted: bool,
}

/// Resolve credential inputs for a child envelope wallet without accepting literal CLI passwords:
/// 1. Explicit `--child-password-file <path>`
/// 2. `ZECLI_CHILD_PASSWORD` environment variable
/// 3. Fallback to the parent's `CredentialInputs` (common for single-passphrase headless vaults)
pub fn resolve_child_credential_inputs(
    child_password_file: Option<PathBuf>,
    parent_inputs: &CredentialInputs,
) -> CredentialInputs {
    if let Some(path) = child_password_file {
        return CredentialInputs::new(Some(path), false, None, parent_inputs.is_tty);
    }
    if let Ok(env_val) = std::env::var(ENV_CHILD_PASSWORD)
        && !env_val.is_empty()
    {
        return CredentialInputs::new(None, false, Some(env_val), parent_inputs.is_tty);
    }
    parent_inputs.clone()
}

/// List registered capability-scoped child envelopes, optionally filtered by `parent_filter`.
pub fn list_envelopes(
    data_dir: &Path,
    parent_filter: Option<&str>,
) -> Result<Vec<EnvelopeSummary>> {
    let idx = WalletIndex::load(data_dir)?;
    if let Some(parent) = parent_filter
        && idx.find(parent).is_none()
    {
        return Err(ZecliError::NotFound(format!(
            "parent wallet '{parent}' does not exist"
        )));
    }
    let out = idx
        .wallets
        .iter()
        .filter_map(|w| {
            let parent = w.parent_wallet.as_ref()?;
            if let Some(filter) = parent_filter
                && parent != filter
            {
                return None;
            }
            Some(EnvelopeSummary {
                name: w.name.clone(),
                parent_wallet: parent.clone(),
                network: w.network,
                auth_mode: w.auth_mode,
                label: w.envelope_label.clone(),
                created_at: w.created_at,
            })
        })
        .collect();
    Ok(out)
}

/// Create an isolated petty-cash child envelope wallet linked to `parent_name`, inheriting parent
/// network, endpoints, and backend preference, and persisting initial soft spending guardrails.
#[allow(clippy::too_many_arguments)]
pub fn create_scoped_envelope_wallet(
    data_dir: &Path,
    parent_name: &str,
    child_name: &str,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    label: Option<String>,
    policy: &WalletPolicy,
    cred_store: &dyn CredentialStore,
    child_cred_inputs: &CredentialInputs,
) -> Result<(CreatedWalletSummary, WalletPolicy)> {
    validate_wallet_name(child_name)?;
    if child_name == parent_name {
        return Err(ZecliError::Usage(
            "child envelope name must differ from parent wallet name".into(),
        ));
    }

    let idx = WalletIndex::load(data_dir)?;
    let parent = idx
        .find(parent_name)
        .ok_or_else(|| {
            ZecliError::NotFound(format!("parent wallet '{parent_name}' does not exist"))
        })?
        .clone();
    if parent.watch_only {
        return Err(ZecliError::Usage(format!(
            "parent wallet '{parent_name}' is watch-only and cannot sponsor petty-cash envelopes"
        )));
    }
    if idx.find(child_name).is_some() {
        return Err(ZecliError::Usage(format!(
            "wallet '{child_name}' already exists"
        )));
    }

    let clean_label = label
        .map(|l| sanitize_untrusted_text(l.trim()))
        .filter(|l| !l.is_empty());

    let summary = create_wallet_with_options(
        data_dir,
        child_name,
        parent.network,
        auth_mode,
        birthday,
        treestate,
        parent.lwd_url.clone(),
        parent.lwd_fallbacks.clone(),
        cred_store,
        child_cred_inputs,
    )?;

    // Link lineage and inherit backend mode atomically; clean up child if linking fails.
    let link_res = WalletIndex::with_exclusive_lock(data_dir, |idx| {
        idx.set_parent_envelope(child_name, parent_name, clean_label.clone())?;
        if let Some(backend) = parent.backend {
            idx.set_backend(child_name, Some(backend))?;
        }
        Ok(())
    });
    if let Err(err) = link_res {
        let _ = delete_wallet(data_dir, child_name, cred_store);
        return Err(err);
    }

    let applied_policy = if !policy.is_empty() {
        let opened = open_wallet(
            data_dir,
            Some(child_name),
            LockKind::Exclusive,
            cred_store,
            child_cred_inputs,
        )?;
        let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
        save_policy(&conn, policy)?
    } else {
        WalletPolicy::default()
    };

    Ok((summary, applied_policy))
}

/// Compute a deterministic, integer-zatoshi sweep preview returning all spendable funds from a
/// child envelope back to its parent wallet's shielded address.
#[allow(clippy::too_many_arguments)]
pub fn plan_envelope_sweep(
    child_name: &str,
    parent_name: &str,
    parent_address: &str,
    network: WalletNetwork,
    spendable_zat: u64,
    reported_tip: u64,
    min_target_height: u32,
    fee_zat: u64,
) -> Result<EnvelopeSweepPreview> {
    let sweep_amount_zat = spendable_zat.checked_sub(fee_zat).ok_or_else(|| {
        ZecliError::Usage(format!(
            "child envelope '{child_name}' spendable balance ({} ZEC) does not cover ZIP-317 fee ({} ZEC)",
            format_zatoshis(spendable_zat),
            format_zatoshis(fee_zat)
        ))
    })?;
    if sweep_amount_zat == 0 {
        return Err(ZecliError::Usage(format!(
            "child envelope '{child_name}' has zero sweepable funds after fee ({} ZEC)",
            format_zatoshis(fee_zat)
        )));
    }
    let expiry =
        compute_bounded_expiry_height_for_network(reported_tip, min_target_height, network)?;
    Ok(EnvelopeSweepPreview {
        child_wallet: child_name.to_string(),
        parent_wallet: parent_name.to_string(),
        parent_address: parent_address.to_string(),
        network,
        spendable_zat,
        sweep_amount_zat,
        sweep_amount_zec: format_zatoshis(sweep_amount_zat),
        fee_zat,
        fee_zec: format_zatoshis(fee_zat),
        expiry_height: u32::from(expiry),
        dry_run: true,
    })
}

/// Safely retire and delete a child envelope wallet after verifying its lineage and checking that
/// no un-swept funds remain unless `force_nonempty` is explicitly set.
pub fn retire_envelope_wallet(
    data_dir: &Path,
    child_name: &str,
    confirmed: bool,
    force_nonempty: bool,
    sweep_txid: Option<String>,
    cred_store: &dyn CredentialStore,
    child_cred_inputs: &CredentialInputs,
) -> Result<EnvelopeRetireResult> {
    if !confirmed {
        return Err(ZecliError::Usage(
            "retiring a child envelope is destructive; pass `--yes` to confirm".into(),
        ));
    }

    let idx = WalletIndex::load(data_dir)?;
    let entry = idx
        .find(child_name)
        .ok_or_else(|| ZecliError::NotFound(format!("wallet '{child_name}' does not exist")))?
        .clone();
    let parent_wallet = entry.parent_wallet.ok_or_else(|| {
        ZecliError::Usage(format!(
            "wallet '{child_name}' is not a child petty-cash envelope; use `zecli wallet delete` for root wallets"
        ))
    })?;

    if !force_nonempty && sweep_txid.is_none() {
        let opened = open_wallet(
            data_dir,
            Some(child_name),
            LockKind::Shared,
            cred_store,
            child_cred_inputs,
        )?;
        let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
        if bal.total_zat > 0 {
            return Err(ZecliError::Usage(format!(
                "child envelope '{child_name}' still holds {} {} (spendable: {}, pending: {}, transparent: {}); pass `--sweep` to return funds to '{parent_wallet}' first or `--force-nonempty` to discard",
                bal.total, bal.unit, bal.spendable, bal.pending, bal.transparent
            )));
        }
    }

    delete_wallet(data_dir, child_name, cred_store)?;

    Ok(EnvelopeRetireResult {
        child_wallet: child_name.to_string(),
        parent_wallet,
        swept: sweep_txid.is_some(),
        sweep_txid,
        deleted: true,
    })
}

/// Helper to check whether a child envelope has sweepable spendable funds above ZIP-317 fee.
pub fn has_sweepable_balance(spendable_zat: u64) -> bool {
    spendable_zat > ZIP317_MIN_FEE_ZATOSHIS
}
