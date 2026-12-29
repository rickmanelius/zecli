#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod error;
pub mod fs_security;
pub mod output;
pub mod policy;
pub mod sanitize;
pub mod secret;
pub mod send;
pub mod storage;
pub mod swap;
pub mod sync;
pub mod wallet;

use crate::cli::{Cli, Command, PolicyCommand, SwapCommand, WalletCommand};
use crate::config::{resolve_data_dir, validate_lwd_url};
use crate::error::{ExitCode, Result, ZecliError};
use crate::output::{
    format_zatoshis, parse_zec_to_zatoshis, render_json_error, render_json_success,
};
use crate::policy::rules::{WalletPolicy, clear_policy, load_policy, save_policy};
use crate::secret::headless::CredentialInputs;
use crate::secret::keychain::OsKeyringStore;
use crate::send::broadcast::{
    broadcast_and_record_spend, broadcast_raw_tx, build_and_sign_orchard_transaction,
    build_and_sign_shielding_transactions,
};
use crate::send::builder::{
    SendAmount, SendPlanInput, ZIP317_MIN_FEE_ZATOSHIS, build_send_preview,
};
use crate::storage::db::open_encrypted_connection;
use crate::storage::index::WalletIndex;
use crate::storage::lock::LockKind;
use crate::swap::SwapProvider;
use crate::swap::executor::{OutboundSwapInput, execute_outbound_swap};
use crate::swap::near_intents::NearIntentsClient;
use crate::sync::lwd::{LwdClient, connect_verified_lwd};
use crate::sync::scanner::validate_wire_height;
use crate::sync::{read_wallet_balance, read_wallet_status, sync_wallet_from_lwd};
use crate::wallet::address::{
    WalletAddressOutput, derive_ephemeral_transparent_address, derive_new_shielded_address,
    get_default_shielded_address, get_transparent_address, parse_address,
};
use crate::wallet::history::{get_transaction, list_transactions};
use crate::wallet::lifecycle::{
    create_wallet_with_treestate, delete_wallet, import_wallet_with_treestate, open_wallet,
    read_recovery_details, rename_wallet,
};
use crate::wallet::recovery::{display_recovery_alternate_screen, read_mnemonic_from_reader};
use clap::Parser;
use serde::Serialize;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::time::Duration;

/// Run zecli from an argument vector and return a deterministic exit code.
pub async fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_requested = raw_args.iter().any(|a| a == "--json");

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    return ExitCode::Success;
                }
                _ => {
                    let ze = ZecliError::Usage(err.to_string().trim().to_string());
                    emit_error(&ze, json_requested);
                    return ze.exit_code();
                }
            }
        }
    };

    match dispatch(cli).await {
        Ok(()) => ExitCode::Success,
        Err(err) => {
            emit_error(&err, json_requested);
            err.exit_code()
        }
    }
}

fn emit_output<T: Serialize>(json: bool, payload: &T, human: &str) {
    if json {
        println!("{}", render_json_success(payload));
    } else {
        println!("{human}");
    }
}

fn emit_error(err: &ZecliError, json: bool) {
    if json {
        println!("{}", render_json_error(err));
    } else {
        eprintln!(
            "error [{}]: {}",
            err.error_code(),
            sanitize::sanitize_untrusted_text(&err.to_string())
        );
    }
}

fn resolve_lwd_for_wallet(
    cli_override: Option<&str>,
    entry_override: Option<&str>,
    network: config::WalletNetwork,
) -> Result<String> {
    let raw = cli_override
        .or(entry_override)
        .or_else(|| network.default_lwd_url())
        .ok_or_else(|| {
            ZecliError::Usage(format!(
                "no default lightwalletd URL for {}; pass --lwd <url>",
                network.as_str()
            ))
        })?;
    let validated = validate_lwd_url(raw, network)?;
    Ok(validated.to_string())
}

async fn dispatch(cli: Cli) -> Result<()> {
    let json = cli.json;
    let data_dir = resolve_data_dir(cli.data_dir.as_ref())?;
    let cred_store = OsKeyringStore;
    let cred_inputs = CredentialInputs::from_cli(cli.password_file, cli.password_stdin);

    match cli.command {
        Command::Wallet { command } => match command {
            WalletCommand::Create {
                name,
                network,
                auth_mode,
                birthday,
            } => {
                // Fetch live chain tip & TreeState from verified lightwalletd when creating a new
                // mainnet/testnet wallet without an explicit --birthday, so first sync scans only new blocks.
                let (resolved_birthday, treestate) = match birthday {
                    Some(h) => (Some(h), None),
                    None if network != config::WalletNetwork::Regtest => {
                        let lwd_url = resolve_lwd_for_wallet(cli.lwd.as_deref(), None, network)?;
                        let (mut client, _) =
                            connect_verified_lwd(&lwd_url, network, cli.proxy.as_deref()).await?;
                        let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                        let bday = tip.saturating_sub(10).max(1);
                        let ts = client
                            .get_tree_state(u64::from(bday.saturating_sub(1)))
                            .await?;
                        (Some(bday), Some(ts))
                    }
                    None => (None, None),
                };
                let summary = create_wallet_with_treestate(
                    &data_dir,
                    &name,
                    network,
                    auth_mode,
                    resolved_birthday,
                    treestate,
                    cli.lwd,
                    &cred_store,
                    &cred_inputs,
                )?;
                if json {
                    println!("{}", render_json_success(&summary));
                } else {
                    println!(
                        "Created wallet '{}' ({}, auth: {}, birthday: {})\nDefault shielded address: {}",
                        summary.name,
                        summary.network.as_str(),
                        summary.auth_mode.as_str(),
                        summary.birthday_height,
                        summary.default_address
                    );
                    if let Some(ref phrase) = summary.recovery_phrase {
                        if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                            let details = wallet::recovery::RecoveryDetails {
                                wallet: summary.name.clone(),
                                birthday_height: summary.birthday_height,
                                phrase: phrase.clone(),
                            };
                            let stdout = std::io::stdout();
                            let stdin = std::io::stdin();
                            let mut out = stdout.lock();
                            let mut inp = stdin.lock();
                            display_recovery_alternate_screen(&details, &mut out, &mut inp)?;
                        } else {
                            println!(
                                "Save recovery phrase offline (never share or store in plaintext):\n{phrase}"
                            );
                        }
                    }
                }
            }
            WalletCommand::Import {
                name,
                network,
                auth_mode,
                birthday,
                phrase_stdin,
            } => {
                let phrase = if phrase_stdin {
                    let stdin = std::io::stdin();
                    let mut locked = stdin.lock();
                    read_mnemonic_from_reader(&mut locked)?
                } else if std::io::stdin().is_terminal() {
                    let pw = rpassword::prompt_password("Recovery phrase (12 or 24 words): ")
                        .map_err(|e| {
                            ZecliError::Usage(format!("failed to read recovery phrase: {e}"))
                        })?;
                    zeroize::Zeroizing::new(pw)
                } else {
                    return Err(ZecliError::Usage(
                        "non-interactive import requires --phrase-stdin".into(),
                    ));
                };
                let treestate = if let Some(bday) = birthday
                    && network != config::WalletNetwork::Regtest
                {
                    if let Ok(lwd_url) = resolve_lwd_for_wallet(cli.lwd.as_deref(), None, network)
                        && let Ok((mut client, _)) =
                            connect_verified_lwd(&lwd_url, network, cli.proxy.as_deref()).await
                    {
                        client
                            .get_tree_state(u64::from(bday.saturating_sub(1)))
                            .await
                            .ok()
                    } else {
                        None
                    }
                } else {
                    None
                };
                let summary = import_wallet_with_treestate(
                    &data_dir,
                    &name,
                    &phrase,
                    network,
                    auth_mode,
                    birthday,
                    treestate,
                    cli.lwd,
                    &cred_store,
                    &cred_inputs,
                )?;
                let human = format!(
                    "Imported wallet '{}' ({}, birthday: {})\nDefault shielded address: {}",
                    summary.name,
                    summary.network.as_str(),
                    summary.birthday_height,
                    summary.default_address
                );
                emit_output(json, &summary, &human);
            }
            WalletCommand::List => {
                let idx = WalletIndex::load(&data_dir)?;
                let human = if idx.wallets.is_empty() {
                    "No wallets registered.".to_string()
                } else {
                    idx.wallets
                        .iter()
                        .map(|w| {
                            let mark = if w.is_default { "*" } else { " " };
                            format!(
                                "{mark} {} ({}, auth: {})",
                                w.name,
                                w.network.as_str(),
                                w.auth_mode.as_str()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                emit_output(json, &idx.wallets, &human);
            }
            WalletCommand::Default { name } => {
                WalletIndex::with_exclusive_lock(&data_dir, |idx| idx.set_default(&name))?;
                emit_output(
                    json,
                    &serde_json::json!({ "default_wallet": name }),
                    &format!("Default wallet set to '{name}'."),
                );
            }
            WalletCommand::Rename { from, to } => {
                rename_wallet(&data_dir, &from, &to, &cred_store, &cred_inputs)?;
                emit_output(
                    json,
                    &serde_json::json!({ "from": from, "to": to }),
                    &format!("Renamed wallet '{from}' to '{to}'."),
                );
            }
            WalletCommand::Delete { name, yes } => {
                if !yes {
                    return Err(ZecliError::Usage(format!(
                        "refusing to delete wallet '{name}' without --yes confirmation"
                    )));
                }
                delete_wallet(&data_dir, &name, &cred_store)?;
                emit_output(
                    json,
                    &serde_json::json!({ "deleted": name }),
                    &format!("Deleted wallet '{name}'."),
                );
            }
            WalletCommand::Recovery { reveal } => {
                if !reveal {
                    return Err(ZecliError::Usage(
                        "pass --reveal to display sensitive recovery words".into(),
                    ));
                }
                let details = read_recovery_details(
                    &data_dir,
                    cli.wallet.as_deref(),
                    &cred_store,
                    &cred_inputs,
                )?;
                if json {
                    println!("{}", render_json_success(&details));
                } else if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                    let stdout = std::io::stdout();
                    let stdin = std::io::stdin();
                    let mut out = stdout.lock();
                    let mut inp = stdin.lock();
                    display_recovery_alternate_screen(&details, &mut out, &mut inp)?;
                } else {
                    println!(
                        "Wallet: {}\nBirthday: {}\nPhrase: {}",
                        details.wallet, details.birthday_height, details.phrase
                    );
                }
            }
        },
        Command::Sync { all } => {
            let idx = WalletIndex::load(&data_dir)?;
            let targets: Vec<String> = if all {
                idx.wallets.iter().map(|w| w.name.clone()).collect()
            } else {
                vec![idx.resolve(cli.wallet.as_deref())?.name.clone()]
            };
            let mut results = Vec::new();
            for name in targets {
                let mut opened = open_wallet(
                    &data_dir,
                    Some(&name),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let lwd_url = resolve_lwd_for_wallet(
                    cli.lwd.as_deref(),
                    opened.entry.lwd_url.as_deref(),
                    opened.entry.network,
                )?;
                let st = sync_wallet_from_lwd(
                    &opened.entry.name,
                    opened.entry.network,
                    opened.secrets.birthday_height(),
                    &lwd_url,
                    cli.proxy.as_deref(),
                    &mut opened.db,
                )
                .await?;
                results.push(st);
            }
            let human = results
                .iter()
                .map(|r| {
                    format!(
                        "Synced '{}' ({}): height {:?}",
                        r.wallet,
                        r.network.as_str(),
                        r.synced_height
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            emit_output(json, &results, &human);
        }
        Command::Status => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let status = read_wallet_status(
                &opened.entry.name,
                opened.entry.network,
                opened.secrets.birthday_height(),
                &opened.db,
            )?;
            let human = format!(
                "Wallet: {} ({})\nBirthday: {}\nSynced height: {:?}\nChain tip: {:?}",
                status.wallet,
                status.network.as_str(),
                status.birthday_height,
                status.synced_height,
                status.chain_tip_height
            );
            emit_output(json, &status, &human);
        }
        Command::Balance => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
            let human = format!(
                "Wallet: {} ({})\nSpendable:   {} {}\nPending:     {} {}\nTransparent: {} {}\nTotal:       {} {}",
                bal.wallet,
                bal.network.as_str(),
                bal.spendable,
                bal.unit,
                bal.pending,
                bal.unit,
                bal.transparent,
                bal.unit,
                bal.total,
                bal.unit
            );
            emit_output(json, &bal, &human);
        }
        Command::Address {
            new,
            transparent,
            parse,
        } => {
            if let Some(raw) = parse {
                let parsed = parse_address(&raw)?;
                let human = format!(
                    "Address: {}\nNetwork: {}\nKind: {}\nReceivers: {}\nSupports memo: {}",
                    parsed.raw,
                    parsed.network,
                    parsed.kind,
                    parsed.receivers.join(", "),
                    parsed.supports_memo
                );
                emit_output(json, &parsed, &human);
            } else {
                let lock_kind = if new {
                    LockKind::Exclusive
                } else {
                    LockKind::Shared
                };
                let mut opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    lock_kind,
                    &cred_store,
                    &cred_inputs,
                )?;
                let (kind, addr) = if transparent {
                    ("transparent", get_transparent_address(&opened.db)?)
                } else if new {
                    (
                        "shielded_diversified",
                        derive_new_shielded_address(&mut opened.db)?,
                    )
                } else {
                    (
                        "shielded_default",
                        get_default_shielded_address(&opened.db)?,
                    )
                };
                let out = WalletAddressOutput {
                    wallet: opened.entry.name,
                    network: opened.entry.network,
                    kind: kind.to_string(),
                    address: addr.clone(),
                };
                emit_output(json, &out, &addr);
            }
        }
        Command::Send {
            to,
            amount,
            max_amount,
            memo,
            dry_run,
        } => {
            let mut opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Exclusive,
                &cred_store,
                &cred_inputs,
            )?;
            let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
            let lwd_url = resolve_lwd_for_wallet(
                cli.lwd.as_deref(),
                opened.entry.lwd_url.as_deref(),
                opened.entry.network,
            )?;
            let (mut client, _info) =
                connect_verified_lwd(&lwd_url, opened.entry.network, cli.proxy.as_deref()).await?;
            let tip = validate_wire_height(client.get_latest_block().await?.height)?;

            let send_amount = if max_amount {
                SendAmount::MaxAmount
            } else {
                let raw = amount.ok_or_else(|| {
                    ZecliError::Usage("provide an exact ZEC amount or pass --max-amount".into())
                })?;
                SendAmount::Exact(parse_zec_to_zatoshis(&raw)?)
            };

            let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
            let plan_in = SendPlanInput {
                wallet_name: opened.entry.name.clone(),
                network: opened.entry.network,
                recipient: to.clone(),
                amount: send_amount,
                memo: memo.clone(),
                dry_run,
                policy_destination_override: None,
            };
            let min_target = bal
                .synced_height
                .unwrap_or_else(|| opened.secrets.birthday_height());
            let preview = build_send_preview(
                &conn,
                &plan_in,
                bal.spendable_zat,
                u64::from(tip),
                min_target,
                ZIP317_MIN_FEE_ZATOSHIS,
            )?;

            if dry_run {
                let human = format!(
                    "Dry-run preview ({})\nRecipient: {} ({})\nPool: {}\nAmount: {} {}\nFee: {} {}\nExpiry height: {}\nPolicy check: passed",
                    preview.wallet,
                    preview.recipient,
                    preview.recipient_kind,
                    preview.target_pool,
                    preview.amount_zec,
                    preview.network.unit_symbol(),
                    preview.fee_zec,
                    preview.network.unit_symbol(),
                    preview.expiry_height
                );
                emit_output(json, &preview, &human);
            } else {
                let (txid, raw_tx) = build_and_sign_orchard_transaction(
                    &mut opened.db,
                    opened.secrets.mnemonic(),
                    &to,
                    preview.amount_zat,
                    memo.as_deref(),
                    preview.expiry_height,
                    preview.fee_zat,
                )?;
                let result = broadcast_and_record_spend(
                    &mut client,
                    &conn,
                    &preview,
                    txid,
                    raw_tx,
                    &to,
                    "send",
                )
                .await?;
                let human = format!(
                    "Broadcasted transaction {}\nAmount: {} {}\nFee: {} {}\nRecipient: {}",
                    result.txid,
                    result.amount_zec,
                    preview.network.unit_symbol(),
                    result.fee_zec,
                    preview.network.unit_symbol(),
                    result.recipient
                );
                emit_output(json, &result, &human);
            }
        }
        Command::Shield { dry_run } => {
            let mut opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Exclusive,
                &cred_store,
                &cred_inputs,
            )?;
            let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
            if bal.transparent_zat <= ZIP317_MIN_FEE_ZATOSHIS {
                return Err(ZecliError::Usage(format!(
                    "no shieldable transparent balance above minimum fee ({} {})",
                    format_zatoshis(bal.transparent_zat),
                    bal.unit
                )));
            }
            if dry_run {
                let payload = serde_json::json!({
                    "wallet": opened.entry.name,
                    "transparent_zat": bal.transparent_zat,
                    "estimated_fee_zat": ZIP317_MIN_FEE_ZATOSHIS,
                    "dry_run": true,
                });
                emit_output(
                    json,
                    &payload,
                    &format!(
                        "Dry-run shieldable transparent balance: {} {} (fee: {} {})",
                        format_zatoshis(bal.transparent_zat),
                        bal.unit,
                        format_zatoshis(ZIP317_MIN_FEE_ZATOSHIS),
                        bal.unit
                    ),
                );
            } else {
                let lwd_url = resolve_lwd_for_wallet(
                    cli.lwd.as_deref(),
                    opened.entry.lwd_url.as_deref(),
                    opened.entry.network,
                )?;
                let (mut client, _) =
                    connect_verified_lwd(&lwd_url, opened.entry.network, cli.proxy.as_deref())
                        .await?;
                let tip = validate_wire_height(client.get_latest_block().await?.height)?;
                let min_target = bal
                    .synced_height
                    .unwrap_or_else(|| opened.secrets.birthday_height());
                let expiry =
                    sync::scanner::compute_bounded_expiry_height(u64::from(tip), min_target)?;
                let mnemonic = zeroize::Zeroizing::new(opened.secrets.mnemonic().to_string());
                let signed = build_and_sign_shielding_transactions(
                    &mut opened.db,
                    &mnemonic,
                    u32::from(expiry),
                )?;
                let mut txids = Vec::with_capacity(signed.len());
                for (txid, raw_tx) in signed {
                    broadcast_raw_tx(&mut client, raw_tx).await?;
                    txids.push(txid);
                }
                let payload = serde_json::json!({
                    "wallet": opened.entry.name,
                    "shielded_txids": txids,
                    "dry_run": false,
                });
                emit_output(
                    json,
                    &payload,
                    &format!(
                        "Broadcasted {} shielding transaction(s): {}",
                        txids.len(),
                        txids.join(", ")
                    ),
                );
            }
        }
        Command::History { limit } => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
            let txs = list_transactions(&conn, limit)?;
            let human = if txs.is_empty() {
                "No transactions recorded.".to_string()
            } else {
                txs.iter()
                    .map(|t| {
                        format!(
                            "{} {} {} (height: {:?})",
                            t.txid, t.direction, t.amount_zec, t.mined_height
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(json, &txs, &human);
        }
        Command::Tx { txid } => {
            let opened = open_wallet(
                &data_dir,
                cli.wallet.as_deref(),
                LockKind::Shared,
                &cred_store,
                &cred_inputs,
            )?;
            let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
            let tx = get_transaction(&conn, &txid)?;
            let human = format!(
                "Txid: {}\nDirection: {}\nAmount: {} ZEC\nMined height: {:?}\nMemos: {}",
                tx.txid,
                tx.direction,
                tx.amount_zec,
                tx.mined_height,
                tx.memos.join(" | ")
            );
            emit_output(json, &tx, &human);
        }
        Command::Policy { command } => match command {
            PolicyCommand::Show => {
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Shared,
                    &cred_store,
                    &cred_inputs,
                )?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                let policy = load_policy(&conn)?;
                let human = if policy.is_empty() {
                    format!(
                        "Wallet '{}' has no soft spending guardrails configured.",
                        opened.entry.name
                    )
                } else {
                    format!(
                        "Wallet '{}' soft guardrails:\n  max_tx_zec: {:?}\n  max_24h_zec: {:?}\n  allow_destinations: {:?}",
                        opened.entry.name,
                        policy.max_tx_zatoshis.map(format_zatoshis),
                        policy.max_24h_zatoshis.map(format_zatoshis),
                        policy.allow_destinations
                    )
                };
                emit_output(json, &policy, &human);
            }
            PolicyCommand::Set {
                max_tx_zec,
                max_24h_zec,
                allow_destinations,
            } => {
                if max_tx_zec.is_none() && max_24h_zec.is_none() && allow_destinations.is_empty() {
                    return Err(ZecliError::Usage(
                        "pass at least one guardrail flag (--max-tx-zec, --max-24h-zec, or --allow-dest); use `policy clear` to remove all guardrails".into(),
                    ));
                }
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                // Merge explicitly supplied fields onto the existing policy so updating one guardrail
                // never silently disables previously configured caps.
                let existing = load_policy(&conn)?;
                let new_policy = WalletPolicy {
                    max_tx_zatoshis: match max_tx_zec.as_deref() {
                        Some(v) => Some(parse_zec_to_zatoshis(v)?),
                        None => existing.max_tx_zatoshis,
                    },
                    max_24h_zatoshis: match max_24h_zec.as_deref() {
                        Some(v) => Some(parse_zec_to_zatoshis(v)?),
                        None => existing.max_24h_zatoshis,
                    },
                    allow_destinations: if allow_destinations.is_empty() {
                        existing.allow_destinations
                    } else {
                        allow_destinations
                    },
                    updated_at: None,
                };
                let saved = save_policy(&conn, &new_policy)?;
                emit_output(
                    json,
                    &saved,
                    &format!(
                        "Updated soft spending guardrails for '{}'.",
                        opened.entry.name
                    ),
                );
            }
            PolicyCommand::Clear => {
                let opened = open_wallet(
                    &data_dir,
                    cli.wallet.as_deref(),
                    LockKind::Exclusive,
                    &cred_store,
                    &cred_inputs,
                )?;
                let conn =
                    open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
                clear_policy(&conn)?;
                emit_output(
                    json,
                    &serde_json::json!({ "wallet": opened.entry.name, "policy_cleared": true }),
                    &format!(
                        "Cleared soft spending guardrails for '{}'.",
                        opened.entry.name
                    ),
                );
            }
        },
        Command::Swap { command } => match command {
            SwapCommand::Tokens { chain, symbol, api } => {
                let ni = NearIntentsClient::new(
                    api.one_click_url.as_deref(),
                    cli.proxy.as_deref(),
                    api.near_intents_jwt_file.as_deref(),
                )?;
                let mut tokens = ni.list_tokens().await?;
                if let Some(ref c) = chain {
                    tokens.retain(|t| t.blockchain.eq_ignore_ascii_case(c));
                }
                if let Some(ref s) = symbol {
                    tokens.retain(|t| t.symbol.eq_ignore_ascii_case(s));
                }
                let human = tokens
                    .iter()
                    .map(|t| {
                        format!(
                            "{}:{} ({}) [decimals={}]",
                            t.blockchain, t.symbol, t.asset_id, t.decimals
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                emit_output(json, &tokens, &human);
            }
            SwapCommand::Quote {
                to_asset,
                to,
                amount_zec,
                amount_out,
                slippage_bps,
                transparent_refund,
                api,
            } => {
                let res = run_swap_flow(
                    &data_dir,
                    cli.wallet.as_deref(),
                    cli.lwd.as_deref(),
                    cli.proxy.as_deref(),
                    &cred_store,
                    &cred_inputs,
                    SwapFlowParams {
                        to_asset,
                        to,
                        amount_zec,
                        amount_out,
                        max_zec: None,
                        slippage_bps,
                        min_expiry_secs: 180,
                        dry_run: true,
                        wait: false,
                        wait_timeout_secs: 0,
                        transparent_refund,
                        api,
                    },
                )
                .await?;
                let human = format!(
                    "Swap quote ({})\nZEC input: {} ZEC\nDestination: {} -> {}\nExpected out (atomic): {}\nDeadline: {}",
                    res.provider,
                    res.amount_in_zec,
                    res.destination_asset,
                    res.destination_address,
                    res.expected_amount_out_atomic,
                    res.deadline_iso
                );
                emit_output(json, &res, &human);
            }
            SwapCommand::Send {
                to_asset,
                to,
                amount_zec,
                amount_out,
                max_zec,
                slippage_bps,
                min_expiry_secs,
                dry_run,
                wait,
                wait_timeout_secs,
                transparent_refund,
                api,
            } => {
                let res = run_swap_flow(
                    &data_dir,
                    cli.wallet.as_deref(),
                    cli.lwd.as_deref(),
                    cli.proxy.as_deref(),
                    &cred_store,
                    &cred_inputs,
                    SwapFlowParams {
                        to_asset,
                        to,
                        amount_zec,
                        amount_out,
                        max_zec,
                        slippage_bps,
                        min_expiry_secs,
                        dry_run,
                        wait,
                        wait_timeout_secs,
                        transparent_refund,
                        api,
                    },
                )
                .await?;
                let human = format!(
                    "Swap ({}) status: {}\nZEC input: {} ZEC\nDeposit address: {:?}\nTxid: {:?}",
                    res.provider, res.status, res.amount_in_zec, res.deposit_address, res.txid
                );
                emit_output(json, &res, &human);
            }
            SwapCommand::Status {
                deposit_address,
                api,
            } => {
                let ni = NearIntentsClient::new(
                    api.one_click_url.as_deref(),
                    cli.proxy.as_deref(),
                    api.near_intents_jwt_file.as_deref(),
                )?;
                let st = ni.get_status(&deposit_address).await?;
                let human = format!(
                    "Deposit address: {}\nStatus: {}\nDestination tx: {:?}",
                    st.deposit_address, st.status, st.destination_tx_hash
                );
                emit_output(json, &st, &human);
            }
        },
    }

    Ok(())
}

struct SwapFlowParams {
    to_asset: String,
    to: String,
    amount_zec: Option<String>,
    amount_out: Option<String>,
    max_zec: Option<String>,
    slippage_bps: u32,
    min_expiry_secs: u64,
    dry_run: bool,
    wait: bool,
    wait_timeout_secs: u64,
    transparent_refund: bool,
    api: cli::NearIntentsCommonArgs,
}

async fn run_swap_flow(
    data_dir: &std::path::Path,
    wallet_name: Option<&str>,
    lwd_override: Option<&str>,
    proxy: Option<&str>,
    cred_store: &dyn secret::keychain::CredentialStore,
    cred_inputs: &CredentialInputs,
    params: SwapFlowParams,
) -> Result<swap::executor::OutboundSwapResult> {
    let mut opened = open_wallet(
        data_dir,
        wallet_name,
        LockKind::Exclusive,
        cred_store,
        cred_inputs,
    )?;
    let refund_address = if params.transparent_refund {
        derive_ephemeral_transparent_address(&mut opened.db)?
    } else {
        derive_new_shielded_address(&mut opened.db)?
    };
    let ni = NearIntentsClient::new(
        params.api.one_click_url.as_deref(),
        proxy,
        params.api.near_intents_jwt_file.as_deref(),
    )?;
    let bal = read_wallet_balance(&opened.entry.name, opened.entry.network, &opened.db)?;
    let conn = open_encrypted_connection(&opened.paths.db_path, opened.secrets.db_key())?;
    let lwd_url = resolve_lwd_for_wallet(
        lwd_override,
        opened.entry.lwd_url.as_deref(),
        opened.entry.network,
    )?;
    let (mut lwd, _) = connect_verified_lwd(&lwd_url, opened.entry.network, proxy).await?;
    let tip = validate_wire_height(lwd.get_latest_block().await?.height)?;

    let input = OutboundSwapInput {
        wallet_name: opened.entry.name.clone(),
        network: opened.entry.network,
        allow_non_mainnet_mock: ni.is_custom_mock_url(),
        to_asset: params.to_asset,
        destination_address: params.to,
        amount_zec: params.amount_zec,
        amount_out: params.amount_out,
        max_zec: params.max_zec,
        slippage_bps: params.slippage_bps,
        min_expiry_secs: params.min_expiry_secs,
        dry_run: params.dry_run,
        wait: params.wait,
        wait_timeout_secs: params.wait_timeout_secs,
        poll_interval: Duration::from_secs(5),
        refund_address,
    };
    let mnemonic = zeroize::Zeroizing::new(opened.secrets.mnemonic().to_string());
    execute_outbound_swap(
        &ni,
        &mut lwd,
        &conn,
        &input,
        bal.spendable_zat,
        u64::from(tip),
        bal.synced_height
            .unwrap_or_else(|| opened.secrets.birthday_height()),
        |dep_addr, amt_zat, exp_h| {
            build_and_sign_orchard_transaction(
                &mut opened.db,
                &mnemonic,
                dep_addr,
                amt_zat,
                None,
                exp_h,
                ZIP317_MIN_FEE_ZATOSHIS,
            )
        },
    )
    .await
}
